package identity

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWineUDPBoundedDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		elapsed time.Duration
		ms      uint32
	}{
		{0, 1}, {time.Millisecond, 1}, {time.Millisecond + 1, 5}, {95 * time.Millisecond, 100},
		{200 * time.Millisecond, 200}, {200*time.Millisecond + 1, 250}, {2 * time.Second, 2000}, {time.Hour, 60000},
	} {
		if got := udpElapsedMS(tc.elapsed); got != tc.ms {
			t.Fatalf("elapsed %s became %d", tc.elapsed, got)
		}
	}
	for _, tc := range []struct {
		err  error
		want udpCheckCode
	}{
		{os.ErrNotExist, udpMissing}, {os.ErrPermission, udpDenied}, {errWineCensusDeadline, udpTimeLimit},
		{errWineCapability, udpContractMismatch}, {errors.New("descriptor 19 /private/name"), udpUnavailable},
	} {
		if code := udpIOFailure(&os.PathError{Op: "stat", Path: "/private/pfx", Err: tc.err}); code != tc.want {
			t.Fatalf("failure %v = %q", tc.err, code)
		}
	}
	for issue, want := range map[string]udpCheckCode{
		"membership_changed": udpHolderChanged, "fd_limit": udpScanLimit, "time_limit": udpTimeLimit,
		"descriptor_unreadable": udpDenied, "client identity changed": udpIdentityChanged,
		"initial task identity": udpTaskUnverified, "socket changed": udpSocketChanged,
		"/private/pfx/task/114/fd/27": udpUnavailable,
	} {
		if code := udpHolderIssue(issue); code != want {
			t.Fatalf("issue %q = %q", issue, code)
		}
	}
	// No untrusted issue, path, descriptor or arbitrary build label in the
	// published diagnostic. A malformed native census remains a refusal.
	w := &WineTable{session: &RuntimeSession{Build: strings.Repeat("/", 64)}}
	a := Attribution{Status: "unidentified", ReasonCode: ReasonProcessVisibilityIncomplete,
		diagnosticIssues: []string{"/private/pfx/task/114/fd/27"}, DescriptorReadFailure: &DescriptorReadFailure{candidate: &udpDescriptor{path: "/private/name"}}}
	r := w.resolveDeniedUDP(Flow{}, a, &Process{}, nil)
	data, err := json.Marshal(r.WineUDPCheck)
	if err != nil || r.WineUDPCheck == nil || r.WineUDPCheck.Stage != "native_census" || r.WineUDPCheck.Code != string(udpUnavailable) ||
		strings.Contains(string(data), "/") || strings.Contains(r.Reason, "private") || r.WineUDPCheck.BrokerSHA256 != "" || r.Application != nil || r.Principal() != nil || r.VisibilityComplete || r.ReasonCode != a.ReasonCode {
		t.Fatalf("unsafe refusal: %s %v", data, err)
	}
	w.session.Build = udpWine11Build
	if d := w.udpCheck("initial_image_proof", udpDenied, time.Now()); d.BrokerSHA256 != udpWine11Build || d.Code != "evidence_inaccessible" {
		t.Fatal("missing verified build or failure class")
	}
}

func TestWineUDPImageFailureStages(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "one.exe")
	p := &Process{PID: os.Getpid()}
	app := &Application{Executable: path}
	if fd, code := brokerImageFD(p, app, "0", nil); fd != "" || code != udpMissing {
		t.Fatal("missing", fd, code)
	}
	if err := os.WriteFile(path, []byte("MZ"), 0600); err != nil {
		t.Fatal(err)
	}
	if fd, code := brokerImageFD(p, app, "0", nil); fd != "" || code != udpRevisionMismatch {
		t.Fatal("revision", fd, code)
	}
	app.Revision = stamp(path)
	if fd, code := brokerImageFD(p, app, "bad", nil); fd != "" || code != udpProcessChanged {
		t.Fatal("generation", fd, code)
	}
	d := udpDescriptor{table: refusedTable{group: p.PID, start: "stale"}}
	if proof, code := d.imageProof(p, app, nil); proof != (udpImageProof{}) || code != udpProcessChanged {
		t.Fatal("reused PID", proof, code)
	}
	d.table.group = -1
	if proof, code := d.imageProof(p, app, nil); proof != (udpImageProof{}) || code != udpMissing {
		t.Fatal("missing process", proof, code)
	}
	w := &WineTable{prefix: dir, session: &RuntimeSession{Build: strings.Repeat("a", 64)}, version: "11.0", requiredSchema: 3}
	if _, _, code := w.udpProcess(1, 1); code != udpUnsupportedBuild || w.dead {
		t.Fatal("unpinned build issued query", code)
	}
	w.requiredSchema = 2
	if _, _, code := w.udpProcess(1, 1); code != udpUnsupportedSchema || w.dead {
		t.Fatal("schema issued query", code)
	}
	if result, code := w.checkRuntimeImage(p, WindowsOwner{Image: "relative.exe"}); result != nil || code != udpImageMismatch {
		t.Fatal("bad path", code)
	}
	if result, code := w.checkRuntimeImage(p, WindowsOwner{Image: "C:\\absent.exe"}); result != nil || code != udpMissing {
		t.Fatal("missing path", code)
	}
}

// A late response on the unnumbered stream must not be used by a later
// socket, or trigger the new *startup* recovery path.
func TestWineUDPRunningTimeoutDoesNotRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "started.sh")
	script := "read -r first\nprintf '%s\\n' '{\"schema\":3,\"version\":\"11.0\",\"family\":4,\"rows\":[],\"complete\":true}'\nwhile read -r line; do :; done\n"
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	w, err := NewWineTable("/bin/sh", path, "/bin/sh", dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err = w.snapshot("tcp"); err != nil {
		t.Fatal(err)
	}
	w.session = &RuntimeSession{Build: udpWine11Build}
	if _, _, code := w.udpProcess(12, 21); code != udpTimeLimit || !w.dead || w.lifecycleExited() || !w.stopping.Load() {
		t.Fatal("late process response left a usable stream", code)
	}
	x := newCensusFixture(t)
	defer x.m.Close()
	p := x.broker(t, "alpha")
	s := newObservedWine(*p)
	s.table = w
	close(s.ready)
	x.m.sessions[wineSessionKey(*p)] = s
	for _, d := range []wineDemand{wineTry, winePacket, wineActivity, wineRecheck} {
		got, setup, why := x.m.pinSession(*p, d)
		if got != s || setup || why != "" || got.retryDue(d) {
			t.Fatalf("running failure treated as startup for %d", d)
		}
		x.m.unpin(got)
	}
	if _, _, code := w.udpProcess(12, 21); code != udpObserverLost {
		t.Fatalf("stopped observer %q", code)
	}
}
