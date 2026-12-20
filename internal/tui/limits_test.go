package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/uploadshape"
)

// Only supply status. Any attempt to start or configure shaping in this
// read-only client is a test failure.
type testLimits struct {
	uploadshape.Service
	status uploadshape.Snapshot
}

func (s testLimits) Snapshot() uploadshape.Snapshot { return s.status }
func (s testLimits) HasWineResolver() bool          { return false }

func TestLimitStatusSocket(t *testing.T) {
	uid := uint32(os.Getuid())
	a, rule := liveFixture(time.Now(), uid)
	e := daemon.New(time.Minute)
	e.Mode = "isolated-lab"
	e.Activity = func() identity.ActivitySnapshot { return a }
	e.UploadShaping = testLimits{status: uploadshape.Snapshot{
		Enabled: true, Status: "Partial", Version: 5, AppliedVersion: 5, UploadBudget: 90_000_000,
		Caps: []uploadshape.Cap{
			{Application: rule.Filter.Application, UID: uid, TrafficPriority: "high", BitsPerSecond: 2_500_000, DownloadBitsPerSecond: 230_100_001},
			{Application: rule.Filter.Application, UID: uid, Scope: "local", TrafficPriority: "normal", BitsPerSecond: 1_000_000},
			{Application: rule.Filter.Application, UID: uid, Scope: "internet", DownloadBitsPerSecond: 75_000_000},
			{Application: rule.Filter.Application, UID: uid + 1, TrafficPriority: "low", BitsPerSecond: 4_000_000},
			{Application: "other", UID: uid, BitsPerSecond: 700_000_000},
		}}}
	dir, err := os.MkdirTemp("", "tui-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "c")
	l, err := daemon.Serve(path, e, true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := newClient(path)
	m := model{readOnly: true}
	get := func(op string) result {
		t.Helper()
		select {
		case v := <-c.results:
			if v.err != nil || v.query.Operation != op {
				t.Fatalf("%s returned %q, %v", op, v.query.Operation, v.err)
			}
			return v
		case <-time.After(4 * time.Second):
			t.Fatal("no reply to", op)
			return result{}
		}
	}
	c.refresh()
	list := get("list")
	c.apply(&m, list, time.Now())
	// The daemon grants the machine-wide read to a root peer. A normal
	// unprivileged test run instead exercises the real user-only response.
	if uid != 0 {
		if c.readingLimits || m.canDecide || m.limits.status != "Admin access required" {
			t.Fatal("queried administrator data without permission")
		}
		return
	}
	if !c.readingLimits || len(m.apps) != 1 || m.canDecide {
		t.Fatalf("no status request for activity or wrong permissions")
	}
	v := get("upload-status")
	if v.query.Generation != list.reply.Generation {
		t.Fatal("unbound status read")
	}
	c.apply(&m, v, time.Now())
	s, _ := m.render(120, 50, time.Now())
	text := strings.Join(strings.Fields(plain(s)), " ")
	for _, want := range []string{"H+ 2.5M+ ~230M+", "Priority High · UL budget", "Upload limit 2.5 Mbit/s", "Download limit 230.100001 Mbit/s", "Local network", "Priority Normal", "Download limit 75 Mbit/s", "Upload limit 1 Mbit/s"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s in\n%s", want, plain(s))
		}
	}
	for _, bad := range []string{"4 Mbit/s", "700 Mbit/s", "Low", "Enforced"} {
		if strings.Contains(text, bad) {
			t.Fatalf("unexpected %s in\n%s", bad, plain(s))
		}
	}
	c.apply(&m, list, time.Now())
	if c.readingLimits {
		t.Fatal("duplicate refresh inside status interval")
	}
}

func TestLimitRefreshAndStaleResults(t *testing.T) {
	now := time.Now()
	a, rule := liveFixture(now, 1000)
	r := daemon.Response{Version: 1, Generation: "one", Activity: &a, ServerTime: now, ReadOnly: true,
		Capabilities: []string{"experimental-native-upload-v1", "experimental-native-download-v1", "experimental-traffic-priority-v1"},
		Permissions:  &daemon.Permissions{Role: "administrator"}}
	r.UploadShaping = &uploadshape.Snapshot{Enabled: true, Version: 2, AppliedVersion: 1, Status: "Applying", Caps: []uploadshape.Cap{{UID: 1000, Application: rule.Filter.Application, BitsPerSecond: 1_000_000, TrafficPriority: "high"}}}
	v := result{query: daemon.Request{Operation: "upload-status", Generation: "one"}, reply: r, started: now}
	var m model
	m.update(r, now)
	var c client
	check := func(at time.Time, status, cells string) {
		t.Helper()
		l, got := m.limits.lookup(&m.apps[0], at)
		p, u, d, _ := l.labels(m.limits.support, 6)
		if got != status || p+" "+u+" "+d != cells {
			t.Fatalf("got %q %s %s %s, expected %q %s", got, p, u, d, status, cells)
		}
	}
	check(now, "Loading", "? ? ?")
	c.apply(&m, v, now)
	check(now, "Pending", "H 1M Off")
	check(now.Add(6*time.Second), "Status expired", "? ? ?")
	bad := v
	bad.reply.Generation = "another"
	c.apply(&m, bad, now)
	check(now, "Unavailable", "? ? ?")
	c.apply(&m, v, now)
	check(now, "Pending", "H 1M Off")
	r.Permissions = &daemon.Permissions{Role: "user"}
	m.update(r, now.Add(time.Second))
	c.apply(&m, v, now.Add(time.Second))
	check(now.Add(time.Second), "Admin access required", "? ? ?")
	r.Permissions = &daemon.Permissions{Role: "administrator"}
	now = now.Add(2 * time.Second)
	m.update(r, now)
	c.apply(&m, v, now)
	check(now, "Loading", "? ? ?")
	v.started = now
	c.apply(&m, v, now)
	check(now, "Pending", "H 1M Off")
	m.disconnect("test")
	r.Generation = "two"
	m.update(r, now)
	c.apply(&m, v, now)
	check(now, "Loading", "? ? ?")
	v.query.Generation, v.reply.Generation = "two", "two"
	v.reply.UploadShaping = &uploadshape.Snapshot{Version: 1, AppliedVersion: 1, Status: "Disabled"}
	c.apply(&m, v, now)
	check(now, "Disabled", "N Off Off")
	r.Capabilities = r.Capabilities[:1]
	m.update(r, now)
	c.apply(&m, v, now)
	check(now, "Disabled", "? Off ?")
	r.Capabilities = nil
	m.update(r, now)
	check(now, "Unavailable", "? ? ?")
}

func TestLimitsUseApplicationKeysAndSeparateZones(t *testing.T) {
	now := time.Now()
	first := identity.Application{Name: "Shared name", Kind: "wine", Executable: "/opt/fixtures/first.exe", Revision: "v1", Prefix: "/p1"}
	first.Key = identity.ApplicationKey(1000, first)
	row := appRow{app: first, uid: 1000}
	v := limitView{support: limitSupport{available: true, priority: true, download: true}}
	cap := uploadshape.Cap{UID: 1000, Application: first.Key, TrafficPriority: "low", StoredOnly: true, BitsPerSecond: 2_000_000}
	if !v.project(&uploadshape.Snapshot{Status: "Disabled", Caps: []uploadshape.Cap{
		cap, {UID: 1000, Application: first.Key, Scope: "local", StoredOnly: true, DownloadBitsPerSecond: 6_000_000},
	}}) {
		t.Fatal("valid saved settings rejected")
	}
	l, _ := v.lookup(&row, now)
	p, ul, dl, _ := l.labels(v.support, 6)
	if p != "L" || ul != "2M" || dl != "Zone" {
		t.Fatalf("got %s %s %s", p, ul, dl)
	}
	panel := infoPanel{w: 38}
	panel.limits(&row, &v, now)
	var detail string
	for _, line := range panel.lines {
		detail += line.left + " " + line.right + "\n"
	}
	for _, want := range []string{"Saved only", "Disabled", "Priority Low", "Upload limit 2 Mbit/s", "Local network", "Download limit 6 Mbit/s"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("missing %s in %s", want, detail)
		}
	}
	for _, fn := range []func(*appRow){
		func(a *appRow) { a.uid++ },
		func(a *appRow) { a.app.Prefix = "/p2"; a.app.Key = identity.ApplicationKey(a.uid, a.app) },
		func(a *appRow) {
			a.app.Executable = "/opt/fixtures/second.exe"
			a.app.Key = identity.ApplicationKey(a.uid, a.app)
		},
		func(a *appRow) { a.app.Executable = "" },
		func(a *appRow) { a.app.Key = "" },
	} {
		other := row
		fn(&other)
		if otherLimits, _ := v.lookup(&other, now); otherLimits != nil {
			t.Fatal("displayed another identity's settings")
		}
	}
}

func TestLimitFormatting(t *testing.T) {
	for _, tc := range []struct {
		bits  uint64
		zoned bool
		want  string
	}{
		{0, false, "Off"}, {0, true, "Zone"}, {1_000_000, false, "1M"},
		{2_500_000, true, "2.5M+"}, {1_000_000_000, true, "1000M+"},
		{999_999_999, true, "~1G+"}, {500_800_000, true, "~501M+"},
	} {
		if got := limitLabel(tc.bits, tc.zoned, 6); got != tc.want {
			t.Fatalf("got %s, expected %s", got, tc.want)
		}
	}
	for _, rate := range []float64{1, 1024, 12178, 129954, 1009 * 1024, 3.8 * 1024 * 1024, 1 << 35} {
		if got := rateLabel(rate, true, 6); len(got) > 6 || !strings.HasSuffix(got, "B") {
			t.Fatalf("compact live byte rate %g rendered as %q", rate, got)
		}
	}
}

func TestLimitsRejectIncompleteOrConflictingReads(t *testing.T) {
	now := time.Now()
	cap := uploadshape.Cap{UID: 1000, Application: "key", BitsPerSecond: 9_000_000}
	for _, tc := range []struct {
		name   string
		mutate func(*result, *uploadshape.Snapshot)
	}{
		{"late", func(r *result, s *uploadshape.Snapshot) { r.started = now.Add(-6 * time.Second) }},
		{"regressed", func(r *result, s *uploadshape.Snapshot) { s.Version = 1 }},
		{"missing", func(r *result, s *uploadshape.Snapshot) { r.reply.UploadShaping = nil }},
		{"denied", func(r *result, s *uploadshape.Snapshot) { r.reply.ErrorCode = "forbidden" }},
		{"duplicate scope", func(r *result, s *uploadshape.Snapshot) { s.Caps = append(s.Caps, cap) }},
		{"invalid rate", func(r *result, s *uploadshape.Snapshot) { s.Caps[0].BitsPerSecond = 1 }},
		{"invalid priority", func(r *result, s *uploadshape.Snapshot) { s.Caps[0].TrafficPriority = "other" }},
		{"unknown scope", func(r *result, s *uploadshape.Snapshot) { s.Caps[0].Scope = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &uploadshape.Snapshot{Status: "Partial", Enabled: true, Version: 2, AppliedVersion: 2, Caps: []uploadshape.Cap{cap}}
			r := result{query: daemon.Request{Generation: "g"}, reply: daemon.Response{Version: 1, Generation: "g", UploadShaping: s}, started: now}
			v := limitView{support: limitSupport{available: true}, since: now.Add(-time.Minute)}
			v.accept(r, now)
			if v.byApp == nil {
				t.Fatal("missing initial read")
			}
			tc.mutate(&r, s)
			v.accept(r, now)
			if v.byApp != nil || v.status != "Unavailable" {
				t.Fatal("kept settings after an invalid reply")
			}
		})
	}
}

func TestControllerRetryStatus(t *testing.T) {
	v := limitView{}
	s := &uploadshape.Snapshot{Status: "Applying", Enabled: true, Recovering: true, RecoveryAttempts: 2}
	if !v.project(s) || v.status != "Recovering · attempt 2" {
		t.Fatalf("recovery hidden: %q", v.status)
	}
	s.Recovering = false
	if !v.project(s) || v.status != "Pending" {
		t.Fatalf("stale recovery: %q", v.status)
	}
}
