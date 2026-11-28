package daemon

import (
	"bufio"
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcessBlockChild(t *testing.T) {
	if os.Getenv("FLOWGATE_PROCESS_BLOCK_CHILD") != "1" {
		return
	}
	fmt.Println("ready")
	time.Sleep(time.Minute)
	os.Exit(0)
}

func TestProcessBlockIndeterminateAdmission(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessBlockChild$")
	cmd.Env = append(os.Environ(), "FLOWGATE_PROCESS_BLOCK_CHILD=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if !bufio.NewScanner(stdout).Scan() {
		t.Fatal("child did not become ready")
	}
	a, err := identity.Inspect(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := identity.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if a.Application.Key != sibling.Application.Key || a.PID == sibling.PID {
		t.Fatal("fixture needs distinct instances of same executable")
	}
	e := New(time.Second)
	defer e.CloseProcessTargets()
	now := time.Now()
	e.Now = func() time.Time { return now }
	binding, err := identity.BindInstance(e.Generation, a)
	if err != nil {
		t.Fatal(err)
	}
	binding.ID = "bound-a"
	h, err := identity.PinInstance(binding)
	if err != nil {
		t.Fatal(err)
	}
	e.processHandles = map[identity.Instance]*identity.ProcessHandle{binding: h}
	f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:1234", "198.51.100.1:443")
	filter := policy.Filter{Application: a.Application.Key, Revision: a.Application.Revision, UID: a.UID, Direction: "outgoing", Protocol: "tcp"}
	pf := filter
	pf.Process = binding
	e.rules = []policy.Rule{{ID: "a-block", Version: 9, Schema: 3, Action: "block", Filter: pf}, {ID: "app-allow", Action: "allow", Filter: filter}}
	path := filepath.Join(t.TempDir(), "log.db")
	log, err := decisionlog.Open(path, e.Generation, "isolated-lab", true)
	if err != nil {
		t.Fatal(err)
	}
	e.Decisions = log
	observe := func(p identity.Process, complete bool, token string) Event {
		att := identity.Attribution{Application: &p.Application, Owners: []identity.Process{p}, Sockets: []identity.Socket{{Cookie: "cafe", Inode: 42}}, VisibilityComplete: complete, Fingerprint: "same-fingerprint"}
		e.Resolve = func(identity.Flow) identity.Attribution { return att }
		v := e.Observe(f, token)
		verdict := VerdictDropped
		if v.State == "allowed" {
			verdict = VerdictAccepted
		}
		e.RecordPacketOutcome(v, verdict, nil)
		return v
	}
	matching := observe(a, true, "a")
	if matching.State != "blocked" || matching.Rule != "a-block" {
		t.Fatalf("A: %+v", matching)
	}
	b := observe(sibling, true, "b")
	if b.State != "allowed" || b.Rule != "app-allow" {
		t.Fatalf("B: %+v", b)
	}
	uncertain := observe(a, false, "retry")
	if uncertain.State != "blocked" || uncertain.Rule != "a-block" {
		t.Fatalf("uncertain: %+v", uncertain)
	}
	after := observe(sibling, true, "retry")
	if after.State != "allowed" || after.Rule != "app-allow" || after.ID == uncertain.ID {
		t.Fatalf("B after uncertainty: %+v", after)
	}
	// An uncertain owner cannot activate a disabled, expired, or out-of-scope Block.
	original := e.rules[0]
	for _, tc := range []struct {
		name   string
		change func(*policy.Rule)
	}{
		{"disabled", func(r *policy.Rule) { r.Disabled = true }},
		{"expired", func(r *policy.Rule) { r.Expires = now.Add(-time.Second) }},
		{"direction", func(r *policy.Rule) { r.Filter.Direction = "incoming" }},
		{"remote", func(r *policy.Rule) { r.Filter.RemoteAddress = "203.0.113.1" }},
		{"user", func(r *policy.Rule) { r.Filter.UID++ }},
		{"application", func(r *policy.Rule) { r.Filter.Application = "another-app" }},
	} {
		r := original
		tc.change(&r)
		e.rules[0] = r
		result := observe(a, false, "scope-"+tc.name)
		if result.State != "allowed" || result.Rule != "app-allow" {
			t.Fatalf("%s: %+v", tc.name, result)
		}
	}
	e.rules[0] = original
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	stopped = true
	retired := observe(a, false, "retired")
	if retired.State != "allowed" || retired.Rule != "app-allow" {
		t.Fatalf("retired: %+v", retired)
	}
	rows := records(t, e, log, path)
	found := map[string]bool{}
	for _, r := range rows {
		switch r.RequestID {
		case uncertain.ID:
			if r.Decision.Action != "block" || !strings.Contains(r.Decision.Reason, "ownership") || r.Decision.Rule.ID != "a-block" || r.ProcessEvaluation.Outcome != "ownership_indeterminate" || r.ProcessEvaluation.Rules[0].Reason != "ownership_indeterminate" {
				t.Fatalf("indeterminate log: %+v %+v", r.Decision, r.ProcessEvaluation)
			}
			found["uncertain"] = true
		case after.ID:
			if r.Decision.Action != "allow" || r.Decision.Rule.ID != "app-allow" || r.ProcessEvaluation.Rules[0].Reason != "owner_instance_mismatch" {
				t.Fatalf("sibling log: %+v %+v", r.Decision, r.ProcessEvaluation)
			}
			found["after"] = true
		case retired.ID:
			if r.ProcessEvaluation.Rules[0].Reason != "binding_retired" || r.ProcessEvaluation.Rules[0].HandleState != "retired" {
				t.Fatalf("retirement log: %+v", r.ProcessEvaluation)
			}
			found["retired"] = true
		}
	}
	for _, name := range []string{"uncertain", "after", "retired"} {
		if !found[name] {
			t.Fatalf("missing %s", name)
		}
	}
}
