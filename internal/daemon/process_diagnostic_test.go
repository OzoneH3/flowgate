package daemon

import (
	"encoding/json"
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcessDiagnosticDecisionLogAPI(t *testing.T) {
	dir, err := os.MkdirTemp("../../.workspace/tmp", "pd-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p, err := identity.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	e := New(time.Second)
	defer e.CloseProcessTargets()
	now := time.Now()
	e.Now = func() time.Time { return now }
	b, err := identity.BindInstance(e.Generation, p)
	if err != nil {
		t.Fatal(err)
	}
	b.ID = "instance"
	h, err := identity.PinInstance(b)
	if err != nil {
		t.Fatal(err)
	}
	e.processHandles = map[identity.Instance]*identity.ProcessHandle{b: h}
	f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:12345", "198.51.100.2:443")
	filter := policy.Filter{Application: p.Application.Key, Revision: p.Application.Revision, UID: p.UID, Direction: "outgoing", Protocol: "tcp"}
	processFilter := filter
	processFilter.Process = b
	e.rules = []policy.Rule{{ID: "process", Version: 7, Schema: 3, Filter: processFilter, Action: "block"}, {ID: "application", Version: 2, Filter: filter, Action: "allow"}}
	path := filepath.Join(dir, "log.db")
	l, err := decisionlog.Open(path, e.Generation, "isolated-lab", true)
	if err != nil {
		t.Fatal(err)
	}
	e.Decisions = l
	uid := p.UID
	l.Record(decisionlog.Record{ID: "legacy", Time: now, Generation: e.Generation, Mode: "isolated-lab", Kind: decisionlog.KindFinal, PrincipalUID: &uid, Decision: &decisionlog.Decision{Action: "allow", Source: "rule", Reason: "old"}})
	cases := []struct {
		name, reason, state string
		modify              func(*identity.Attribution)
	}{
		{"matching", "matched", "blocked", func(a *identity.Attribution) {}},
		{"different", "owner_instance_mismatch", "allowed", func(a *identity.Attribution) { a.Owners[0].Start += "1" }},
		{"unavailable", "ownership_indeterminate", "blocked", func(a *identity.Attribution) {
			a.VisibilityComplete = false
			a.Owners[0].Start = ""
			a.Sockets[0].Cookie = ""
			a.Sockets[0].Inode = 0
		}},
		{"inactive", "ownership_indeterminate", "blocked", func(a *identity.Attribution) { h.Close() }},
	}
	ids := map[string]string{}
	for _, tc := range cases {
		a := identity.Attribution{Application: &p.Application, Owners: []identity.Process{p}, Sockets: []identity.Socket{{Cookie: "0102030405060708", Inode: 12345}}, VisibilityComplete: true, Fingerprint: tc.name}
		tc.modify(&a)
		e.Resolve = func(identity.Flow) identity.Attribution { return a }
		e.mu.Lock()
		baseline, baselineRule, _ := e.evaluateLocked(e.rules, f, a, now)
		e.mu.Unlock()
		v := e.Observe(f, tc.name)
		if baseline != map[string]string{"blocked": "block", "allowed": "allow"}[tc.state] || v.Rule != baselineRule {
			t.Fatalf("%s: traced verdict differs from ordinary evaluator: %s/%s vs %s", tc.name, baseline, baselineRule, v.Rule)
		}
		if v.State != tc.state {
			t.Fatalf("%s verdict %s", tc.name, v.State)
		}
		ids[tc.name] = v.ID
		verdict := VerdictDropped
		if tc.state == "allowed" {
			verdict = VerdictAccepted
		}
		e.RecordPacketOutcome(v, verdict, nil)
	}
	l.Close()
	e.Decisions, err = decisionlog.Open(path, "reader", "isolated-lab", false)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Decisions.Close()
	socket, _ := filepath.Abs(filepath.Join(dir, "s"))
	srv, err := Serve(socket, e, true)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	response, err := Call(socket, Request{Version: 1, Operation: "decision-log", DecisionQuery: json.RawMessage(`{"limit":20}`)})
	if err != nil || response.Error != "" {
		t.Fatalf("API: %+v %v", response, err)
	}
	found := map[string]bool{}
	for _, record := range response.DecisionLog.Records {
		if record.ID == "legacy" {
			if record.ProcessEvaluation != nil {
				t.Fatal("old record changed")
			}
			found["legacy"] = true
			continue
		}
		for _, tc := range cases {
			if record.RequestID == ids[tc.name] {
				d := record.ProcessEvaluation
				if d == nil || len(d.Rules) != 1 || d.Rules[0].Reason != tc.reason || d.Rules[0].Version != "7" || d.Rules[0].HandleState != map[bool]string{true: "unavailable", false: "active"}[tc.name == "inactive"] {
					t.Fatalf("%s: %+v", tc.name, d)
				}
				if record.Decision.Action != map[string]string{"blocked": "block", "allowed": "allow"}[tc.state] {
					t.Fatal(record.Decision)
				}
				if tc.reason == "ownership_indeterminate" && (d.Outcome != "ownership_indeterminate" || !strings.Contains(record.Decision.Reason, "ownership")) {
					t.Fatalf("indeterminate decision not explained: %+v %+v", record.Decision, d)
				}
				if tc.name == "unavailable" {
					if d.SocketCookie != nil || d.SocketInode != nil || d.OwnerStartTicks != nil {
						t.Fatalf("invented evidence: %+v", d)
					}
				} else if d.SocketCookie == nil || *d.SocketCookie != "0102030405060708" || d.SocketInode == nil || *d.SocketInode != 12345 || d.OwnerPID == nil || *d.OwnerPID != p.PID {
					t.Fatal(d)
				}
				detail, err := Call(socket, Request{Version: 1, Operation: "decision-log-get", DecisionID: record.ID})
				if err != nil || detail.DecisionRecord == nil || detail.DecisionRecord.ProcessEvaluation == nil {
					t.Fatal(detail, err)
				}
				if tc.name == "different" {
					raw, _ := json.Marshal(record)
					t.Logf("LAB example: %s", raw)
				}
				found[tc.name] = true
			}
		}
	}
	for _, name := range []string{"matching", "different", "unavailable", "inactive", "legacy"} {
		if !found[name] {
			t.Fatalf("missing %s: %+v", name, response.DecisionLog)
		}
	}
	foreign, err := e.Decisions.Query(decisionlog.Query{}, p.UID+1, false)
	if err != nil || len(foreign.Records) != 0 {
		t.Fatalf("foreign visibility: %+v %v", foreign, err)
	}
}
