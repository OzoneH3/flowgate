package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
)

// Exercise the actual authenticated Unix API without starting enforcement.
func TestControlSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "tui-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "c")
	e := daemon.New(30 * time.Second)
	e.LocalPeer = nil
	e.Mode = "isolated-lab"
	e.Resolve = func(f identity.Flow) identity.Attribution {
		a := identity.Application{Name: "Preview", Kind: "native", Executable: "/opt/preview", Key: "native:preview", Revision: "v1"}
		p := identity.Process{UID: uint32(os.Getuid()), PID: 4900, Start: "10", Executable: a.Executable, Application: a}
		return identity.Attribution{Status: "directly-associated", VisibilityComplete: true, Application: &a, Owners: []identity.Process{p}, Fingerprint: "fixture-" + f.Key()}
	}
	for i, dir := range []string{"outgoing", "incoming"} {
		f, err := identity.ParseFlow("tcp", dir, fmt.Sprintf("192.0.2.10:%d", 49001+i), "203.0.113.25:443")
		if err != nil {
			t.Fatal(err)
		}
		if v := e.Observe(f, fmt.Sprint(i)); v.State != "awaiting-decision" {
			t.Fatalf("fixture %v", v.State)
		}
	}
	l, err := daemon.Serve(path, e, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := newClient(path)
	var m model
	receive := func(op string) {
		t.Helper()
		select {
		case v := <-c.results:
			if v.err != nil || v.query.Operation != op {
				t.Fatalf("%s: %v", v.query.Operation, v.err)
			}
			if op == "list" {
				if len(v.reply.Rules) != 0 {
					t.Fatal("unexpected saved rule")
				}
				// This test steps list and decide manually.
				v.reply.Capabilities = nil
			}
			c.apply(&m, v, time.Now())
		case <-time.After(4 * time.Second):
			t.Fatal("no reply to", op)
		}
	}
	c.refresh()
	receive("list")
	if !m.canDecide || len(m.pending) != 2 {
		t.Fatal("missing requests or authority")
	}
	for i, action := range []string{"allow", "block"} {
		m.openCard(0)
		m.choice = i + 1
		tx := m.submit(time.Now())
		if tx == nil || tx.request.Action != action {
			t.Fatal("wrong submission")
		}
		c.send(tx.request)
		receive("decide")
		if !strings.Contains(m.note, "once") {
			t.Fatal(m.note)
		}
		receive("list")
		if len(m.pending) != 1-i {
			t.Fatal("wrong remaining requests")
		}
	}
	events := e.List(uint32(os.Getuid()), false)
	if len(events) != 2 {
		t.Fatal("missing decisions")
	}
	for _, v := range events {
		if v.Flow.Direction == "outgoing" && v.State != "allowed" || v.Flow.Direction == "incoming" && v.State != "blocked" {
			t.Fatal("wrong target", v.State, v.Flow)
		}
	}
}

func TestWakeIsOnlyAHint(t *testing.T) {
	now := time.Now()
	m := model{live: true, generation: "current"}
	c := client{reading: true, waiting: true, revision: "100"}
	v := result{query: daemon.Request{Operation: "pending-wait"}, reply: daemon.Response{
		Version: 1, Generation: "other", ReadOnly: true, Capabilities: []string{daemon.PendingWakeCapability}, SnapshotRevision: "101", Events: requests(now).Events,
	}, started: now}
	c.apply(&m, v, now)
	if c.again || len(m.pending) > 0 {
		t.Fatal("accepted a hint from a different generation")
	}
	v.reply.Generation = m.generation
	c.apply(&m, v, now)
	if !c.again || len(m.pending) > 0 || m.sending != nil {
		t.Fatal("only a fresh list can present a request")
	}
}
