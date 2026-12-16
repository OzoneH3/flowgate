package daemon

import (
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"testing"
	"time"
)

func holdZones(t *testing.T, other string) identity.NetworkZones {
	t.Helper()
	z, err := identity.NewNetworkZones([]string{other}, []string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func answerUDP(t *testing.T, choice string) (*queueFixture, identity.Flow, Event) {
	t.Helper()
	x := newQueueFixture(t)
	x.e.Timeout = 8 * time.Second
	x.e.Zones = holdZones(t, "10.0.0.0/24")
	f, v := x.flow(t, x.proc(42, "10", 1000), "udp", "10.0.0.1:40001", "192.0.2.12:443", "udp")
	if v.State != "awaiting-decision" || v.Flow.NetworkScope.Zone != "internet" {
		t.Fatal(v.State, v.Flow.NetworkScope)
	}
	if _, err := x.e.Decide(v.ID, "allow", choice, 1000, false); err != nil {
		t.Fatal(err)
	}
	return x, f, v
}

// Zone publication may schedule another settlement after it returns. Wait
// before mutating this fixture's fake clock or rules without the engine lock.
func waitRememberedSettlement(t *testing.T, e *Engine) {
	t.Helper()
	stop := time.Now().Add(2 * time.Second)
	for !e.settleIdle() {
		if time.Now().After(stop) {
			t.Fatal("outstanding zone settlement")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRememberedHoldOnZoneRefresh(t *testing.T) {
	for _, scope := range []string{"application", "persistent"} {
		for _, path := range []string{"publish", "refresh", "in-flight"} {
			t.Run(scope+"/"+path, func(t *testing.T) {
				x, f, v := answerUDP(t, scope)
				e := x.e
				next := holdZones(t, "10.0.1.0/24")
				lookup := func() string { return e.RetainedState(v.ID, v.Attribution.Fingerprint) }
				if path == "in-flight" {
					entered, release := slowResolver(e, f, v.Attribution)
					result := make(chan string, 1)
					go func() { result <- lookup() }()
					select {
					case <-entered:
					case <-time.After(2 * time.Second):
						close(release)
						t.Fatal("lookup did not revalidate")
					}
					err := e.PublishNetworkZones(next, func() {})
					close(release)
					if state := <-result; state != "allow" || err != nil {
						t.Fatal(state, err)
					}
				} else {
					if path == "refresh" {
						e.ZoneSource = func() identity.NetworkZones { return next }
					} else if err := e.PublishNetworkZones(next, func() {}); err != nil {
						t.Fatal(err)
					}
					if state := lookup(); state != "allow" {
						t.Fatal(state)
					}
				}
				// A second packet in the original bounded queue is checked independently.
				if state := lookup(); state != "allow" {
					t.Fatal(state)
				}
				if z := e.CurrentZones(); z.Revision != next.Revision {
					t.Fatal("old classification retained")
				}
				waitRememberedSettlement(t, e)
				*x.now = v.Deadline
				if state := lookup(); state != "drop" {
					t.Fatal("revived expired packet", state)
				}
				if fresh := e.Observe(f, "udp"); fresh.State != "allowed" {
					t.Fatal("lost saved permission", fresh.State)
				}
			})
		}
	}
}

func TestRememberedHoldCannotOverridePolicyOrIdentity(t *testing.T) {
	for _, scenario := range []string{"block", "ask", "delete", "rule change", "replacement", "zone", "unknown", "timeout", "wrong fingerprint", "mark discarded", "reset", "expired rule", "new event"} {
		t.Run(scenario, func(t *testing.T) {
			x, f, v := answerUDP(t, "application")
			e := x.e
			next := holdZones(t, "10.0.1.0/24")
			fp := v.Attribution.Fingerprint
			if scenario == "zone" {
				next, _ = identity.NewNetworkZones([]string{"192.0.2.0/24"}, nil)
			}
			if scenario == "unknown" {
				next = identity.DefaultNetworkZones()
			}
			if scenario == "rule change" {
				e.rules[0].Version++
			}
			if scenario == "timeout" {
				*x.now = v.Deadline
			}
			if scenario == "mark discarded" {
				e.events[f.Key()+"|udp"].discardHeldDatagrams = true
			}
			if err := e.PublishNetworkZones(next, func() {}); err != nil {
				t.Fatal(err)
			}
			waitRememberedSettlement(t, e)
			switch scenario {
			case "block", "ask":
				e.rules[0].Action = scenario
			case "delete":
				e.rules = nil
			case "replacement":
				x.ended[f.Local.String()+">"+f.Remote.String()] = true
			case "wrong fingerprint":
				fp += "?"
			case "reset":
				if err := e.SetRules(nil); err != nil {
					t.Fatal(err)
				}
			case "expired rule":
				e.rules[0].Expires = x.now.Add(-time.Millisecond)
			case "new event":
				a := v.Attribution
				a.Fingerprint += "different"
				if got := e.ObserveResolved(f, "udp", a); got.ID == v.ID {
					t.Fatal("reused old event")
				}
			}
			if state := e.RetainedState(v.ID, fp); state != "drop" {
				t.Fatalf("expected refusal, got %s", state)
			}
		})
	}
}

func TestRememberedHoldNeverKeepsImmediateHistoryOrDiscardedOnce(t *testing.T) {
	for _, action := range []string{"allow", "ask", "block"} {
		t.Run(action, func(t *testing.T) {
			x := newQueueFixture(t)
			e := x.e
			e.Zones = holdZones(t, "10.0.0.0/24")
			e.rules = []policy.Rule{{ID: "all", Version: 1, Schema: 2, Action: action, Executable: "/opt/app", Filter: policy.Filter{Application: "app", Revision: "rev", UID: 1000, Direction: "outgoing", Protocol: "*", RemoteAddress: "*"}}}
			f, v := x.flow(t, x.proc(43, "11", 1000), "udp", "10.0.0.1:40111", "192.0.2.2:443", "udp")
			if action == "ask" {
				decided, err := e.Decide(v.ID, "allow", "once", 1000, false)
				if err != nil || !decided.discardHeldDatagrams {
					t.Fatal("expected queued discard", err)
				}
			}
			if err := e.PublishNetworkZones(holdZones(t, "10.0.1.0/24"), func() {}); err != nil {
				t.Fatal(err)
			}
			if state := e.RetainedState(v.ID, v.Attribution.Fingerprint); state != "drop" {
				t.Fatal(state)
			}
			if action == "ask" && e.Observe(f, "udp").State != "allowed" {
				t.Fatal("later Once lost")
			}
		})
	}
}
