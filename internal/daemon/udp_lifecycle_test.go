package daemon

import (
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestRememberedHoldOnSingleRuleMutation(t *testing.T) {
	for _, op := range []string{"save", "disable", "enable", "delete", "own-disable", "own-delete"} {
		t.Run(op, func(t *testing.T) {
			x, f, v := answerUDP(t, "application")
			e := x.e
			r := e.rules[0]
			if op != "own-disable" && op != "own-delete" {
				r.ID = "user:second"
				r.Filter.Application = "other"
				r.Executable = "/opt/other"
				r.Disabled = op == "enable"
				e.rules = append(e.rules, r)
			}
			var err error
			switch op {
			case "save":
				r.Action = "block"
				_, _, err = e.EditRule(r.ID, "", &r.Version, r, 1000, false, true)
			case "delete", "own-delete":
				_, err = e.DeleteRule(e.Generation, r.ID, &r.Version, 1000, false)
			case "enable":
				err = e.ChangeRule(e.Generation, r.ID, "enable", &r.Version, 1000, false)
			default:
				err = e.ChangeRule(e.Generation, r.ID, "disable", &r.Version, 1000, false)
			}
			if err != nil {
				t.Fatal(err)
			}
			waitRememberedSettlement(t, e)
			state := e.RetainedState(v.ID, v.Attribution.Fingerprint)
			next := e.Observe(f, "udp")
			t.Logf("operation=%s retained=%s next=%s", op, state, next.State)
			if op == "own-disable" || op == "own-delete" {
				if state != "drop" {
					t.Fatal("own restriction lost")
				}
			} else if state != "allow" {
				t.Errorf("unrelated change lost original")
			}
		})
	}
}
func TestReceiverInterfaceObservation(t *testing.T) {
	e, _, _, _ := fixture()
	f := identity.Flow{Direction: "incoming", Protocol: "udp", NetNS: "n", Interface: 7, Local: netip.MustParseAddrPort("192.0.2.1:7777"), Remote: netip.MustParseAddrPort("192.0.2.2:5555")}
	a := identity.Attribution{Status: "directly-associated", Fingerprint: "holder", VisibilityComplete: true, Sockets: []identity.Socket{{Protocol: "udp", NetNS: f.NetNS, Inode: 1, UID: 11, Local: netip.MustParseAddrPort("0.0.0.0:7777"), Cookie: "0100000000000000"}}, Owners: []identity.Process{{PID: 7, UID: 11, Start: "1"}}, Application: &identity.Application{Key: "holder", Revision: "build", Kind: "native"}}
	rule := policy.Rule{Schema: 2, ID: "selected", Version: 1, Action: "allow", Filter: policy.Filter{Application: "holder", Revision: "build", UID: 11, Direction: "incoming", Protocol: "udp", RemoteAddress: "*"}}
	if err := e.SetRules([]policy.Rule{rule}); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []uint32{7, 7, 8} {
		f.Interface = idx
		if _, ok := receiveCookie(f, a); !ok {
			t.Fatal("invalid receiver")
		}
		ev := e.ObserveResolved(f, "udp", a)
		t.Logf("interface=%d event=%d action=%s rule=%s", idx, ev.Flow.Interface, ev.State, ev.Rule)
		if ev.State != "allowed" || ev.Flow.Interface != f.Interface {
			t.Errorf("event not current")
		}
	}

	// A saved answer can still have pending datagrams on the original
	// device. An independent match must leave their lookup ID intact.
	e.mu.Lock()
	key := f.Key() + "|udp"
	saved := e.events[key]
	saved.historyOnly = false
	e.mu.Unlock()
	f.Interface = 8
	fresh := e.ObserveResolved(f, "udp", a)
	if fresh.State != "allowed" || fresh.Flow.Interface != 8 || fresh.ID == saved.ID || e.events[key] != saved || saved.Flow.Interface != 7 {
		t.Fatal("lost saved answer or current interface", fresh.State)
	}
	// Non-history decisions stay bound to the original interface. A
	// mismatched request neither consumes nor replaces the original event.
	for _, state := range []string{"awaiting-decision", "blocked", "allowed"} {
		e, _, _, _ := fixture()
		f.Interface = 7
		first := e.ObserveResolved(f, "udp", a)
		if first.State != "awaiting-decision" {
			t.Fatal(first)
		}
		if state != "awaiting-decision" {
			e.mu.Lock()
			old := e.events[f.Key()+"|udp"]
			old.State = state
			old.Rule = "once:" + first.ID
			e.mu.Unlock()
		}
		// Different evaluation on the other device must not overwrite
		// the original. Model a rule match there by switching the rule list.
		e.mu.Lock()
		e.rules = []policy.Rule{rule}
		e.mu.Unlock()
		f.Interface = 8
		different := e.ObserveResolved(f, "udp", a)
		if different.State != "blocked" || e.events[key].ID != first.ID {
			t.Errorf("%s overwritten by another interface", state)
		}
		e.mu.Lock()
		e.rules = nil
		e.mu.Unlock()
		other := e.ObserveResolved(f, "udp", a)
		if other.State != "blocked" || other.Flow.Interface != 8 || other.ID == first.ID {
			t.Fatal(other)
		}
		f.Interface = 7
		back := e.ObserveResolved(f, "udp", a)
		if back.ID != first.ID || back.State != state || back.Flow.Interface != 7 {
			t.Fatal(back)
		}
	}
}

func TestReceiverSecondInterfaceAfterSavedAnswer(t *testing.T) {
	for _, way := range []string{"edited", "reviewed"} {
		t.Run(way, func(t *testing.T) {
			e, f, _, now := fixture()
			e.SaveRules = func([]policy.Rule) error { return nil }
			*now = time.Now()
			f.Interface = 7
			v := e.Observe(f, "udp")
			if v.State != "awaiting-decision" {
				t.Fatal(v.State)
			}
			var saved policy.Rule
			var err error
			if way == "edited" {
				saved, _, err = e.EditRule("", v.ID, nil, policy.Rule{Priority: 100, Action: "allow", Filter: *v.RememberedFilter, Expires: now.Add(time.Hour)}, 1000, false, true)
			} else {
				p, perr := e.PreviewDecision(e.Generation, v.ID, "allow", "application", "any", e.Zones.Revision, 1000, false)
				if perr != nil {
					t.Fatal(perr)
				}
				_, saved, _, err = e.DecideReviewed(e.Generation, v.ID, "allow", p.Scope, "any", p.ZoneRevision, p.Token, 1000, false)
			}
			if err != nil {
				t.Fatal(err)
			}
			// Keep the mock event's clock fixed during observations.
			path := filepath.Join(t.TempDir(), "decisions.db")
			l, err := decisionlog.Open(path, e.Generation, e.Mode, true)
			if err != nil {
				t.Fatal(err)
			}
			e.Decisions = l
			f.Interface = 8
			for range 4 {
				a := e.Observe(f, "udp")
				e.RecordPacketOutcome(a, VerdictAccepted, nil)
				if a.State != "allowed" || a.Flow.Interface != 8 || a.Rule != saved.ID || a.ID == v.ID {
					t.Errorf("second interface: %s (%s)", a.State, a.Reason)
				}
			}
			e.Decisions = nil
			if rs := records(t, e, l, path); len(rs) != 1 {
				t.Errorf("second interface logged %d times", len(rs))
			}
			if e.RetainedState(v.ID, v.Attribution.Fingerprint) != "allow" {
				t.Fatal("original lost")
			}
			if err = e.ChangeRule(e.Generation, saved.ID, "disable", &saved.Version, 1000, false); err != nil {
				t.Fatal(err)
			}
			if e.Observe(f, "udp").State == "allowed" {
				t.Fatal("disabled rule reused")
			}
		})
	}
}
