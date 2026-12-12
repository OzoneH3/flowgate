package daemon

import (
	"errors"
	"testing"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

// A click only commits a rule. The retained worker must first reconfirm
// ownership and policy. A later fresh datagram must see that same rule too.
func TestRememberedUDPStartsTrackingOnlyAfterRecheck(t *testing.T) {
	for _, tc := range []string{"remember", "later datagram", "once", "block", "cookie replaced", "superseded", "failed save"} {
		t.Run(tc, func(t *testing.T) {
			e, s, f, a, m := wineGrantFixture(t)
			delete(s.flows, f.flow.Key())
			e.rules = nil
			e.SaveRules = func([]policy.Rule) error {
				if tc == "failed save" {
					return errors.New("write refused")
				}
				return nil
			}
			e.Resolve = func(identity.Flow) identity.Attribution { return a }
			request := e.ObserveResolved(f.flow, "udp", a)
			if request.State != "awaiting-decision" || len(s.flows) != 0 {
				t.Fatal(request.State, request.Reason)
			}
			action, scope := "allow", "persistent"
			if tc == "once" {
				scope = "once"
			}
			if tc == "block" {
				action = "block"
			}
			_, err := e.Decide(request.ID, action, scope, 1000, false)
			if len(s.flows) != 0 || len(m.values) != 0 {
				t.Fatal("click published a grant")
			}
			if tc == "failed save" {
				if err == nil || len(e.rules) != 0 {
					t.Fatal("unexpected saved rule")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "later datagram":
				next := e.ObserveResolved(f.flow, "udp", a)
				if next.State != "allowed" || next.decided == nil || next.decided.Action != "allow" || len(s.flows) != 1 {
					t.Fatal("reused explicit decision lost saved rule")
				}
				return
			case "cookie replaced":
				a.Fingerprint = "changed"
			case "superseded":
				e.rules[0].Action = "block"
			}
			state := e.RetainedState(request.ID, request.Attribution.Fingerprint)
			want := "drop"
			if tc == "remember" || tc == "once" {
				want = "allow"
			}
			if state != want || (len(s.flows) == 1) != (tc == "remember") || len(m.values) != 0 {
				t.Fatalf("state=%s tracked=%d grants=%d", state, len(s.flows), len(m.values))
			}
		})
	}
}
