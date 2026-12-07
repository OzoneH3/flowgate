package daemon

import (
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

func TestReportedWineConnectionChoice(t *testing.T) {
	for _, effect := range []string{"allow", "block", "timeout", "replacement", "competing", "new-block", "persistent", "other-user"} {
		t.Run(effect, func(t *testing.T) {
			x := newQueueFixture(t)
			e := x.e
			f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:2345", "198.51.100.2:443")
			app := identity.Application{Key: "alpha", Revision: "v1", Executable: "/games/alpha.exe", Kind: "wine", Prefix: "/prefix/a"}
			a := identity.Attribution{Status: "unidentified", ReasonCode: identity.ReasonProcessVisibilityIncomplete, Fingerprint: "original", ReportedWine: &identity.WineConnectionReport{Application: app, UID: 1000, Generation: "wine-a", Cookie: "cookie-a"}}
			key := f.Local.String() + ">" + f.Remote.String()
			x.owners[key] = a
			rule := policy.Rule{ID: "stored", Action: "allow", Filter: policy.Filter{Application: "alpha", Revision: "v1", UID: 1000, Direction: "outgoing", Protocol: "tcp"}}
			e.rules = []policy.Rule{rule}
			v := e.Observe(f, "token")
			if v.State != "awaiting-decision" || v.ScopePreviews["once"] == "" || len(v.ScopePreviews) != 1 || v.RequestGroup != v.ID {
				t.Fatalf("bad prompt %s %s %#v", v.State, v.Rule, v.ScopePreviews)
			}
			if r := e.RetainedState(v.ID, a.Fingerprint); r != "pending" {
				t.Fatal(r)
			}
			choice, scope, uid := "allow", "once", uint32(1000)
			switch effect {
			case "block":
				choice = "block"
			case "timeout":
				*x.now = x.now.Add(2 * time.Minute)
			case "replacement":
				other := a
				other.Fingerprint = "replacement"
				x.owners[key] = other
			case "new-block":
				rule.Action = "block"
				e.rules = []policy.Rule{rule}
			case "persistent":
				scope = "persistent"
			case "other-user":
				uid++
			}
			_, err := e.Decide(v.ID, choice, scope, uid, false)
			if effect == "allow" || effect == "competing" || effect == "block" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatalf("accepted %s", effect)
			}
			state := e.RetainedState(v.ID, a.Fingerprint)
			if effect == "allow" || effect == "competing" {
				if state != "allow" {
					t.Fatalf("held packet %s", state)
				}
				if _, err := e.Decide(v.ID, "allow", "once", 1000, false); err == nil {
					t.Fatal("duplicate click")
				}
				if fresh := e.Observe(f, "new-connection"); fresh.State != "awaiting-decision" || fresh.ID == v.ID {
					t.Fatal("token reused")
				}
				rival, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:2346", "198.51.100.2:443")
				x.owners[rival.Local.String()+">"+rival.Remote.String()] = a
				if v2 := e.Observe(rival, "token"); v2.State != "awaiting-decision" || e.RetainedState(v2.ID, a.Fingerprint) != "pending" {
					t.Fatal("competing flow admitted")
				}
			} else if state == "allow" {
				t.Fatal("unexpected admission")
			}
			if len(e.rules) != 1 {
				t.Fatal("rule inventory changed")
			}
		})
	}
}
