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

func TestTimedReportedWineConsent(t *testing.T) {
	x := newQueueFixture(t)
	e := x.e
	e.Zones, _ = identity.NewNetworkZones(nil, []string{"198.51.100.0/24"})
	report := identity.WineConnectionReport{Application: identity.Application{Key: "alpha", Revision: "v1", Executable: "/games/alpha.exe", Kind: "wine", Prefix: "/a"}, UID: 1000, Generation: "wine-a", BrokerPID: 70, BrokerStart: "10", Cookie: "first", Row: identity.WindowsOwner{PID: 4, Created: 111}}
	observe := func(local, remote string, r identity.WineConnectionReport) Event {
		f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:"+local, remote)
		f.NetNS = "test-net"
		r.Cookie = local
		a := identity.Attribution{Fingerprint: local, ReportedWine: &r, ReasonCode: identity.ReasonProcessVisibilityIncomplete}
		x.owners[f.Local.String()+">"+f.Remote.String()] = a
		return e.Observe(f, local)
	}
	first := observe("3000", "198.51.100.2:443", report)
	held := observe("3001", "198.51.100.3:443", report)
	if first.ID == held.ID || first.RequestGroup != held.RequestGroup {
		t.Fatal("simultaneous retries must share one presentation group and keep distinct decision IDs")
	}
	other := report
	other.Row.Created++
	if foreign := observe("3010", "198.51.100.3:443", other); foreign.RequestGroup == first.RequestGroup {
		t.Fatal("different Wine process grouped")
	}
	if otherPort := observe("3011", "198.51.100.3:8443", report); otherPort.RequestGroup == first.RequestGroup {
		t.Fatal("different service grouped")
	}
	if first.ScopePreviews[wineRetriesScope] == "" {
		t.Fatal("missing temporary choice", first.Flow.NetworkScope)
	}
	if _, err := e.Decide(first.ID, "allow", wineRetriesScope, 1000, false); err != nil {
		t.Fatal(err)
	}
	if got := e.RetainedState(held.ID, "3001"); got != "allow" {
		t.Fatal("already waiting", got)
	}
	if next := observe("3002", "198.51.100.4:443", report); next.State != "allowed" {
		t.Fatal(next.State)
	}
	for _, change := range []func(*identity.WineConnectionReport){
		func(r *identity.WineConnectionReport) { r.Row.Created++ }, func(r *identity.WineConnectionReport) { r.Row.PID++ }, func(r *identity.WineConnectionReport) { r.Generation = "other" }, func(r *identity.WineConnectionReport) { r.Application.Prefix = "/b" }, func(r *identity.WineConnectionReport) { r.Application.Key = "beta" }, func(r *identity.WineConnectionReport) { r.UID++ }, func(r *identity.WineConnectionReport) { r.Application.Revision = "v2" },
	} {
		different := report
		change(&different)
		if v := observe("3003", "198.51.100.2:443", different); v.State != "awaiting-decision" {
			t.Fatal("inherited consent", different)
		}
	}
	if v := observe("3004", "198.51.100.2:8443", report); v.State != "awaiting-decision" {
		t.Fatal("different service", v.State)
	}
	e.rules = []policy.Rule{{ID: "block", Action: "block", Filter: policy.Filter{UID: 1000, Application: "alpha", Revision: "v1", Direction: "outgoing", Protocol: "tcp"}}}
	if v := observe("3005", "198.51.100.2:443", report); v.State != "blocked" || v.Rule != "block" {
		t.Fatal("configured Block lost", v.Rule)
	}
	if v := e.RetainedState(held.ID, "3001"); v != "drop" {
		t.Fatal("retained Block lost", v)
	}
	e.rules = nil
	*x.now = x.now.Add(5 * time.Minute)
	if v := observe("3006", "198.51.100.2:443", report); v.State != "awaiting-decision" || v.RequestGroup == first.RequestGroup {
		t.Fatal("consent outlived five minutes")
	}
}
