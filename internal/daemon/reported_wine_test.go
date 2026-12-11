package daemon

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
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
	for _, scope := range []string{wineRetriesScope, wineProcessScope} {
		t.Run(scope, func(t *testing.T) { testTemporaryReportedWineConsent(t, scope) })
	}
}
func testTemporaryReportedWineConsent(t *testing.T, scope string) {
	x := newQueueFixture(t)
	e := x.e
	e.Zones, _ = identity.NewNetworkZones(nil, []string{"198.51.100.0/24"})
	report := identity.WineConnectionReport{UnreadableHolderTable: true, TemporaryOnly: true, Application: identity.Application{Revision: "v1", Executable: "/games/alpha.exe", Kind: "wine", Prefix: "/a"}, UID: 1000, Generation: "wine-a", BrokerPID: 70, BrokerStart: "10", Cookie: "first", Row: identity.WindowsOwner{PID: 4, Created: 111}}
	report.Application.Key = identity.ApplicationKey(report.UID, report.Application)
	observe := func(local, remote string, r identity.WineConnectionReport) Event {
		f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:"+local, remote)
		f.NetNS = "test-net"
		r.Cookie = local
		a := identity.Attribution{Fingerprint: local, ReportedWine: &r, ReasonCode: identity.ReasonProcessVisibilityIncomplete}
		if r.ExistingConsentOnly {
			a = wineProcessObservation(f, r)
		}
		x.owners[f.Local.String()+">"+f.Remote.String()] = a
		return e.Observe(f, local)
	}
	// The login path has complete holder bookends but lacks Linux PE corroboration.
	// An existing process grant is the only permission these reports may consume.
	login := report
	login.TemporaryOnly, login.UnreadableHolderTable, login.ExistingConsentOnly = false, false, true
	if got := observe("2999", "198.51.100.2:443", login); got.State != "awaiting-decision" || got.ScopePreviews[wineProcessScope] == "" || got.ScopePreviews[wineRememberScope] != "" {
		t.Fatal("missing explicit process consent", got.State, got.ScopePreviews)
	}
	first := observe("3000", "198.51.100.2:443", report)
	held := observe("3001", "198.51.100.3:443", report)
	if first.ID == held.ID || first.RequestGroup != held.RequestGroup {
		t.Fatal("simultaneous retries must share one presentation group and keep distinct decision IDs")
	}
	// Under a burst, each connection keeps its own fingerprint and verdict.
	var waiting []Event
	for i := 0; i < 54; i++ {
		if i%10 == 0 {
			*x.now = x.now.Add(time.Second)
		}
		v := observe(strconv.Itoa(4000+i), "198.51.100.3:443", report)
		if v.RequestGroup != first.RequestGroup {
			t.Fatal("split retry group", i)
		}
		waiting = append(waiting, v)
	}
	other := report
	other.Row.Created++
	if foreign := observe("3010", "198.51.100.3:443", other); foreign.RequestGroup == first.RequestGroup {
		t.Fatal("different Wine process grouped")
	}
	if otherPort := observe("3011", "198.51.100.3:8443", report); otherPort.RequestGroup == first.RequestGroup {
		t.Fatal("different service grouped")
	}
	if first.ScopePreviews[scope] == "" || first.ScopePreviews[wineRememberScope] != "" {
		t.Fatal("missing temporary choice", first.Flow.NetworkScope)
	}
	if _, err := e.Decide(first.ID, "allow", scope, 1000, false); err != nil {
		t.Fatal(err)
	}
	if view := e.listEventLocked(&held, *x.now); view.State != "rechecking" {
		t.Fatal("duplicate actionable prompt", view.State)
	}
	if got := e.RetainedState(held.ID, "3001"); got != "allow" {
		t.Fatal("already waiting", got)
	}
	for _, v := range waiting {
		if e.listEventLocked(&v, *x.now).State != "rechecking" || e.RetainedState(v.ID, v.Attribution.Fingerprint) != "allow" {
			t.Fatal("covered socket needed another decision", v.ID)
		}
	}
	if next := observe("3002", "198.51.100.4:443", report); next.State != "allowed" {
		t.Fatal(next.State)
	}
	if got := observe("3030", "198.51.100.2:443", login); got.State != "allowed" || got.Rule != wineRetryPrefix+first.ID {
		t.Fatal("approved process lost on login socket", got.State, got.Rule)
	}
	for _, change := range []func(*identity.WineConnectionReport){
		func(r *identity.WineConnectionReport) { r.ConnectionOnly = true }, func(r *identity.WineConnectionReport) { r.Row.Created++ }, func(r *identity.WineConnectionReport) { r.Row.PID++ }, func(r *identity.WineConnectionReport) { r.Generation = "other" }, func(r *identity.WineConnectionReport) { r.Application.Prefix = "/b" }, func(r *identity.WineConnectionReport) { r.Application.Key = "beta" }, func(r *identity.WineConnectionReport) { r.UID++ }, func(r *identity.WineConnectionReport) { r.Application.Revision = "v2" },
	} {
		separate := login
		change(&separate)
		if got := observe("3031", "198.51.100.2:443", separate); got.State != "blocked" && got.State != "awaiting-decision" {
			t.Fatal("login permission transferred", separate, got.State)
		}
		different := report
		change(&different)
		if v := observe("3003", "198.51.100.2:443", different); v.State != "awaiting-decision" {
			t.Fatal("inherited consent", different)
		}
	}
	if v := observe("3004", "198.51.100.2:8443", report); v.State != "awaiting-decision" {
		t.Fatal("different service", v.State)
	}
	e.rules = []policy.Rule{{ID: "block", Action: "block", Filter: policy.Filter{UID: 1000, Application: report.Application.Key, Revision: "v1", Direction: "outgoing", Protocol: "tcp"}}}
	if got := observe("3032", "198.51.100.2:443", login); got.State != "blocked" || got.Rule != "block" {
		t.Fatal("configured Block lost on login connection", got)
	}
	if v := observe("3005", "198.51.100.2:443", report); v.State != "blocked" || v.Rule != "block" {
		t.Fatal("configured Block lost", v.Rule)
	}
	if v := e.RetainedState(held.ID, "3001"); v != "drop" {
		t.Fatal("retained Block lost", v)
	}
	e.rules = nil
	*x.now = x.now.Add(5 * time.Minute)
	if scope == wineProcessScope {
		*x.now = x.now.Add(12 * time.Hour)
		if v := observe("3033", "198.51.100.2:443", login); v.State != "allowed" {
			t.Fatal("live login process lost its grant", v.State)
		}
		login.Row.Created++
		if v := observe("3034", "198.51.100.2:443", login); v.State != "awaiting-decision" {
			t.Fatal("relaunched login process inherited the grant", v.State)
		}
		if v := observe("3006", "198.51.100.2:443", report); v.State != "allowed" {
			t.Fatal("running process lost consent", v.State)
		}
		report.Row.Created++
		if v := observe("3012", "198.51.100.2:443", report); v.State != "awaiting-decision" {
			t.Fatal("relaunched process inherited consent", v.State)
		}
		return
	}
	if v := observe("3033", "198.51.100.2:443", login); v.State != "awaiting-decision" {
		t.Fatal("login approval outlived five minutes", v.State)
	}
	if v := observe("3006", "198.51.100.2:443", report); v.State != "awaiting-decision" || v.RequestGroup == first.RequestGroup {
		t.Fatal("consent outlived five minutes")
	}
}

func TestSavedWineConsentSurvivesRelaunch(t *testing.T) {
	x := newQueueFixture(t)
	e := x.e
	e.Zones, _ = identity.NewNetworkZones(nil, []string{"198.51.100.0/24"})
	app := identity.Application{Revision: "v1", Executable: "/games/alpha.exe", Kind: "wine", Prefix: "/a"}
	report := identity.WineConnectionReport{Application: app, UID: 1000, Generation: "gen", BrokerPID: 70, BrokerStart: "10", Cookie: "one", Row: identity.WindowsOwner{PID: 4, Created: 111}}
	observe := func(local, remote string, r identity.WineConnectionReport) Event {
		f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:"+local, remote)
		f.NetNS = "test-net"
		r.Application.Key = identity.ApplicationKey(r.UID, r.Application)
		if r.Cookie != "" {
			r.Cookie = local
		}
		a := identity.Attribution{Fingerprint: local, ReportedWine: &r, ReasonCode: identity.ReasonProcessVisibilityIncomplete}
		x.owners[f.Local.String()+">"+f.Remote.String()] = a
		return e.Observe(f, local)
	}
	var disk []policy.Rule
	e.SaveRules = func(rules []policy.Rule) error { disk = append([]policy.Rule(nil), rules...); return nil }
	// Start with an existing enabled rule from the previous release.
	legacy := policy.Rule{Schema: policy.WineConsentSchema, ID: "older-consent", Version: 2, Priority: 100, Action: "allow", Created: *x.now, Executable: app.Executable,
		Filter: policy.Filter{Application: identity.ApplicationKey(1000, app), Revision: app.Revision, UID: 1000, Direction: "outgoing", Protocol: "tcp", RemotePort: 443, NetworkZone: "internet", WineReportedPrefix: app.Prefix}}
	if err := e.SetRules([]policy.Rule{legacy}); err != nil {
		t.Fatal(err)
	}
	if v := observe("2999", "198.51.100.1:443", report); v.State != "allowed" || v.Rule != legacy.ID {
		t.Fatal("legacy consent lost its original scope", v.State)
	}
	report.UnreadableHolderTable = true
	first := observe("3000", "198.51.100.1:443", report)
	held := observe("3001", "198.51.100.2:443", report)
	ended := observe("3012", "198.51.100.4:443", report)
	otherPrefix := report
	otherPrefix.Application.Prefix = "/b"
	uncovered := observe("3013", "198.51.100.5:443", otherPrefix)
	connectionOnly := report
	connectionOnly.ConnectionOnly = true
	once := observe("3014", "198.51.100.6:443", connectionOnly)
	if first.ScopePreviews[wineRememberScope] == "" || e.RetainedState(first.ID, "3000") != "pending" {
		t.Fatal("missing initial prompt")
	}
	approved, err := e.Decide(first.ID, "allow", wineRememberScope, 1000, false)
	if err != nil || len(disk) != 1 || approved.Rule != legacy.ID || disk[0].ID != legacy.ID || disk[0].Created != legacy.Created || disk[0].Version != legacy.Version+1 || disk[0].Schema != policy.WineHolderTableConsentSchema || disk[0].Validate() != nil || approved.decided == nil {
		t.Fatalf("save: %v %+v", err, disk)
	}
	if err := e.listReads.publish(e); err != nil {
		t.Fatal(err)
	}
	snapshot, err := e.listReads.read(1000, false, *x.now)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, row := range snapshot.Events {
		states[row.ID] = row.State
		if row.State == "rechecking" && (row.Rule != disk[0].ID || len(row.ScopePreviews) != 0) {
			t.Fatal("covered socket offered another choice", row)
		}
	}
	if states[held.ID] != "rechecking" || states[ended.ID] != "rechecking" || states[uncovered.ID] != "awaiting-decision" || states[once.ID] != "awaiting-decision" {
		t.Fatal("prompt state after saving", states)
	}
	delete(x.owners, ended.Flow.Local.String()+">"+ended.Flow.Remote.String())
	if got := e.RetainedState(ended.ID, "3012"); got != "drop" || stateOf(e, ended.ID) != "expired" {
		t.Fatal("ended socket still actionable after recheck", got)
	}
	if got := e.RetainedState(held.ID, "3001"); got != "allow" {
		t.Fatal("queued retry", got)
	}
	if _, err = e.Decide(first.ID, "allow", wineRememberScope, 1000, false); err == nil {
		t.Fatal("duplicate decision")
	}
	x = newQueueFixture(t)
	x.e.Zones = e.Zones
	e = x.e
	if err = e.SetRules(disk); err != nil {
		t.Fatal(err)
	}
	report.Cookie, report.Generation, report.BrokerStart = "different", "new", "new"
	report.Row.Created++
	report.Row.PID++
	report.BrokerPID++
	if v := observe("3002", "198.51.100.3:443", report); v.State != "allowed" || v.Rule != disk[0].ID {
		t.Fatal("relaunch", v.State, v.Rule)
	}
	login := report
	login.UnreadableHolderTable, login.ExistingConsentOnly = false, true
	if v := observe("3030", "198.51.100.3:443", login); v.State != "blocked" || v.Rule != policy.WineProcessConsentRequired {
		t.Fatal("persistent permission authorized a login without a process grant", v.State, v.Rule)
	}
	table := report
	table.ConnectionOnly = true
	only := observe("3010", "198.51.100.3:443", table)
	other := observe("3011", "198.51.100.3:443", table)
	if only.State != "awaiting-decision" || len(only.ScopePreviews) != 1 || only.ScopePreviews["once"] == "" || only.RequestGroup == other.RequestGroup {
		t.Fatalf("expected independent once-only request: %s %v", only.State, only.ScopePreviews)
	}
	for _, scope := range []string{wineRetriesScope, wineRememberScope} {
		if _, err = e.Decide(only.ID, "allow", scope, 1000, false); err == nil {
			t.Fatal("broader scope allowed", scope)
		}
	}
	if _, err = e.Decide(only.ID, "allow", "once", 1000, false); err != nil || e.RetainedState(only.ID, "3010") != "allow" || e.RetainedState(other.ID, "3011") != "pending" {
		t.Fatal("once decision escaped held request or failed", err)
	}
	for _, change := range []func(*identity.WineConnectionReport){
		func(r *identity.WineConnectionReport) { r.Application.Executable = "/games/beta.exe" },
		func(r *identity.WineConnectionReport) { r.Application.Prefix = "/b" },
		func(r *identity.WineConnectionReport) { r.Application.Revision = "replaced" },
		func(r *identity.WineConnectionReport) { r.UID++ },
		func(r *identity.WineConnectionReport) { r.Cookie = "" },
		func(r *identity.WineConnectionReport) { r.Generation = "" },
		func(r *identity.WineConnectionReport) { r.Row.Created = 0 },
	} {
		other := report
		change(&other)
		if v := observe("3003", "198.51.100.5:443", other); v.State == "allowed" {
			t.Fatal("consent transferred", other)
		}
	}
	if v := observe("3004", "198.51.100.6:8443", report); v.State != "awaiting-decision" {
		t.Fatal("different port", v.State)
	}
	if v := observe("3005", "203.0.113.1:443", report); v.State == "allowed" {
		t.Fatal("different network")
	}
	block := policy.Rule{ID: "block", Action: "block", Priority: -100, Filter: policy.Filter{UID: 1000, Application: disk[0].Filter.Application, Revision: "v1", Direction: "outgoing", Protocol: "tcp"}}
	e.rules = append(append([]policy.Rule{}, disk...), block)
	if v := observe("3006", "198.51.100.2:443", report); v.State != "blocked" || v.Rule != "block" {
		t.Fatal("Block lost", v.Rule)
	}
	e.rules[0].Disabled = true
	e.rules = e.rules[:1]
	if v := observe("3007", "198.51.100.2:443", report); v.State != "awaiting-decision" {
		t.Fatal("disabled", v.State)
	}
}

func TestWineRetryChoiceSurvivesOriginalSocket(t *testing.T) {
	for _, scope := range []string{wineRetriesScope, wineProcessScope} {
		for _, expired := range []bool{false, true} {
			name := "no-matching-row"
			if expired {
				name = "packet-timed-out"
			}
			t.Run(scope+"/"+name, func(t *testing.T) {
				x := newQueueFixture(t)
				e := x.e
				e.Zones, _ = identity.NewNetworkZones(nil, []string{"198.51.100.0/24"})
				f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:3100", "198.51.100.3:443")
				f.NetNS = "n"
				report := identity.WineConnectionReport{TemporaryOnly: true, UnreadableHolderTable: true, UID: uint32(os.Getuid()), Generation: "gen", BrokerPID: 70, BrokerStart: "10", Cookie: "cookie1", Row: identity.WindowsOwner{PID: 4, Created: 111}, Application: identity.Application{Key: "alpha", Revision: "v1", Executable: "/games/a.exe", Kind: "wine", Prefix: "/a"}}
				observe := func(f identity.Flow, r identity.WineConnectionReport) Event {
					x.owners[f.Local.String()+">"+f.Remote.String()] = identity.Attribution{Fingerprint: r.Cookie, ReportedWine: &r}
					return e.Observe(f, r.Cookie)
				}
				original := observe(f, report)
				if original.WineRetryReviewUntil == nil {
					t.Fatal("missing separate review deadline")
				}
				if expired {
					*x.now = original.Deadline.Add(9 * time.Second)
				}
				// The original socket no longer has a Wine row.
				delete(x.owners, f.Local.String()+">"+f.Remote.String())
				if _, err := e.rememberWineRetries(e.Generation, original.ID, scope, uint32(os.Getuid())+1, false); err == nil {
					t.Fatal("foreign user")
				}
				if _, err := e.rememberWineRetries("older", original.ID, scope, uint32(os.Getuid()), false); err == nil {
					t.Fatal("foreign daemon generation")
				}
				block := policy.Rule{ID: "block", Action: "block", Filter: policy.Filter{UID: uint32(os.Getuid()), Application: "alpha", Revision: "v1", Direction: "outgoing", Protocol: "tcp"}}
				e.rules = []policy.Rule{block}
				if _, err := e.rememberWineRetries(e.Generation, original.ID, scope, uint32(os.Getuid()), false); err == nil {
					t.Fatal("current block must take precedence")
				}
				e.rules = nil
				dir, err := os.MkdirTemp("", "retry-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.RemoveAll(dir) })
				endpoint := filepath.Join(dir, "api")
				listener, err := Serve(endpoint, e, false)
				if err != nil {
					t.Fatal(err)
				}
				receipt, err := Call(endpoint, Request{Version: 1, Operation: "wine-retry-consent", Generation: e.Generation, ID: original.ID, Action: "allow", Scope: scope})
				listener.Close()
				if err != nil || receipt.Error != "" || receipt.WineRetryScope != scope || receipt.Decision == nil || receipt.Decision.ID != original.ID {
					t.Fatalf("invalid consent receipt: %v %s", err, receipt.Error)
				}
				got := receipt.Decision
				if (expired && got.State != "expired") || (!expired && got.State != "rechecking") {
					t.Fatalf("unexpected packet state %s", got.State)
				}
				if got := e.RetainedState(original.ID, report.Cookie); got != "drop" {
					t.Fatal("released original without a matching row", got)
				}
				if _, err := e.rememberWineRetries(e.Generation, original.ID, scope, uint32(os.Getuid()), false); err == nil {
					t.Fatal("duplicate click")
				}
				f.Local = netip.AddrPortFrom(f.Local.Addr(), 3101)
				report.Cookie = "cookie2"
				if got := observe(f, report); got.State != "allowed" {
					t.Fatal("fresh authenticated retry", got.State)
				}
				e.rules = []policy.Rule{block}
				if got := observe(f, report); got.State != "blocked" {
					t.Fatal("new Block lost", got.State)
				}
				e.rules = nil
				for _, change := range []func(*identity.WineConnectionReport){func(r *identity.WineConnectionReport) {
					r.Application.Key = "beta"
					r.Application.Executable = "/games/b.exe"
				}, func(r *identity.WineConnectionReport) { r.Application.Prefix = "/b" }, func(r *identity.WineConnectionReport) { r.Row.Created++ }} {
					other := report
					change(&other)
					if got := observe(f, other); got.State != "awaiting-decision" {
						t.Fatal("another program or prefix inherited approval", got.State)
					}
				}
				if scope == wineRetriesScope {
					*x.now = x.now.Add(5 * time.Minute)
					if got := observe(f, report); got.State != "awaiting-decision" {
						t.Fatal("lease outlived duration")
					}
				}
				other := report
				other.Application.Prefix = "/b"
				other.Cookie = "late"
				v := observe(f, other)
				*x.now = v.WineRetryReviewUntil.Add(time.Second)
				if _, err := e.rememberWineRetries(e.Generation, v.ID, scope, uint32(os.Getuid()), false); err == nil {
					t.Fatal("expired review accepted")
				}
			})
		}
	}
}
