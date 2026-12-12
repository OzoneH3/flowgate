package daemon

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

func alwaysFixture(t *testing.T) (*queueFixture, identity.Flow, identity.WineConnectionReport) {
	t.Helper()
	x := newQueueFixture(t)
	x.e.Zones, _ = identity.NewNetworkZones(nil, []string{"198.51.100.0/24"})
	f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:3100", "198.51.100.1:443")
	f.NetNS = "n"
	f.NetworkScope = x.e.Zones.ClassifyFlow(f)
	app := identity.Application{Kind: "wine", Executable: "/games/alpha.exe", Revision: "v1", Prefix: "/a"}
	app.Key = identity.ApplicationKey(1000, app)
	r := identity.WineConnectionReport{Application: app, UID: 1000, Generation: "generation", BrokerPID: 70, BrokerStart: "10", Row: identity.WindowsOwner{PID: 4, Created: 111}, ExistingConsentOnly: true}
	return x, f, r
}

func (x *queueFixture) wineRequest(f identity.Flow, r identity.WineConnectionReport) Event {
	a := wineProcessObservation(f, r)
	x.owners[f.Local.String()+">"+f.Remote.String()] = a
	return x.e.Observe(f, a.Fingerprint)
}

func TestWineAlwaysExplicitSaveAndRevoke(t *testing.T) {
	x, f, r := alwaysFixture(t)
	legacy := policy.Rule{ID: "previous", Schema: policy.WineHolderTableConsentSchema, Priority: 100, Version: 1, Action: "allow",
		Created: *x.now, Executable: r.Application.Executable, Filter: policy.Filter{WineReportedPrefix: r.Application.Prefix, Application: r.Application.Key, Revision: r.Application.Revision,
			UID: r.UID, Direction: "outgoing", Protocol: "tcp", RemotePort: 443, NetworkZone: f.NetworkScope.Zone}}
	if err := x.e.SetRules([]policy.Rule{legacy}); err != nil {
		t.Fatal(err)
	}
	var disk []policy.Rule
	saves := 0
	x.e.SaveRules = func(rules []policy.Rule) error { saves++; disk = append([]policy.Rule{}, rules...); return nil }
	v := x.wineRequest(f, r)
	f.Local = netip.MustParseAddrPort("192.0.2.1:3101")
	held := x.wineRequest(f, r)
	if v.State != "awaiting-decision" || v.ScopePreviews[wineAlwaysScope] == "" || v.ScopePreviews[wineRememberScope] != "" || v.RequestGroup != held.RequestGroup || saves != 0 {
		t.Fatal("expected an explicit offer alongside legacy consent", v.State, v.ScopePreviews)
	}
	for _, d := range []struct {
		action, scope string
		uid           uint32
	}{{"allow", wineRememberScope, r.UID}, {"block", wineAlwaysScope, r.UID}, {"allow", wineAlwaysScope, r.UID + 1}} {
		if _, err := x.e.Decide(v.ID, d.action, d.scope, d.uid, false); err == nil || saves != 0 {
			t.Fatal("wrong consent", d)
		}
	}
	if _, err := x.e.rememberWineRetries(x.e.Generation, v.ID, wineAlwaysScope, r.UID, false); err == nil {
		t.Fatal("grace endpoint created persistent consent")
	}
	a, err := x.e.Decide(v.ID, "allow", wineAlwaysScope, r.UID, false)
	if err != nil || saves != 1 || len(disk) != 2 || disk[0] != legacy ||
		disk[1].Schema != policy.WineAlwaysConsentSchema || disk[1].ID == legacy.ID || disk[1].ID != a.Rule || a.decided == nil ||
		*a.decided != disk[1] || !disk[1].Expires.IsZero() || disk[1].FollowsUpdates() {
		t.Fatal("wrong saved scope", err, disk)
	}
	for _, event := range []Event{v, held} {
		if state := x.e.RetainedState(event.ID, event.Attribution.Fingerprint); state != "allow" {
			t.Fatal("live socket", state)
		}
	}
	if _, err := x.e.Decide(v.ID, "allow", wineAlwaysScope, r.UID, false); err == nil || saves != 1 {
		t.Fatal("repeated decision")
	}
	// Start a different daemon and broker. Reuse the Windows PID, change
	// the process creation time and open an unrelated peer in the same zone.
	x, f, _ = alwaysFixture(t)
	if err := x.e.SetRules(disk); err != nil {
		t.Fatal(err)
	}
	r.Generation = "different"
	r.Row.Created++
	r.BrokerPID++
	r.BrokerStart = "11"
	f.Local = netip.MustParseAddrPort("192.0.2.1:3102")
	f.Remote = netip.MustParseAddrPort("198.51.100.9:443")
	if event := x.wineRequest(f, r); event.State != "allowed" || event.Rule != disk[1].ID {
		t.Fatal("relaunch", event.State, event.Rule)
	}
	for name, edit := range map[string]func(*identity.Flow, *identity.WineConnectionReport){
		"other program":   func(_ *identity.Flow, b *identity.WineConnectionReport) { b.Application.Executable = "/games/beta.exe" },
		"other prefix":    func(_ *identity.Flow, b *identity.WineConnectionReport) { b.Application.Prefix = "/b" },
		"other uid":       func(_ *identity.Flow, b *identity.WineConnectionReport) { b.UID++ },
		"changed version": func(_ *identity.Flow, b *identity.WineConnectionReport) { b.Application.Revision = "v2" },
		"other port": func(f *identity.Flow, _ *identity.WineConnectionReport) {
			f.Remote = netip.MustParseAddrPort("198.51.100.9:8443")
		},
		"other zone": func(f *identity.Flow, _ *identity.WineConnectionReport) {
			f.Remote = netip.MustParseAddrPort("203.0.113.1:443")
		},
		"incoming": func(f *identity.Flow, _ *identity.WineConnectionReport) { f.Direction = "incoming" },
		"udp":      func(f *identity.Flow, _ *identity.WineConnectionReport) { f.Protocol = "udp" },
	} {
		f.Local = netip.AddrPortFrom(f.Local.Addr(), f.Local.Port()+1)
		flow, report := f, r
		edit(&flow, &report)
		report.Application.Key = identity.ApplicationKey(report.UID, report.Application)
		if got := x.wineRequest(flow, report); got.State == "allowed" {
			t.Error("grant transferred", name)
		}
	}
	block := policy.Rule{ID: "block", Priority: -100, Action: "block", Filter: policy.Filter{UID: r.UID, Application: r.Application.Key, Revision: r.Application.Revision, Direction: "outgoing", Protocol: "tcp"}}
	x.e.rules = append(x.e.rules, block)
	if b := x.wineRequest(f, r); b.State != "blocked" || b.Rule != block.ID {
		t.Fatal("applicable Block lost", b.State, b.Rule)
	}
	x.e.rules = x.e.rules[:2]
	if _, err = x.e.DeleteRule(x.e.Generation, disk[1].ID, &disk[1].Version, r.UID, false); err != nil {
		t.Fatal(err)
	}
	// Deletion schedules a background resolve. Drain it before writing
	// the fixture's owner map for the next request.
	deadline := time.Now().Add(2 * time.Second)
	for !x.e.settleIdle() {
		if time.Now().After(deadline) {
			t.Fatal("rule deletion did not settle")
		}
		time.Sleep(time.Millisecond)
	}
	if got := x.wineRequest(f, r); got.State != "awaiting-decision" || len(x.e.rules) != 1 || x.e.rules[0] != legacy {
		t.Fatal("did not restore narrower permission", got.State, x.e.rules)
	}
}

func TestWineAlwaysRequiresLiveReviewedEvidence(t *testing.T) {
	for _, test := range []string{"stale", "storage", "no-save", "changed", "expired", "block", "row", "zone"} {
		t.Run(test, func(t *testing.T) {
			x, f, r := alwaysFixture(t)
			saves := 0
			x.e.SaveRules = func([]policy.Rule) error {
				if test == "storage" {
					return errors.New("unavailable")
				}
				saves++
				return nil
			}
			if test == "no-save" {
				x.e.SaveRules = nil
			}
			v := x.wineRequest(f, r)
			if test == "no-save" && v.ScopePreviews[wineAlwaysScope] != "" {
				t.Fatal("offered without persistence")
			}
			id := f.Local.String() + ">" + f.Remote.String()
			switch test {
			case "expired":
				*x.now = x.now.Add(2 * time.Minute)
			case "zone":
				next, _ := identity.NewNetworkZones([]string{"198.51.100.0/24"}, nil)
				x.e.ZoneSource = func() identity.NetworkZones { return next }
			case "stale":
				delete(x.owners, id)
			case "changed":
				r.Row.Created++
				x.owners[id] = wineProcessObservation(f, r)
			case "row":
				a := wineProcessObservation(f, r)
				a.Table = nil
				x.owners[id] = a
			case "block":
				x.e.rules = []policy.Rule{{ID: "block", Action: "block", Filter: policy.Filter{UID: r.UID, Application: r.Application.Key, Revision: r.Application.Revision, Direction: "outgoing", Protocol: "tcp"}}}
			}
			if _, err := x.e.Decide(v.ID, "allow", wineAlwaysScope, r.UID, false); err == nil || saves != 0 || len(x.e.rules) > 0 && x.e.rules[0].ID != "block" {
				t.Fatal("saved invalid consent", err, x.e.rules)
			}
		})
	}
}
