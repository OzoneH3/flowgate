package daemon

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

// A broker-only Linux SYN, the independently reported Wine process, and the
// matching owner-table row. No loaded image is available for application rules.
func wineProcessObservation(f identity.Flow, r identity.WineConnectionReport) identity.Attribution {
	r.Cookie = fmt.Sprintf("%016x", f.Local.Port())
	r.Row.Family, r.Row.State, r.Row.Image = 4, 3, "Z:"+r.Application.Executable
	r.Row.Address, r.Row.Port = f.Local.Addr().String(), f.Local.Port()
	r.Row.RemoteAddress, r.Row.RemotePort = f.Remote.Addr().String(), f.Remote.Port()
	broker := identity.Process{PID: r.BrokerPID, Start: r.BrokerStart, UID: r.UID, NetNS: f.NetNS, Application: identity.Application{Prefix: r.Application.Prefix}}
	socket := identity.Socket{Family: 2, State: 2, Protocol: "tcp", NetNS: f.NetNS, UID: r.UID, Inode: 42, Cookie: r.Cookie, Local: f.Local, Remote: f.Remote}
	table := &identity.TableEvidence{Prefix: r.Application.Prefix, BrokerPID: r.BrokerPID, BrokerStart: r.BrokerStart, UID: r.UID, SocketCookie: r.Cookie, Owners: []identity.WindowsOwner{r.Row}, Generation: r.Generation}
	return identity.Attribution{Status: "unidentified", VisibilityComplete: true, ReportedWine: &r, Table: table, Fingerprint: r.Cookie, Owners: []identity.Process{broker}, Sockets: []identity.Socket{socket}, ReasonCode: identity.ReasonRuntimeIdentityUnverified}
}

func TestWineProcessReviewBeforeAndAfterRemember(t *testing.T) {
	x := newQueueFixture(t)
	e := x.e
	e.Zones, _ = identity.NewNetworkZones(nil, []string{"198.51.100.0/24"})
	app := identity.Application{Kind: "wine", Executable: "/games/alpha.exe", Revision: "v1", Prefix: "/a"}
	app.Key = identity.ApplicationKey(1000, app)
	r := identity.WineConnectionReport{Application: app, UID: 1000, Generation: "generation", BrokerPID: 70, BrokerStart: "10", Row: identity.WindowsOwner{PID: 4, Created: 111}, ExistingConsentOnly: true}
	f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:3100", "198.51.100.1:443")
	f.NetNS = "n"
	observe := func(r identity.WineConnectionReport, processOnly bool) Event {
		f.Local = netip.AddrPortFrom(f.Local.Addr(), f.Local.Port()+1)
		a := wineProcessObservation(f, r)
		if !processOnly {
			a.VisibilityComplete = false
			a.ReportedWine.ExistingConsentOnly = false
			a.Table = nil
			a.ReasonCode = identity.ReasonProcessVisibilityIncomplete
		}
		x.owners[f.Local.String()+">"+f.Remote.String()] = a
		return e.Observe(f, a.Fingerprint)
	}
	first := observe(r, true)
	visible := observe(r, false)
	if first.RequestGroup == visible.RequestGroup || first.ScopePreviews[wineRememberScope] != "" || visible.ScopePreviews[wineRememberScope] == "" || !strings.Contains(first.Permission, "could not verify the loaded executable") {
		t.Fatal("process-only and save-capable reviews merged or mislabelled", first.Permission)
	}
	saves := 0
	e.SaveRules = func([]policy.Rule) error { saves++; return nil }
	if _, err := e.Decide(visible.ID, "allow", wineRememberScope, r.UID, false); err != nil {
		t.Fatal(err)
	}
	if saves != 1 || len(e.rules) != 1 || e.rules[0].Schema != policy.WineHolderTableConsentSchema {
		t.Fatal("missing saved permission")
	}
	saved := e.rules[0]
	if v := observe(r, false); v.State != "allowed" || v.Rule != saved.ID {
		t.Fatal("ordinary saved permission lost", v.State, v.Rule)
	}
	next := observe(r, true)
	if next.State != "awaiting-decision" || next.RequestGroup != first.RequestGroup || next.ID == first.ID || e.RetainedState(first.ID, first.Attribution.Fingerprint) != "pending" {
		t.Fatal("a saved rule covered an unverified image", next.State, next.Rule)
	}
	for _, scope := range []string{"once", wineRememberScope, "persistent", "application"} {
		if _, err := e.Decide(next.ID, "allow", scope, r.UID, false); err == nil {
			t.Fatal("accepted", scope)
		}
	}
	if _, err := e.rememberWineRetries(e.Generation, next.ID, wineProcessScope, r.UID+1, false); err == nil {
		t.Fatal("other user approved")
	}
	if _, err := e.rememberWineRetries(e.Generation, next.ID, wineProcessScope, r.UID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.rememberWineRetries(e.Generation, next.ID, wineProcessScope, r.UID, false); err == nil {
		t.Fatal("duplicate approval")
	}
	for _, v := range []Event{first, next} {
		if got := e.RetainedState(v.ID, v.Attribution.Fingerprint); got != "allow" {
			t.Fatal("eligible held socket", got)
		}
	}
	if v := observe(r, true); v.State != "allowed" || v.Rule != wineRetryPrefix+next.ID {
		t.Fatal("uncovered live socket", v.State, v.Rule)
	}
	for _, edit := range []func(*identity.WineConnectionReport){
		func(z *identity.WineConnectionReport) { z.Application.Executable = "/games/beta.exe" },
		func(z *identity.WineConnectionReport) { z.Application.Prefix = "/b" },
		func(z *identity.WineConnectionReport) { z.Generation = "new" },
		func(z *identity.WineConnectionReport) { z.Row.Created++ },
		func(z *identity.WineConnectionReport) { z.Application.Revision = "v2" },
	} {
		fresh := r
		edit(&fresh)
		fresh.Application.Key = identity.ApplicationKey(fresh.UID, fresh.Application)
		v := observe(fresh, true)
		if v.State != "awaiting-decision" || v.ScopePreviews[wineProcessScope] == "" || v.ScopePreviews[wineRememberScope] != "" {
			t.Fatal("different identity inherited a grant or lacked review", v.State)
		}
	}
	e.rules = append(e.rules, policy.Rule{ID: "block", Action: "block", Filter: policy.Filter{UID: r.UID, Application: app.Key, Revision: app.Revision, Direction: "outgoing", Protocol: "tcp"}})
	if v := observe(r, true); v.State != "blocked" || v.Rule != "block" || len(v.ScopePreviews) != 0 {
		t.Fatal("configured block lost", v.State, v.Rule)
	}
	if e.RetainedState(next.ID, next.Attribution.Fingerprint) != "drop" {
		t.Fatal("held socket ignored Block")
	}
	if saves != 1 || e.rules[0] != saved {
		t.Fatal("temporary process approval modified rules")
	}
}
