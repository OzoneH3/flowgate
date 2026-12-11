package daemon

import (
	"testing"

	"flowgate/internal/identity"
)

// Malformed observations must be rejected both before a prompt and on a
// subsequent connection following an explicit approval.
func TestWineProcessReviewEvidence(t *testing.T) {
	x := newQueueFixture(t)
	e := x.e
	e.Zones, _ = identity.NewNetworkZones(nil, []string{"198.51.100.0/24"})
	f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:3100", "198.51.100.1:443")
	f.NetNS = "n"
	f.NetworkScope = e.Zones.ClassifyFlow(f)
	app := identity.Application{Kind: "wine", Executable: "/games/alpha.exe", Revision: "v1", Prefix: "/a"}
	app.Key = identity.ApplicationKey(1000, app)
	r := identity.WineConnectionReport{Application: app, UID: 1000, Generation: "generation", BrokerPID: 70, BrokerStart: "10", Row: identity.WindowsOwner{PID: 4, Created: 111}, ExistingConsentOnly: true}
	for _, phase := range []string{"before", "after"} {
		for name, change := range map[string]func(*identity.Attribution){
			"no-table":        func(a *identity.Attribution) { a.Table = nil },
			"no-socket":       func(a *identity.Attribution) { a.Sockets = nil },
			"no-broker":       func(a *identity.Attribution) { a.Owners = nil },
			"partial":         func(a *identity.Attribution) { a.VisibilityComplete = false },
			"missing-binding": func(a *identity.Attribution) { a.Fingerprint = "" },
			"other-holder":    func(a *identity.Attribution) { a.Owners = append(a.Owners, identity.Process{PID: 99}) },
			"duplicate-row":   func(a *identity.Attribution) { a.Table.Owners = append(a.Table.Owners, r.Row) },
			"observer":        func(a *identity.Attribution) { a.Table.Generation = "new" },
			"broker":          func(a *identity.Attribution) { a.Owners[0].Start = "new" },
			"creation":        func(a *identity.Attribution) { a.Table.Owners[0].Created++ },
			"namespace":       func(a *identity.Attribution) { a.Sockets[0].NetNS = "elsewhere" },
			"prefix":          func(a *identity.Attribution) { a.Table.Prefix = "/b" },
			"user":            func(a *identity.Attribution) { a.Sockets[0].UID++ },
			"changed-cookie":  func(a *identity.Attribution) { a.Sockets[0].Cookie = "1234567890abcdef" },
			"ended":           func(a *identity.Attribution) { a.Sockets[0].State = 7 },
			"replacement":     func(a *identity.Attribution) { a.Sockets[0].Inode = 0 },
			"socket-endpoint": func(a *identity.Attribution) { a.Sockets[0].Remote = f.Local },
			"row-endpoint":    func(a *identity.Attribution) { a.ReportedWine.Row.Port++; a.Table.Owners[0] = a.ReportedWine.Row },
			"row-unresolved": func(a *identity.Attribution) {
				a.ReportedWine.Row.DetailError = 5
				a.Table.Owners[0] = a.ReportedWine.Row
			},
		} {
			a := wineProcessObservation(f, r)
			change(&a)
			if action, _, _ := e.evaluateLocked(e.rules, f, a, *x.now); action != "block" {
				t.Errorf("%s %s: %s", phase, name, action)
			}
		}
		if phase == "before" {
			a := wineProcessObservation(f, r)
			v := e.ObserveResolved(f, "token", a)
			if _, err := e.rememberWineRetries(e.Generation, v.ID, wineProcessScope, r.UID, false); err != nil {
				t.Fatal(err)
			}
			if action, _, _ := e.evaluateLocked(e.rules, f, a, *x.now); action != "allow" {
				t.Fatal("valid control", action)
			}
		}
	}
}
