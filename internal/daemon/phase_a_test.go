package daemon

import (
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"net/netip"
	"testing"
	"time"
)

func TestPhaseAEligibility(t *testing.T) {
	for _, code := range []string{identity.ReasonNoSocketObserved, identity.ReasonMultipleCandidates, identity.ReasonProcessVisibilityIncomplete, identity.ReasonSocketChanged} {
		a := identity.Attribution{ReasonCode: code}
		if !eligibleMissing(a) {
			t.Fatal(code)
		}
		for _, attach := range []func(*identity.Attribution){
			func(a *identity.Attribution) { a.Application = &identity.Application{} },
			func(a *identity.Attribution) { a.ReportedWine = &identity.WineConnectionReport{} },
			func(a *identity.Attribution) { a.Association = &identity.Association{} },
			func(a *identity.Attribution) { a.Table = &identity.TableEvidence{} },
		} {
			b := a
			attach(&b)
			if eligibleMissing(b) {
				t.Fatalf("treated other authority as missing: %+v", b)
			}
		}
	}
	for _, code := range []string{"", "socket_census_unavailable", "denied", "processing_failure", "capacity", "unsupported"} {
		if eligibleMissing(identity.Attribution{ReasonCode: code}) {
			t.Fatal(code)
		}
	}
}

func TestPhaseAGlobalRestrictionUsesDestination(t *testing.T) {
	f := identity.Flow{Direction: "outgoing", Protocol: "udp", Local: netip.MustParseAddrPort("192.0.2.1:30123"), Remote: netip.MustParseAddrPort("198.51.100.3:3456")}
	for _, tc := range []struct {
		x        policy.Filter
		possible bool
	}{
		{policy.Filter{Remote: "198.51.100.3:3456"}, true}, {policy.Filter{Remote: "198.51.100.3:1234"}, false},
		{policy.Filter{RemoteAddress: "198.51.100.3"}, true}, {policy.Filter{RemoteAddress: "198.51.100.4"}, false},
		{policy.Filter{RemoteAddress: "198.51.100.0/24"}, true}, {policy.Filter{RemoteAddress: "192.0.2.0/24"}, false},
		{policy.Filter{RemoteAddress: "*"}, true}, {policy.Filter{NetworkZone: "local"}, true},
	} {
		if phaseDestinationPossible(tc.x, f) != tc.possible {
			t.Fatal(tc)
		}
	}
	f.NetworkScope = identity.NetworkScope{State: "known", Zone: "local", Source: identity.AutomaticZoneModel, LegacyState: "known", LegacyZone: "internet"}
	x := policy.Filter{NetworkZone: "internet", ZoneModel: identity.AutomaticZoneModel}
	if phaseDestinationPossible(x, f) {
		t.Fatal("unrelated automatic zone")
	}
	x.ZoneModel = ""
	if !phaseDestinationPossible(x, f) {
		t.Fatal("lost legacy restriction")
	}
}

func TestPhaseALiveRefusal(t *testing.T) {
	now := time.Unix(1, 0)
	for _, tc := range []struct {
		state, rule string
		veto        bool
	}{
		{"awaiting-decision", "default-ask", true}, {"blocked", "once:sample", true},
		{"blocked", "app-rule", true}, {"blocked", "unsafe-attribution", false}, {"allowed", "app-rule", false},
	} {
		v := Event{State: tc.state, Rule: tc.rule, Deadline: now.Add(time.Second)}
		if phaseRefusal(&v, now) != tc.veto || phaseRefusal(&v, v.Deadline) {
			t.Fatal(tc)
		}
	}
}

func TestPhaseAVetoOnePacketLink(t *testing.T) {
	saved := observeLoopbackDevice
	defer func() { observeLoopbackDevice = saved }()
	e, _, _, now := fixture()
	f, _ := identity.ParseFlow("udp", "outgoing", "192.0.2.1:50000", "198.51.100.1:50001")
	f.Interface = 7
	first := identity.Process{PID: 7, UID: 1000, Start: "10", NetNS: f.NetNS, Application: identity.Application{Key: "one", Revision: "rev"}}
	second := first
	second.PID, second.Application.Key = 8, "two"
	a := identity.Attribution{Owners: []identity.Process{first, second}}
	for _, tc := range []struct {
		name          string
		device, known bool
		queries       int
	}{
		{"non-loopback", false, true, 1},
		{"unknown", false, false, 4},
		{"possible-loopback", true, true, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			observeLoopbackDevice = func(identity.Flow) (bool, bool) { calls++; return tc.device, tc.known }
			for packet := 1; packet <= 2; packet++ {
				var external bool
				for _, direction := range []string{"outgoing", "incoming"} {
					flow := f
					flow.Direction = direction
					if reason := e.phaseVetoForPacketLocked(flow, a, *now, false, &external); reason != "" {
						t.Fatal(reason)
					}
				}
				if calls != tc.queries*packet {
					t.Fatalf("packet %d: %d link calls", packet, calls)
				}
			}
		})
	}
	// Even when a previous holder supplied a non-loopback result, evaluate
	// the next principal, the reverse direction and every later observation.
	observeLoopbackDevice = func(identity.Flow) (bool, bool) { return false, true }
	for _, action := range []string{"block", "ask"} {
		rule := policy.Rule{ID: "veto", Schema: 2, Action: action, Filter: policy.Filter{Application: "two", Revision: "rev", UID: 1000, Direction: "incoming", Protocol: "udp", RemoteAddress: "*"}}
		if err := e.SetRules([]policy.Rule{rule}); err != nil {
			t.Fatal(err)
		}
		var external bool
		if reason := e.phaseVetoForPacketLocked(f, a, *now, false, &external); reason != "" || !external {
			t.Fatal(reason, external)
		}
		reply := f
		reply.Direction = "incoming"
		if reason := e.phaseVetoForPacketLocked(reply, a, *now, false, &external); reason != "restricted holder veto" {
			t.Fatal(action, reason)
		}
	}
}
