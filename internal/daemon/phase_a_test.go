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
