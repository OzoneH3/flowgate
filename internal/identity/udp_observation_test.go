package identity

import (
	"testing"
)

func TestUDPObservationWithdrawsReuse(t *testing.T) {
	x, r, f, _, refresh := scheduledRefresh(t)
	out := f
	out.Direction = "outgoing"
	r.Resolve(out)
	if len(r.entries) != 2 {
		t.Fatal("missing both directions")
	}
	r.RequireObservation = func(g Flow) bool { return g == f }
	r.Try = func(Flow) (Attribution, bool) { return Attribution{}, false }
	if _, ok := r.TryResolve(f); ok {
		t.Fatal("busy try resolved")
	}
	refresh()
	if len(r.entries) != 0 || len(r.ports) != 0 {
		t.Fatal("bypass retained or refreshed an old owner")
	}
	delete(x.owners, "c-alpha")
	if appOf(r.Resolve(out)) != "" {
		t.Fatal("other direction reused after withdrawal")
	}
}

func TestUDPObservationRacesOlderStore(t *testing.T) {
	x, r := newReuseFixture()
	x.nativeAlpha()
	f := udpFlow("outgoing", "192.0.2.1:34429", "198.51.100.1:3210")
	force := false
	r.RequireObservation = func(Flow) bool { return force }
	x.onFacts = func(int) {
		x.onFacts = nil
		force = true
		if appOf(r.Resolve(f)) != "alpha" {
			t.Fatal("independent observation missing")
		}
		force = false
	}
	r.Resolve(f)
	if x.calls != 2 || x.factsCalls != 1 || len(r.entries) != 0 {
		t.Fatal("older store crossed withdrawal")
	}
	r.Resolve(f)
	if x.calls != 3 {
		t.Fatal("stale observation")
	}
}

func TestUDPUnseenPortSkipsOnlyReuseLookup(t *testing.T) {
	x, r := newReuseFixture()
	x.nativeAlpha()
	queries := 0
	r.Sockets = func() ([]Socket, error) { queries++; return x.sockets, nil }
	r.Max = 1
	a := udpFlow("outgoing", "192.0.2.1:34429", "198.51.100.1:3210")
	b := udpFlow("outgoing", "192.0.2.1:34430", "198.51.100.1:3210")
	x.sockets = append(x.sockets, x.socket(34430, 22, "c-beta"))
	x.owners["c-beta"] = syntheticNative("beta")
	x.running[22] = true
	for _, f := range []Flow{a, b, a} {
		if appOf(r.Resolve(f)) == "" || len(r.ports) != 1 || r.ports[f.Local.Port()] != 1 {
			t.Fatal("incorrect port after eviction")
		}
	}
	if queries != 0 || x.calls != 3 {
		t.Fatal(queries, x.calls)
	}
	if appOf(r.Resolve(a)) != "alpha" || queries != 1 || x.calls != 3 {
		t.Fatal("reuse requires a fresh port dump")
	}
}

func TestUDPObservationWithdrawsOverlappingStore(t *testing.T) {
	x, r := newReuseFixture()
	x.nativeAlpha()
	f := udpFlow("outgoing", "192.0.2.1:34429", "198.51.100.1:3210")
	other := udpFlow("outgoing", "192.0.2.1:34429", "198.51.100.1:3220")
	r.RequireObservation = func(g Flow) bool { return g == f }
	r.Try = func(Flow) (Attribution, bool) {
		r.Resolve(other)
		if len(r.entries) != 1 {
			t.Fatal("missing nested store")
		}
		return Attribution{Status: "shared"}, true
	}
	if a, ok := r.TryResolve(f); !ok || a.Status != "shared" || len(r.entries) != 0 {
		t.Fatal("overlapping evidence survived")
	}
	delete(x.owners, "c-alpha")
	if appOf(r.Resolve(other)) != "" {
		t.Fatal("prior owner inherited")
	}
}
