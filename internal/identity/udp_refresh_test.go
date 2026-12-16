package identity

import (
	"syscall"
	"testing"
)

// All interleavings use the live reuse code with an injected clock, census and
// owner facts. No sleeps, sockets or process lookups are needed.
func scheduledRefresh(t *testing.T) (*reuseFixture, *UDPAttributionReuse, Flow, string, func()) {
	t.Helper()
	x, r := newReuseFixture()
	x.nativeAlpha()
	f := udpFlow("incoming", "192.0.2.1:34429", "198.51.100.1:3210")
	if appOf(r.Resolve(f)) != "alpha" {
		t.Fatal("initial ownership")
	}
	x.now = x.now.Add(r.Refresh)
	if appOf(r.Resolve(f)) != "alpha" || len(x.async) != 1 || x.calls != 1 {
		t.Fatal("expected one background refresh")
	}
	return x, r, f, reuseKey(f, x.sockets[0]), x.async[0]
}

func TestUDPRefreshCannotPublishAfterReplacementOrWithdrawal(t *testing.T) {
	for _, stage := range []string{"queued", "resolving", "reading owner facts"} {
		for _, change := range []string{"evicted", "replaced", "expired"} {
			t.Run(stage+"/"+change, func(t *testing.T) {
				x, r, f, key, run := scheduledRefresh(t)
				old := r.entries[key]
				var replacement *reusedAttribution
				invalidate := func() {
					switch change {
					case "evicted":
						delete(r.entries, key)
					case "replaced":
						value := old.attribution
						value.Fingerprint = "fresh foreground census"
						r.store(f, value)
						replacement = r.entries[key]
					case "expired":
						x.now = x.now.Add(r.Window - r.Refresh)
					}
				}
				switch stage {
				case "queued":
					invalidate()
				case "resolving":
					x.resolveHook = func(*Attribution) { invalidate() }
				case "reading owner facts":
					x.onFacts = func(int) { x.onFacts = nil; invalidate() }
				}
				run()
				if got := r.entries[key]; got != replacement || (change == "replaced" && replacement == nil) {
					t.Fatalf("obsolete refresh changed entry: present=%v", got != nil)
				}
				if stage == "queued" && x.calls != 1 {
					t.Fatalf("ran stale census %d times", x.calls-1)
				}
			})
		}
	}
}

func TestUDPRefreshKeepsVerifiedEntryUntilReplacement(t *testing.T) {
	x, r, f, key, run := scheduledRefresh(t)
	old := r.entries[key]
	checked := false
	x.onFacts = func(int) {
		x.onFacts = nil
		// A concurrent datagram at the end of an unchanged refresh still needs
		// its own port census and two fresh owner reads.
		before := x.factsCalls
		if appOf(r.Resolve(f)) != "alpha" || x.calls != 2 || x.factsCalls != before+2 || len(x.async) != 1 {
			t.Fatalf("duplicate lookup or missing verification during refresh: %d lookups, %d reads", x.calls, x.factsCalls-before)
		}
		checked = true
	}
	run()
	current := r.entries[key]
	if !checked || current == nil || current == old || current.refreshing || current.verified != x.now {
		t.Fatal("valid refresh not published cleanly")
	}
}

func TestUDPRefreshContradictionWithdrawsOnlyOriginal(t *testing.T) {
	for _, reason := range []string{"cookie", "owner", "changed credentials", "unreadable", "partial", "runtime"} {
		t.Run(reason, func(t *testing.T) {
			x, r, _, _, run := scheduledRefresh(t)
			switch reason {
			case "cookie":
				x.sockets[0].Cookie = "new"
				x.owners["new"] = syntheticNative("alpha")
			case "owner":
				x.owners["c-alpha"] = syntheticNative("beta")
			case "changed credentials":
				x.factsOverride[11] = func(f *holderTaskFacts) { f.UID++ }
			case "unreadable":
				x.factsErr[11] = syscall.EACCES
			case "partial":
				x.resolveHook = func(a *Attribution) { a.VisibilityComplete = false }
			case "runtime":
				x.owners["c-alpha"] = syntheticWine("beta", "/prefixes/beta")
			}
			run()
			if len(r.entries) != 0 {
				t.Fatal("refresh carried over incompatible ownership")
			}
		})
	}
}

func TestUDPRefreshConcurrentVerificationWins(t *testing.T) {
	x, r, f, key, run := scheduledRefresh(t)
	// Pause an actual background scan after resolving alpha. The old socket
	// loses its owner, so the next datagram must withdraw the entry and see beta.
	resolving, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	x.resolveHook = func(*Attribution) {
		close(resolving)
		<-release
	}
	go func() { defer close(done); run() }()
	<-resolving
	x.resolveHook = nil
	x.owners["c-alpha"] = syntheticNative("beta")
	a := r.Resolve(f)
	fresh := r.entries[key]
	close(release)
	<-done
	if appOf(a) != "beta" || fresh == nil || r.entries[key] != fresh || appOf(r.Resolve(f)) != "beta" || x.calls != 3 {
		t.Fatal("late scan overrode a fresh foreground observation")
	}
}

func TestUDPRefreshConcurrentHitsScheduleOneScan(t *testing.T) {
	x, r, f, key, run := scheduledRefresh(t)
	// Immutable facts and socket fixtures let all hits run concurrently.
	facts, err := x.facts(11, "start")
	if err != nil {
		t.Fatal(err)
	}
	r.Facts = func(int, string) (holderTaskFacts, error) { return facts, nil }
	r.Async = func(func()) { t.Error("duplicate refresh") }
	before := r.entries[key]
	results := make(chan bool, 32)
	for range cap(results) {
		go func() { a, ok := r.reuse(f, key); results <- ok && appOf(a) == "alpha" }()
	}
	for range cap(results) {
		if !<-results {
			t.Fatal("current verified entry unavailable")
		}
	}
	run()
	if r.entries[key] == before || x.calls != 2 {
		t.Fatal("missing single complete renewal")
	}
}
