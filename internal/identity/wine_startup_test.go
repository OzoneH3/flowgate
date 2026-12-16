//go:build go1.25

package identity

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Simulate an actual deadline at the initial snapshot boundary only. The
// regular fixture supplies separate programs and broker prefixes.
func injectStartupFailures(x *censusFixture, count int32, err error) *atomic.Int32 {
	var attempts atomic.Int32
	healthy := x.m.setupSession
	x.m.setupSession = func(s *observedWine, p *Process, bin string) {
		if p.Application.Prefix == "/prefixes/alpha" && attempts.Add(1) <= count {
			s.initialFailure(err)
			close(s.ready)
			return
		}
		healthy(s, p, bin)
	}
	return &attempts
}

func TestWineStartupDemandRecoversOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		calls := injectStartupFailures(x, 1, fmt.Errorf("initial query: %w", errWineCensusDeadline))
		warm, ok := x.resolve(t, "beta", true)
		if !ok || warm.Application == nil || warm.Application.Key != "key-beta" {
			t.Fatal("warm second prefix")
		}
		failed := func(wait bool) {
			a, done := x.resolve(t, "alpha", wait)
			if !done || a.ReasonCode != ReasonRuntimeObserverUnavailable || a.Application != nil || a.Principal() != nil || a.ReportedWine != nil {
				t.Fatalf("failure was not explicit: %+v", a)
			}
		}
		failed(true)
		first := x.m.sessions[wineSessionKey(*x.broker(t, "alpha"))]
		time.Sleep(time.Second - time.Nanosecond)
		failed(false)
		failed(true)
		time.Sleep(time.Nanosecond)
		if a, ok := x.resolve(t, "alpha", false); ok || a.Application != nil || calls.Load() != 1 {
			t.Fatal("nonwaiting retry started a helper")
		}
		x.setupGo = make(chan struct{})
		done := make(chan bool, 20)
		for range 20 {
			go func() {
				a, ok := x.resolve(t, "alpha", true)
				done <- ok && a.Application != nil && a.Application.Key == "key-alpha" && a.Application.Prefix == "/prefixes/alpha"
			}()
		}
		synctest.Wait()
		held := len(x.m.census)
		beta, ok := x.resolve(t, "beta", false)
		close(x.setupGo)
		if held != 1 || !ok || beta.Application == nil || beta.Application.Key != "key-beta" {
			t.Fatalf("setup occupied %d slots, beta %+v", held, beta)
		}
		for range 20 {
			if !<-done {
				t.Fatal("late recovery failed")
			}
		}
		if !first.released || !first.closed || first.pins != 0 || calls.Load() != 2 || x.setups.Load() != 2 {
			t.Fatal("bad cleanup or setup count", calls.Load(), x.setups.Load())
		}
	})
}

func TestWineStartupColdDefersAndWaitersYield(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		x.resolve(t, "beta", true)
		x.setupGo = make(chan struct{})
		if a, ok := x.resolve(t, "alpha", false); ok || a.Application != nil || len(x.m.census) != 0 || len(x.m.sessions) != 1 {
			t.Fatal("cold try must defer before setup")
		}
		done := make(chan bool, 2)
		call := func() {
			a, ok := x.resolve(t, "alpha", true)
			done <- ok && a.Application != nil && a.Application.Key == "key-alpha"
		}
		go call()
		synctest.Wait()
		go call()
		synctest.Wait()
		held := len(x.m.census)
		_, deferred := x.resolve(t, "alpha", false)
		b, ok := x.resolve(t, "beta", false)
		close(x.setupGo)
		if held != 1 || deferred || !ok || b.Application == nil || b.Application.Key != "key-beta" {
			t.Fatal("same-key waiters consumed capacity")
		}
		if !<-done || !<-done || x.setups.Load() != 2 {
			t.Fatal("concurrent startup failure")
		}
	})
}

// A waiter on an already running helper must also leave capacity for
// another prefix. Both queued callers still perform individual censuses.
func TestWineStartupBusyStreamLeavesOtherSlotFree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		for _, name := range []string{"alpha", "beta"} {
			x.resolve(t, name, true)
		}
		alpha := x.byPfx["/prefixes/alpha"]
		alpha.entry = make(chan struct{}, 2)
		alpha.gate = make(chan struct{})
		done := make(chan Attribution, 2)
		call := func() { a, _ := x.resolve(t, "alpha", true); done <- a }
		go call()
		<-alpha.entry
		go call()
		synctest.Wait()
		held := len(x.m.census)
		_, busy := x.resolve(t, "alpha", false)
		beta, ok := x.resolve(t, "beta", false)
		close(alpha.gate)
		if held != 1 || busy || !ok || beta.Application == nil || beta.Application.Key != "key-beta" {
			t.Fatalf("busy stream held %d slots, beta %+v", held, beta)
		}
		for range 2 {
			if a := <-done; a.Application == nil || a.Application.Key != "key-alpha" {
				t.Fatal("wrong application on sequential census")
			}
		}
		if len(alpha.entry) != 1 || len(x.m.census) != 0 || x.setups.Load() != 2 {
			t.Fatal("stream shared a decision, leaked capacity or restarted")
		}
	})
}

func TestWineStartupRetirementClearsAllPermissionEvidence(t *testing.T) {
	a := Attribution{Status: "corroborated-runtime-table", Application: &Application{Kind: "wine"},
		Table: &TableEvidence{Owners: []WindowsOwner{{PID: 12}}}, Association: &Association{},
		ReportedWine: &WineConnectionReport{}, WineUDPCheck: &WineUDPCheck{Code: "verified"}, freshConnectionProof: true}
	a.rejectWineSession(ReasonRuntimeObserverUnavailable, "session retired")
	if a.Application != nil || a.Principal() != nil || a.Table != nil || a.ReportedWine != nil || a.Association != nil ||
		a.FreshConnectionProof() || a.WineUDPCheck != nil || a.Status != "unidentified" || a.ReasonCode != ReasonRuntimeObserverUnavailable {
		t.Fatal("retired session retained authorization evidence")
	}
}

func TestWineStartupGroupedRetirementIsLocal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		alpha, beta := x.broker(t, "alpha"), x.broker(t, "beta")
		for _, p := range []*Process{alpha, beta} {
			x.m.sessionResolve(Flow{}, Attribution{}, p, "/bin", true)
			s := x.m.sessions[wineSessionKey(*p)]
			s.table = &WineTable{dead: true} // No subprocess. The callback supplies the rows.
		}
		entered, resume := make(chan struct{}), make(chan struct{})
		resolve := func(p *Process) []Attribution {
			group := &wineGroupSession{resolve: func(*WineTable) []Attribution {
				if p == alpha {
					close(entered)
					<-resume
				}
				rows := make([]Attribution, 2)
				for i := range rows {
					app := x.byPfx[p.Application.Prefix].app
					rows[i] = Attribution{Status: "corroborated-runtime-table", Application: &app,
						Table: &TableEvidence{}, Association: &Association{}, ReportedWine: &WineConnectionReport{},
						WineUDPCheck: &WineUDPCheck{Code: "verified"}, freshConnectionProof: true}
				}
				return rows
			}}
			x.m.sessionResolvePriority(Flow{}, Attribution{}, p, "/bin", true, true, group)
			return group.rows
		}
		done := make(chan []Attribution, 1)
		go func() { done <- resolve(alpha) }()
		<-entered
		x.m.mu.Lock()
		key := wineSessionKey(*alpha)
		old := x.m.sessions[key]
		removed := x.m.retireLocked(key, old)
		x.m.mu.Unlock()
		cleanupAll(removed)
		healthy := resolve(beta)
		close(resume)
		retired := <-done
		if len(removed) != 0 || !old.released || old.pins != 0 || len(healthy) != 2 || len(retired) != 2 {
			t.Fatal("wrong pin lifetime or row count")
		}
		for i, a := range retired {
			if a.Status != "unidentified" || a.ReasonCode != ReasonRuntimeObserverUnavailable || a.Application != nil ||
				a.Table != nil || a.Association != nil || a.ReportedWine != nil || a.WineUDPCheck != nil || a.FreshConnectionProof() {
				t.Fatal("retired group retained evidence on row", i)
			}
		}
		for i, a := range healthy {
			if a.Application == nil || a.Application.Key != "key-beta" || a.Application.Prefix != beta.Application.Prefix ||
				a.Table == nil || !a.FreshConnectionProof() {
				t.Fatal("unaffected group lost evidence on row", i)
			}
		}
	})
}

// Only the first observation within Activity can start a missing helper.
// A manual analysis can try once after the cooldown. Watches cannot spin it.
func TestWineStartupBackoffAndExplicitAnalysis(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		calls := injectStartupFailures(x, 5, errWineCensusDeadline)
		p := x.broker(t, "alpha")
		discover := func(d wineDemand) {
			if !x.m.tryActivityCensus() {
				t.Fatal("no slot")
			}
			s, setup, why := x.m.pinSession(*p, d)
			if s == nil {
				t.Fatalf("discovery: %s", why)
			}
			if setup {
				x.m.startSession(s, p, "/bin")
			}
			x.m.unpin(s)
			<-x.m.census
		}
		discover(wineActivity)
		for i, delay := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
			time.Sleep(delay - time.Nanosecond)
			x.resolve(t, "alpha", true)
			discover(wineRecheck)
			time.Sleep(time.Nanosecond)
			discover(wineActivity)
			if calls.Load() != int32(i+1) {
				t.Fatal("early retry", i, calls.Load())
			}
			x.resolve(t, "alpha", true)
		}
		for range 100 {
			time.Sleep(time.Second)
			discover(wineActivity)
			x.resolve(t, "alpha", true)
		}
		if calls.Load() != 4 {
			t.Fatal("automatic attempts escaped cap", calls.Load())
		}
		discover(wineRecheck)
		for range 29 {
			time.Sleep(time.Second)
			discover(wineRecheck)
			x.resolve(t, "alpha", true)
		}
		if calls.Load() != 5 {
			t.Fatal("explicit watch retried", calls.Load())
		}
		time.Sleep(time.Second)
		discover(wineRecheck)
		if a, ok := x.resolve(t, "alpha", false); !ok || a.Application == nil || a.Application.Key != "key-alpha" || calls.Load() != 6 {
			t.Fatal("explicit recheck failed to recover")
		}
	})
}

func TestWineStartupOnlyTypedInitialDeadlineRetries(t *testing.T) {
	for _, err := range []error{errors.New("runtime census deadline"), errors.New("unsupported runtime"), errors.New("observer stopped"), errors.New("different broker")} {
		t.Run(err.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				x := newCensusFixture(t)
				defer x.m.Close()
				calls := injectStartupFailures(x, 1, err)
				x.resolve(t, "alpha", true)
				time.Sleep(time.Hour)
				for _, d := range []wineDemand{wineTry, winePacket, wineActivity, wineRecheck} {
					s, setup, _ := x.m.pinSession(*x.broker(t, "alpha"), d)
					if setup || s == nil || s.failure != wineStartupCensus || calls.Load() != 1 {
						t.Fatal("untyped or terminal failure retried")
					}
					x.m.unpin(s)
				}
			})
		})
	}
}

func TestWineStartupWaiterCannotReviveRetiredGeneration(t *testing.T) {
	for _, stop := range []bool{false, true} {
		t.Run(fmt.Sprint("shutdown=", stop), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				x := newCensusFixture(t)
				defer x.m.Close()
				x.resolve(t, "alpha", true)
				one, _ := x.m.acquireCensus(false, false)
				two, _ := x.m.acquireCensus(false, false)
				out := make(chan Attribution, 1)
				go func() { a, _ := x.resolve(t, "alpha", true); out <- a }()
				synctest.Wait()
				key := wineSessionKey(*x.broker(t, "alpha"))
				cached := x.m.sessions[key]
				if stop {
					x.m.Close()
				} else {
					x.m.mu.Lock()
					retired := x.m.retireLocked(key, cached)
					x.m.mu.Unlock()
					cleanupAll(retired)
				}
				one()
				two()
				if a := <-out; a.Application != nil || a.ReportedWine != nil || !cached.released || cached.pins != 0 {
					t.Fatal("retired generation supplied evidence")
				}
			})
		})
	}
}

func TestWineStartupFailedActivityIsVisibleAndYields(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		if a, _ := x.resolve(t, "beta", true); a.Application == nil {
			t.Fatal("warm prefix")
		}
		p := x.broker(t, "alpha")
		p.Executable = "/runtime/wineserver"
		app := ActivityProcess{PID: p.PID, Start: p.Start, UID: p.UID, Executable: p.Executable, ExecutableRevision: p.ExecutableRevision, Application: p.Application}
		observe := func() ActivityRow {
			s := ActivitySnapshot{Complete: true, Processes: map[string]ActivityProcess{"broker": app},
				Rows: []ActivityRow{{Owners: []string{"broker"}, Socket: Socket{Protocol: "udp"}}}}
			x.m.AnnotateActivity(&s)
			return s.Rows[0]
		}
		release, done := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		x.m.setupSession = func(s *observedWine, p *Process, _ string) {
			calls.Add(1)
			<-release
			s.initialFailure(errWineCensusDeadline)
			close(s.ready)
		}
		if !x.m.tryActivityCensus() {
			t.Fatal("discovery unavailable")
		}
		s, setup, _ := x.m.pinSession(*p, wineActivity)
		if s == nil || !setup {
			t.Fatal("initial discovery unavailable")
		}
		go func() {
			x.m.startSession(s, p, "")
			x.m.unpin(s)
			<-x.m.census
			close(done)
		}()
		synctest.Wait()
		beta, ok := x.resolve(t, "beta", false)
		held := len(x.m.census)
		close(release)
		<-done
		if !ok || beta.Application == nil || beta.Application.Key != "key-beta" || held != 1 {
			t.Fatal("discovery blocked packet work")
		}
		for i := 0; i < 100; i++ {
			row := observe()
			if row.RuntimeApplication != nil || !strings.Contains(row.Evidence, "Recheck Unidentified") || calls.Load() != 1 {
				t.Fatalf("refresh %d hid or restarted a failed session: %+v", i, row)
			}
			time.Sleep(time.Second)
		}
	})
}

func TestWineStartupRetryRefusesChangedBroker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		calls := injectStartupFailures(x, 1, errWineCensusDeadline)
		x.resolve(t, "alpha", true)
		time.Sleep(time.Minute)
		for _, change := range []func(*Process){
			func(p *Process) { p.UID++ }, func(p *Process) { p.PIDNS = "other" },
			func(p *Process) { p.NetNS = "other" }, func(p *Process) { p.MountNS = "other" },
			func(p *Process) { p.BootID = "other" }, func(p *Process) { p.Executable = "other" },
		} {
			p := x.broker(t, "alpha")
			change(p)
			a, done := x.m.sessionResolve(Flow{}, Attribution{}, p, "/bin", true)
			if !done || a.Application != nil || a.ReasonCode != ReasonRuntimeObserverUnavailable || calls.Load() != 1 {
				t.Fatal("changed broker started a retry")
			}
		}
		if a, ok := x.resolve(t, "alpha", true); !ok || a.Application == nil || calls.Load() != 2 {
			t.Fatal("refusal destroyed the valid generation")
		}
	})
}

func TestWineStartupExplicitDiscoveryCannotSpin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x := newCensusFixture(t)
		defer x.m.Close()
		calls := injectStartupFailures(x, 100, errWineCensusDeadline)
		p := x.broker(t, "alpha")
		for range 120 {
			s, setup, _ := x.m.pinSession(*p, wineRecheck)
			if setup {
				x.m.startSession(s, p, "")
			}
			x.m.unpin(s)
			x.resolve(t, "alpha", true)
			time.Sleep(250 * time.Millisecond)
		}
		if calls.Load() != 1 {
			t.Fatal("explicit watch bypassed cooldown", calls.Load())
		}
	})
}

func TestWineStartupTerminalFailuresRemainSeparate(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want wineStartupFailure
	}{
		{errWineLifetime, wineStartupLifetime},
		{errWineCapability, wineStartupContract},
		{fmt.Errorf("%w: /private/test.exe", errWineCensusContract), wineStartupContract},
		{errors.New("open /private/test.exe: permission denied"), wineStartupCensus},
	} {
		x := newCensusFixture(t)
		calls := injectStartupFailures(x, 1, tc.err)
		a, _ := x.resolve(t, "alpha", true)
		s := x.m.sessions[wineSessionKey(*x.broker(t, "alpha"))]
		if s.failure != tc.want || s.retryDue(wineRecheck) || !s.retryAt.IsZero() || strings.Contains(a.Reason, "private") || calls.Load() != 1 {
			t.Fatalf("unexpected startup failure: %+v", a)
		}
		x.m.Close()
	}
}
