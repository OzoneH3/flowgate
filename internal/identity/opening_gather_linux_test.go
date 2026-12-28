//go:build go1.25

package identity

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func completeOpeningGroup(r *openingRounds, n int) {
	calls := make([]*openingCall, n)
	for i := range calls {
		calls[i] = &openingCall{turn: make(chan []*openingCall, 1)}
	}
	r.finish(calls)
}

func TestOpeningSmallRoundClearsWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := openingRounds{window: time.Millisecond}
		for n := 1; n <= 3; n++ {
			completeOpeningGroup(&r, 4)
			if r.gatherUntil.IsZero() {
				t.Fatal("four callers did not arm window")
			}
			completeOpeningGroup(&r, n)
			now := time.Now()
			r.resolve(Flow{}, func([]Flow) []Attribution { return []Attribution{{}} }, time.Second)
			if time.Since(now) != 0 {
				t.Fatalf("waited after %d callers", n)
			}
		}
	})
}

func TestOpeningReturnWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const window = 2 * time.Millisecond
		r := openingRounds{window: window}
		now := time.Now()
		observe := func(fs []Flow) []Attribution {
			out := make([]Attribution, len(fs))
			for i, f := range fs {
				out[i].Reason = f.Protocol
			}
			return out
		}
		if r.resolve(Flow{Protocol: "cold"}, observe, time.Second).Reason != "cold" || time.Since(now) != 0 {
			t.Fatal("cold caller waited")
		}
		completeOpeningGroup(&r, 4)
		// Time before the first caller counts against the window.
		time.Sleep(window / 2)
		done := make(chan string, 8)
		send := func(i int) {
			go func() { done <- r.resolve(Flow{Protocol: fmt.Sprint(i)}, observe, time.Second).Reason }()
			synctest.Wait()
		}
		send(0)
		if r.enough == nil {
			t.Fatal("no gathering")
		}
		send(1)
		if len(done) != 0 {
			t.Fatal("started before deadline")
		}
		time.Sleep(window / 2)
		synctest.Wait()
		if len(done) != 2 || time.Since(now) != window || r.busy || r.enough != nil || len(r.pending) != 0 {
			t.Fatal("window extended or callers stranded")
		}
		<-done
		<-done

		now = time.Now()
		completeOpeningGroup(&r, 6)
		for i := range 6 {
			send(i)
		}
		if len(done) != 6 || time.Since(now) != 0 || r.busy || r.enough != nil || len(r.pending) != 0 {
			t.Fatal("target did not wake the leader")
		}
		seen := map[string]bool{}
		for range 6 {
			seen[<-done] = true
		}
		if len(seen) != 6 {
			t.Fatal("result crossed callers")
		}
		time.Sleep(window)
		send(6)
		if len(done) != 1 || time.Since(now) != window {
			t.Fatal("expired window reused")
		}
	})
}

func TestOpeningGatherFreezeAndWithdrawal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := openingRounds{window: time.Second}
		completeOpeningGroup(&r, 4)
		started, release := make(chan int, 2), make(chan struct{})
		f := Flow{NetNS: "foreign"}
		observed := func(fs []Flow) []Attribution {
			started <- len(fs)
			<-release
			return make([]Attribution, len(fs))
		}
		done := make(chan Attribution, 4)
		send := func(wait time.Duration) {
			go func() { done <- r.resolve(f, observed, wait) }()
			synctest.Wait()
		}
		send(time.Minute)
		send(time.Millisecond)
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if len(done) != 1 || (<-done).ReasonCode != ReasonNamespaceMismatch || len(r.pending) != 0 {
			t.Fatal("unclaimed call did not withdraw")
		}
		send(time.Minute)
		time.Sleep(time.Second)
		synctest.Wait()
		if <-started != 2 {
			t.Fatal("wrong frozen group")
		}
		send(time.Minute)
		close(release)
		synctest.Wait()
		if <-started != 1 || len(done) != 3 || r.busy || r.enough != nil || len(r.pending) != 0 {
			t.Fatal("late caller or stuck handoff")
		}
	})
}

func TestOpeningGatherBounds(t *testing.T) {
	for _, tc := range []struct {
		n    int
		ns   string
		want int
	}{{MaxResolveBatch - 1, "a", MaxResolveBatch}, {MaxResolveBatch, "a", 1}, {1, "b", 1}} {
		var r openingRounds
		for range tc.n {
			r.pending = append(r.pending, &openingCall{flow: Flow{NetNS: tc.ns}})
		}
		group := r.gather([]*openingCall{{flow: Flow{NetNS: "a"}}})
		if len(group) != tc.want || len(group)+len(r.pending) != tc.n+1 {
			t.Fatal("batch or namespace bound", tc)
		}
	}
}
