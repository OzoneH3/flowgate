package socketgrant

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestFencePreID(t *testing.T) {
	for _, op := range []string{"pre-id", "lost", "dropped", "retire", "renew", "epoch", "close", "abort", "error", "slow", "rollover", "duplicate"} {
		t.Run(op, func(t *testing.T) {
			q := OrderFrom(WithQueueOrder(context.Background()))
			f, k := orderedRoute()
			var seq atomic.Uint32
			if op == "rollover" {
				seq.Store(^uint32(0))
				q.Enqueue(seq.Load(), f)
				q.Verdict(seq.Load(), false)
			}
			q.Bind(func(head uint32) bool { return head == seq.Load() })
			q.track(k, nil)
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
			var writes atomic.Int32
			var slow atomic.Uint64
			slow.Store(2)
			q.bindFence(func() error {
				close(entered)
				<-release
				if op == "error" {
					return errors.New("unavailable")
				}
				return nil
			}, func(tk fenceTicket) {
				q.publish(k, nil, func() barrierResult {
					if tk.slow != slow.Load() {
						return barrierFailed
					}
					writes.Add(1)
					return barrierWritten
				})
				done <- struct{}{}
			})
			if op == "duplicate" {
				q.mu.Lock()
				q.fence.pending[route(k)] = fenceTicket{pub: q.grants[route(k)], slow: 2}
				q.mu.Unlock()
			}
			q.schedule(k, nil, 2)
			<-entered
			if writes.Load() != 0 {
				t.Fatal("pre-ID packet overtaken")
			}
			switch op {
			case "pre-id", "rollover":
				q.Enqueue(seq.Add(1), f)
			case "lost":
				seq.Add(1)
			case "dropped":
				q.Enqueue(seq.Add(1), f)
				q.Verdict(seq.Load(), false)
			case "retire":
				q.forget(k)
			case "renew":
				q.track(k, nil)
			case "epoch":
				q.invalidate(0)
			case "close", "abort":
				q.Abort()
			case "slow":
				slow.Add(1)
			}
			close(release)
			switch op {
			case "retire", "renew", "epoch", "close", "abort", "error":
			default:
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("worker stalled")
				}
			}
			q.Close()
			if op == "error" && !q.FenceDisabled() {
				t.Fatal("failed fence not sticky")
			}
			want := int32(0)
			if op == "dropped" || op == "duplicate" {
				want = 1
			}
			if writes.Load() != want {
				t.Fatal(writes.Load())
			}
			if len(q.fence.pending) != 0 || q.Handoffs().Outstanding != 0 {
				t.Fatal(q.Handoffs())
			}
		})
	}
}

func TestFenceReplacementNeedsOwnWait(t *testing.T) {
	q := OrderFrom(WithQueueOrder(context.Background()))
	_, k := orderedRoute()
	q.track(k, nil)
	entered := make(chan struct{}, 2)
	proceed := make(chan struct{}, 2)
	defer close(proceed)
	commits := make(chan fenceTicket, 3)
	q.bindFence(func() error { entered <- struct{}{}; <-proceed; return nil }, func(tk fenceTicket) { commits <- tk })
	defer q.Abort()
	q.schedule(k, nil, 2)
	<-entered
	q.track(k, nil)
	q.schedule(k, nil, 3)
	other := k
	other.Interface++
	q.track(other, nil)
	q.schedule(other, nil, 9)
	proceed <- struct{}{}
	<-entered
	if len(commits) != 0 {
		t.Fatal("stale publication")
	}
	proceed <- struct{}{}
	for range 2 {
		select {
		case tk := <-commits:
			if tk.slow != 3 && tk.slow != 9 {
				t.Fatal(tk)
			}
		case <-time.After(time.Second):
			t.Fatal("lost batch")
		}
	}
	q.Close()
	if q.Handoffs().Fences != 2 {
		t.Fatal(q.Handoffs())
	}
}

func TestFenceCloseJoinsWait(t *testing.T) {
	q := OrderFrom(WithQueueOrder(context.Background()))
	_, k := orderedRoute()
	q.track(k, nil)
	entered, proceed, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	q.bindFence(func() error { close(entered); <-proceed; return nil }, func(fenceTicket) { t.Error("commit after abort") })
	q.schedule(k, nil, 1)
	<-entered
	q.Abort()
	go func() { q.Close(); close(done) }()
	select {
	case <-done:
		t.Fatal("Close returned before grace period")
	default:
	}
	close(proceed)
	<-done
}
