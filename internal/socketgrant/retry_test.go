package socketgrant

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func retryFixture(t *testing.T, check func(uint32) bool) (*QueueOrder, <-chan Key) {
	t.Helper()
	q := OrderFrom(WithQueueOrder(t.Context()))
	q.BindPressure(check)
	q.EnableRetry(t.Context(), nil)
	t.Cleanup(q.Close)
	activated := make(chan Key, MaxEntries+1)
	q.setRetry(func(g *publication) {
		if q.publish(g.key, g, func() barrierResult { return barrierWritten }) {
			activated <- g.key
		}
	})
	return q, activated
}

func activatedRoute(t *testing.T, c <-chan Key) Key {
	t.Helper()
	select {
	case k := <-c:
		return k
	case <-time.After(time.Second):
		t.Fatal("no reconsideration")
		return Key{}
	}
}

func TestQueueOrderRetryTCPHeadCatchup(t *testing.T) {
	udp, k := orderedRoute()
	tcp := udp
	tcp.Protocol = "tcp"
	q, c := retryFixture(t, func(id uint32) bool { return id == 2 })
	q.Enqueue(1, udp)
	q.watch(k, func(key Key) {
		if q.drained(key) {
			t.Error("early drain")
		}
	})
	q.Verdict(1, true)
	if s := q.Handoffs(); s.Pending != 1 || s.Published != 0 {
		t.Fatal(s)
	}
	q.Enqueue(2, tcp)
	q.Verdict(2, true)
	if activatedRoute(t, c) != k {
		t.Fatal("wrong route")
	}
	q.Enqueue(2, tcp)
	q.Close()
	if s := q.Handoffs(); s.Pending != 0 || s.Published != 1 || s.Recovered != 1 {
		t.Fatal(s)
	}
}

func TestQueueOrderRetryRolloverAndRefusal(t *testing.T) {
	udp, k := orderedRoute()
	tcp := udp
	tcp.Protocol = "tcp"
	q, c := retryFixture(t, func(id uint32) bool { return id == 0 })
	other := k
	other.DestinationPort[1]++
	q.Enqueue(^uint32(0)-2, tcp)
	for _, key := range []Key{k, other} {
		q.watch(key, func(Key) { t.Error("unexpected allow") })
		if q.drained(key) {
			t.Fatal("unread notifications")
		}
	}
	q.Enqueue(^uint32(0)-1, udp)
	q.Enqueue(^uint32(0), tcp)
	q.Enqueue(0, tcp)
	if activatedRoute(t, c) != other || q.Handoffs().Outstanding != 1 {
		t.Fatal("pending UDP skipped")
	}
	q.Verdict(^uint32(0)-1, false)
	if activatedRoute(t, c) != k {
		t.Fatal("wrong route after refusal")
	}
	q.Close()
	if s := q.Handoffs(); s.Pending != 0 || s.Recovered != 2 {
		t.Fatal(s)
	}
}

func TestQueueOrderRetryFinalRecheck(t *testing.T) {
	for _, op := range []string{"forget", "epoch", "retire", "replacement", "republish", "cancel", "abort", "newUDP", "observation"} {
		t.Run(op, func(t *testing.T) {
			udp, k := orderedRoute()
			tcp := udp
			tcp.Protocol = "tcp"
			var n atomic.Int32
			inside, resume := make(chan struct{}), make(chan struct{})
			q, c := retryFixture(t, func(id uint32) bool {
				if id == 1 {
					return false
				}
				if n.Add(1) == 2 {
					close(inside)
					<-resume
				}
				return op != "observation" || n.Load() == 1
			})
			q.Enqueue(1, tcp)
			q.watch(k, func(Key) {})
			if q.drained(k) {
				t.Fatal("premature")
			}
			q.Enqueue(2, tcp)
			select {
			case <-inside:
			case <-time.After(time.Second):
				close(resume)
				t.Fatal("no final probe")
			}
			switch op {
			case "forget":
				q.forget(k)
			case "epoch":
				q.invalidate(0)
			case "retire":
				q.invalidate(k.Interface)
			case "replacement":
				k.Cookie++
				q.watch(k, func(Key) {})
			case "republish":
				q.watch(k, func(Key) {})
			case "cancel":
				q.retry.cancel()
			case "abort":
				q.Abort()
			case "newUDP":
				q.Enqueue(3, udp)
			}
			before := q.Handoffs()
			close(resume)
			switch op {
			case "newUDP":
				if before.Pending != 1 || before.Outstanding != 1 {
					t.Fatal(before)
				}
			case "observation", "cancel":
				if before.Pending != 1 {
					t.Fatal(before)
				}
			default:
				if before.Pending != 0 || before.Invalidated != 1 {
					t.Fatal(before)
				}
			}
			q.Close()
			if len(c) != 0 || q.Handoffs().Pending != 0 || q.Handoffs().Outstanding != 0 {
				t.Fatal(q.Handoffs())
			}
		})
	}
}

func TestQueueOrderRetryProgressDuringProbe(t *testing.T) {
	_, k := orderedRoute()
	q := OrderFrom(WithQueueOrder(context.Background()))
	q.EnableRetry(t.Context(), nil)
	defer q.Close()
	udp, _ := orderedRoute()
	tcp := udp
	tcp.Protocol = "tcp"
	q.Bind(func(head uint32) bool {
		if head == 1 {
			q.Enqueue(2, tcp)
			return false
		}
		return head == 2
	})
	c := make(chan Key, 1)
	q.setRetry(func(g *publication) {
		if q.publish(g.key, g, func() barrierResult { return barrierWritten }) {
			c <- g.key
		}
	})
	q.watch(k, func(Key) {})
	q.Enqueue(1, tcp)
	if q.drained(k) || activatedRoute(t, c) != k {
		t.Fatal("lost progress")
	}
}

func TestQueueOrderRetryPureProbeAfterTrailingDrop(t *testing.T) {
	udp, k := orderedRoute()
	q := OrderFrom(WithQueueOrder(t.Context()))
	var pressure atomic.Int32
	q.BindPressure(func(uint32) bool { pressure.Add(1); return false })
	q.EnableRetry(t.Context(), func() (uint32, bool) { return 2, true })
	defer q.Close()
	c := make(chan Key, 1)
	q.setRetry(func(g *publication) {
		if q.publish(g.key, g, func() barrierResult { return barrierWritten }) {
			c <- g.key
		}
	})
	q.Enqueue(1, udp)
	q.Enqueue(2, udp)
	q.watch(k, func(Key) { t.Error("early drain") })
	q.Verdict(1, true)
	if s := q.Handoffs(); s.Pending != 1 || s.Outstanding != 1 {
		t.Fatal(s)
	}
	q.Verdict(2, false)
	if activatedRoute(t, c) != k || pressure.Load() != 0 {
		t.Fatal("retry changed scheduler pressure")
	}
}

func TestQueueOrderRetryWakeSuppression(t *testing.T) {
	for _, base := range []uint32{10, ^uint32(0) - 2} {
		_, k := orderedRoute()
		q := OrderFrom(WithQueueOrder(t.Context()))
		udp, _ := orderedRoute()
		tcp := udp
		tcp.Protocol = "tcp"
		q.Bind(func(uint32) bool { return false })
		var reads atomic.Int32
		q.EnableRetry(t.Context(), func() (uint32, bool) {
			return base + 4, reads.Add(1) != 2
		})
		t.Cleanup(q.Close)
		c := make(chan Key, 1)
		q.setRetry(func(g *publication) {
			if q.publish(g.key, g, func() barrierResult { return barrierWritten }) {
				c <- g.key
			}
		})
		q.watch(k, func(Key) {})
		q.Enqueue(base, tcp)
		if q.drained(k) {
			t.Fatal("unread notifications")
		}
		q.Enqueue(base+1, tcp)
		deadline := time.Now().Add(time.Second)
		for {
			q.mu.Lock()
			waiting := q.retry.waiting
			q.mu.Unlock()
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no suppression")
			}
			time.Sleep(time.Microsecond)
		}
		q.Enqueue(base+2, tcp)
		q.Enqueue(base+3, tcp)
		q.ObserveHead(base + 4)
		if s := q.Handoffs(); s.Signals != 1 || s.Published != 0 {
			t.Fatal(s)
		}
		q.Enqueue(base+4, tcp)
		for reads.Load() < 2 {
			if time.Now().After(deadline) {
				t.Fatal("no probe at target")
			}
			time.Sleep(time.Microsecond)
		}
		q.ObserveHead(base + 4)
		if activatedRoute(t, c) != k || reads.Load() != 4 {
			t.Fatal(reads.Load())
		}
		q.Close()
	}
}

func TestQueueOrderRetryNoOp(t *testing.T) {
	_, k := orderedRoute()
	var ready atomic.Bool
	q := OrderFrom(WithQueueOrder(t.Context()))
	q.Bind(func(uint32) bool { return ready.Load() })
	q.EnableRetry(t.Context(), nil)
	defer q.Close()
	q.watch(k, func(Key) {})
	if q.drained(k) {
		t.Fatal("premature")
	}
	ready.Store(true)
	if q.publish(k, nil, func() barrierResult { return barrierUnchanged }) {
		t.Fatal("reported a new publication")
	}
	if s := q.Handoffs(); s.Pending != 0 || s.Unchanged != 1 || s.Published != 0 || s.Recovered != 0 {
		t.Fatal(s)
	}
}
