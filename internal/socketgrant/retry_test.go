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
		if q.publish(g.key, g, func() bool { return true }) {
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
			close(resume)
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
		if q.publish(g.key, g, func() bool { return true }) {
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
		if q.publish(g.key, g, func() bool { return true }) {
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
