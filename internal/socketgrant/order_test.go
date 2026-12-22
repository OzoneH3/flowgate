package socketgrant

import (
	"context"
	"flowgate/internal/identity"
	"net/netip"
	"sync"
	"testing"
)

func orderedRoute() (identity.Flow, Key) {
	f := identity.WithQueueOutputInterface(identity.Flow{
		Local: netip.MustParseAddrPort("192.0.2.1:1234"), Remote: netip.MustParseAddrPort("198.51.100.4:4321"),
		Direction: "outgoing", Protocol: "udp",
	}, 5)
	k := Key{Cookie: 9, Interface: 5, Source: [4]byte{192, 0, 2, 1}, Destination: [4]byte{198, 51, 100, 4},
		SourcePort: [2]byte{4, 210}, DestinationPort: [2]byte{16, 225}}
	return f, k
}

func TestQueueOrderFirstGrant(t *testing.T) {
	f, k := orderedRoute()
	if OrderFrom(context.Background()) != nil {
		t.Fatal("unaccelerated session has an order")
	}
	q := OrderFrom(WithQueueOrder(context.Background()))
	var head uint32 = 2
	q.Bind(func(id uint32) bool { return id == head })
	// Both earlier packets are still in the ordinary queue when the
	// initial census succeeds. Either can have a retained verdict.
	q.Enqueue(1, f)
	q.Enqueue(2, f)
	calls := 0
	q.watch(k, func(g Key) {
		if g != k {
			t.Fatalf("wrong grant: %+v", g)
		}
		if q.drained(g) {
			calls++
		}
	})
	if q.drained(k) {
		t.Fatal("published over an earlier packet")
	}
	q.Verdict(1, true)
	if calls != 0 || q.drained(k) {
		t.Fatal("second packet still waiting")
	}
	// One more has reached NFQUEUE, but not the adapter callback.
	head = 3
	q.Verdict(2, true)
	if calls != 0 || q.drained(k) {
		t.Fatal("unread kernel queue")
	}
	q.Enqueue(3, f)
	q.Verdict(3, true)
	q.Verdict(3, true)
	if calls != 1 || !q.drained(k) {
		t.Fatalf("handoff count %d", calls)
	}
	q.forget(k)
	if q.drained(k) {
		t.Fatal("revoked grant reappeared")
	}
}

func TestQueueOrderScopeAndRetirement(t *testing.T) {
	f, k := orderedRoute()
	q := OrderFrom(WithQueueOrder(context.Background()))
	q.Bind(func(uint32) bool { return true })
	calls := 0
	ready := func(g Key) {
		if q.drained(g) {
			calls++
		}
	}
	q.watch(k, ready)
	other := f
	other.Remote = netip.MustParseAddrPort("198.51.100.5:4321")
	q.Enqueue(1, other)
	q.Enqueue(2, identity.WithQueueOutputInterface(f, 6))
	other = f
	other.Direction = "incoming"
	q.Enqueue(3, other)
	other = f
	other.Protocol = "tcp"
	q.Enqueue(4, other)
	if !q.drained(k) {
		t.Fatal("unrelated flow or interface held the grant")
	}
	q.Enqueue(5, f)
	q.Verdict(5, false)
	if calls != 0 {
		t.Fatal("drop signalled readiness")
	}
	q.Enqueue(6, f)
	next := k
	next.Cookie++
	q.forget(k)
	q.watch(next, ready)
	q.forget(k)
	if q.drained(next) || q.drained(k) {
		t.Fatal("replacement skipped queued work")
	}
	q.Verdict(6, true)
	if calls != 1 || q.drained(k) || !q.drained(next) {
		t.Fatal("stale cookie")
	}
	q.Enqueue(7, f)
	q.Close()
	q.Verdict(7, true)
	if calls != 1 || q.drained(next) {
		t.Fatal("closed order activated")
	}
}

func TestQueueOrderRechecksDuringWatermark(t *testing.T) {
	f, k := orderedRoute()
	q := OrderFrom(WithQueueOrder(context.Background()))
	q.watch(k, func(Key) {})
	if q.drained(k) {
		t.Fatal("missing queue binding")
	}
	q.Bind(func(id uint32) bool {
		q.Enqueue(id+1, f)
		return true
	})
	if q.drained(k) {
		t.Fatal("new work queued during watermark read")
	}
}

func TestQueueOrderBounded(t *testing.T) {
	f, k := orderedRoute()
	for _, duplicate := range []bool{false, true} {
		q := OrderFrom(WithQueueOrder(context.Background()))
		q.Bind(func(uint32) bool { return true })
		q.watch(k, func(Key) { t.Fatal("invalid queue allowed a handoff") })
		for i := range maxOrderPackets + 1 {
			id := uint32(i)
			if duplicate {
				id = 1
			}
			q.Enqueue(id, f)
		}
		if len(q.packets) > maxOrderPackets || !q.closed {
			t.Fatal("unbounded or ambiguous queue")
		}
		for i := range maxOrderPackets + 1 {
			q.Verdict(uint32(i), true)
		}
		if q.drained(k) {
			t.Fatal("invalid queue drained")
		}
	}
}

func TestQueueOrderConcurrentCompletion(t *testing.T) {
	f, k := orderedRoute()
	q := OrderFrom(WithQueueOrder(context.Background()))
	q.Bind(func(uint32) bool { return true })
	done := make(chan Key, 128)
	q.watch(k, func(g Key) {
		if q.drained(g) {
			done <- g
		}
	})
	for i := range 128 {
		q.Enqueue(uint32(i), f)
	}
	var wg sync.WaitGroup
	for i := range 128 {
		wg.Add(1)
		go func() { defer wg.Done(); q.Verdict(uint32(i), true) }()
	}
	wg.Wait()
	if len(done) != 1 || <-done != k || len(q.packets)+len(q.counts) != 0 {
		t.Fatal("inconsistent drain")
	}
}

func TestBusyRouteSampleCannotLiftBarrier(t *testing.T) {
	f, k := orderedRoute()
	q := OrderFrom(WithQueueOrder(context.Background()))
	q.watch(k, func(Key) {})
	q.Enqueue(12, f)
	q.Bind(func(uint32) bool { t.Fatal("default sampled while busy"); return true })
	if q.drained(k) {
		t.Fatal("busy route")
	}
	sampled := false
	q.BindPressure(func(id uint32) bool {
		if id != 12 {
			t.Fatal(id)
		}
		sampled = true
		q.Verdict(12, false)
		return true
	})
	if q.drained(k) || !sampled {
		t.Fatal("busy at the start of the sample")
	}
}

func TestQueueOrderRetryDisabledTCPHeadCatchupNeedsAnotherRouteTrigger(t *testing.T) {
	udp, key := orderedRoute()
	tcp := udp
	tcp.Protocol = "tcp"
	q := OrderFrom(WithQueueOrder(context.Background()))
	defer q.Close()
	var kernelHead uint32 = 2
	q.BindPressure(func(head uint32) bool { return head == kernelHead })
	q.Enqueue(1, udp)
	attempts, ready := 0, 0
	q.watch(key, func(k Key) {
		attempts++
		if q.drained(k) {
			ready++
		}
	})

	// The route is idle after this Allow, but the next notification is unread.
	q.Verdict(1, true)
	if attempts != 1 || ready != 0 {
		t.Fatalf("unread TCP head: attempts=%d ready=%d", attempts, ready)
	}
	q.Enqueue(2, tcp)
	q.Verdict(2, true)
	if attempts != 1 || !q.drained(key) {
		t.Fatal("TCP catch-up should satisfy the probe without triggering it")
	}

	kernelHead = 3
	q.Enqueue(3, udp)
	q.Verdict(3, false)
	if attempts != 1 {
		t.Fatal("refusal retried the handoff")
	}
	kernelHead = 4
	q.Enqueue(4, udp)
	q.Verdict(4, true)
	if attempts != 2 || ready != 1 {
		t.Fatalf("next route Allow: attempts=%d ready=%d", attempts, ready)
	}
}

func (q *QueueOrder) drained(k Key) bool {
	return q.publish(k, nil, func() barrierResult { return barrierWritten })
}

func (q *QueueOrder) watch(k Key, drain func(Key)) {
	q.track(k, func(g *publication) { drain(g.key) })
}
