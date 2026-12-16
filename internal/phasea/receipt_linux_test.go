//go:build socketprototype && linux && cgo

package phasea

import (
	"testing"
	"time"
)

func TestArrivalQueuePrecision(t *testing.T) {
	a := arrival{Start: 1800456123987}
	exact := time.Unix(0, int64(a.Start/1000*1000))
	older, newer := exact.Add(-time.Microsecond), exact.Add(time.Microsecond)
	zero := time.Unix(0, 0)
	neg := time.Unix(-1, 0)
	if !a.matches(&exact) {
		t.Fatal("the queue rounds down to microseconds")
	}
	for _, stamp := range []*time.Time{nil, &older, &newer, &zero, &neg} {
		if a.matches(stamp) {
			t.Fatal("stale or absent queue witness", stamp)
		}
	}
}

func TestReceiptNumberReuse(t *testing.T) {
	for _, id := range []uint32{1, 2, ReceiverID - 1, ReceiverID} {
		old := Item{Ingress: id, proof: arrival{Start: 1000978}}
		next := Item{Ingress: id, proof: arrival{Start: 1001000}}
		for _, mark := range []uint32{id, Deliver | id, DeliverReturn | id} {
			entries := map[receiptKey]bool{old.receipt(mark): true, next.receipt(mark): true}
			if len(entries) != 2 {
				t.Fatal("collapsed arrival generations", mark)
			}
			delete(entries, old.receipt(mark))
			if !entries[next.receipt(mark)] || entries[old.receipt(mark)] {
				t.Fatal("retired another item", mark)
			}
		}
	}
	if got := (&Item{}).receipt(TicketBase | 1); got != (receiptKey{Mark: TicketBase | 1}) {
		t.Fatal("outgoing domain moved", got)
	}
}
