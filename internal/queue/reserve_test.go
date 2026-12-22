package queue

import (
	"context"
	"testing"
	"time"
)

func TestLaneReservePrefersEligibleHead(t *testing.T) {
	for _, debt := range []int{0, 1, MaxRecentPreferredTurns} {
		w := newPacketLanes(0, 0, nil, nil)
		defer w.stop()
		w.mixedLanes = true
		w.reserveMixed = true
		w.synWidth = AttributionWorkers - 1
		w.synWorkers = w.synWidth
		now := time.Now()
		for i := range 5 {
			p := job(uint32(i+1), 5000+i)
			if i < 2 {
				p.flow.Protocol = "tcp"
			}
			if !w.submit(p) {
				t.Fatal("admission")
			}
			if i == 1 {
				w.completedLocked(p.key(), now)
			}
		}
		w.recentPreferredTurns = debt
		for i := 0; i < 3; i++ {
			if w.paceSYNLocked(now) {
				t.Fatal("blocked mixed turn")
			}
			at := w.generalTurnLocked(now)
			if at != 2 {
				t.Fatalf("got head %d, want oldest eligible at index 2 (debt %d)", at, debt)
			}
			w.ready[0] = append(w.ready[0][:at], w.ready[0][at+1:]...)
		}
		if !w.paceSYNLocked(now) {
			t.Fatal("all openings should wait for a worker")
		}
		w.synWorkers--
		if w.generalTurnLocked(now) != 0 || w.recentPreferredTurns != 0 {
			t.Fatal("oldest opening did not regain its turn")
		}
	}
}

func TestLaneReserveDebtAtHead(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	w.reserveMixed, w.mixedLanes = true, true
	w.synWidth, w.synWorkers = 7, 7
	w.coldWorkers = 1
	w.recentPreferredTurns = MaxRecentPreferredTurns
	if !w.submit(job(1, 1000)) {
		t.Fatal("admission")
	}
	if w.generalTurnLocked(time.Now()) != 0 || w.recentPreferredTurns != MaxRecentPreferredTurns || w.laneFIFO != 0 || w.reservedTurns != 1 {
		t.Fatal("restricted turn consumed debt")
	}
	w.synWorkers = 5
	if w.generalTurnLocked(time.Now()) != 0 || w.recentPreferredTurns != 0 || w.laneFIFO != 1 || w.reservedTurns != 1 {
		t.Fatal("cold target consumed reserve")
	}
}

func TestLaneReserveRepeatedArrivals(t *testing.T) {
	started := make(chan uint32, 32)
	unblock := make(chan struct{})
	w := newPacketLanes(AttributionWorkers, 0, func(p packetJob, stop, census bool) bool {
		if !stop {
			started <- p.id
			if p.flow.Protocol == "tcp" {
				<-unblock
			}
		}
		return true
	}, nil)
	w.mu.Lock()
	w.reserveMixed, w.mixedLanes = true, true
	w.synWidth = AttributionWorkers - 1
	w.mu.Unlock()
	defer func() {
		close(unblock)
		w.stop()
		if w.count != 0 || w.bytes != 0 || w.synWorkers != 0 || len(w.jobs) != 0 || len(w.active) != 0 {
			t.Fatal("stale worker state")
		}
	}()
	for i := 1; i <= 9; i++ {
		p := job(uint32(i), 2000+i)
		p.flow.Protocol = "tcp"
		if !w.submit(p) {
			t.Fatal("admission")
		}
	}
	for range 7 {
		receiveID(t, started)
	}
	for i := 10; i < 20; i++ {
		if !w.submitNow(context.Background(), job(uint32(i), 2000+i)) {
			t.Fatal("udp rejected")
		}
		if got := receiveID(t, started); got != uint32(i) {
			t.Fatalf("opening borrowed reserved turn: %d", got)
		}
	}
	if w.healthGauges().ReservedTurns != 10 {
		t.Fatal("missing reserved turns")
	}
	unblock <- struct{}{}
	if id := receiveID(t, started); id != 8 {
		t.Fatalf("oldest opening starved: %d", id)
	}
}

func TestLaneReserveIncomingBeforeUDP(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	w.reserveMixed, w.mixedLanes = true, true
	w.synWidth, w.synWorkers = 7, 7
	for i := range 3 {
		p := job(uint32(i+1), 4000+i)
		if i < 2 {
			p.flow.Protocol = "tcp"
		}
		if i == 1 {
			p.flow.Direction = "incoming"
		}
		if !w.submit(p) {
			t.Fatal("admission")
		}
	}
	if w.generalTurnLocked(time.Now()) != 1 {
		t.Fatal("oldest eligible non-opening skipped")
	}
	g := w.healthGauges()
	if !g.ReservedMixed || g.ReservedTurns != 1 || g.LaneUDP != 0 {
		t.Fatal(g)
	}
	w.stopped = true
	if w.paceSYNLocked(time.Now()) || w.generalTurnLocked(time.Now()) != 0 {
		t.Fatal("reservation delayed stop")
	}
}

func TestLaneReserveTransfer(t *testing.T) {
	start := make(chan uint32, 16)
	release := make(chan struct{})
	transfer := make(chan struct{})
	inCensus := make(chan uint32, 1)
	w := newPacketLanes(AttributionWorkers, 1, func(p packetJob, stop, census bool) bool {
		if stop {
			return true
		}
		if census {
			inCensus <- p.id
			<-release
			return true
		}
		start <- p.id
		if p.id == 1 {
			<-transfer
			return false
		}
		<-release
		return true
	}, nil)
	w.mu.Lock()
	w.reserveMixed, w.mixedLanes = true, true
	w.synWidth = AttributionWorkers - 1
	w.mu.Unlock()
	defer func() {
		close(release)
		w.stop()
		if w.censusCount != 0 || w.count != 0 || w.synWorkers != 0 {
			t.Fatal("unreleased charge")
		}
	}()
	for i := 1; i <= 8; i++ {
		p := job(uint32(i), 3000+i)
		p.flow.Protocol = "tcp"
		if !w.submit(p) {
			close(transfer)
			t.Fatal("admission")
		}
	}
	for range 7 {
		receiveID(t, start)
	}
	close(transfer)
	if receiveID(t, inCensus) != 1 || receiveID(t, start) != 8 {
		t.Fatal("transfer blocked opening")
	}
}
