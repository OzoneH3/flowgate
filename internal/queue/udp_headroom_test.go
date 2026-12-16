package queue

import (
	"flowgate/internal/daemon"
	"flowgate/internal/phasea"
	"slices"
	"testing"
	"time"
)

// The first observation can already be in progress when a burst arrives.
// Keep the exact same maximum as a full dispatch plus a waiting batch. No
// additional packet joins the active observation, even for the same peer.
func TestIncomingUDPShortDispatchCanUseIdleCapacity(t *testing.T) {
	const limit = MaxAttributionPerEndpoint + daemon.MaxUDPObservationBatch
	start, release := make(chan struct{}), make(chan struct{})
	var seen, displaced []uint32
	visit := func(jobs []packetJob, stop, census bool) bool {
		if stop || census {
			t.Error("unexpected stop or census")
		}
		if jobs[0].id == 1 {
			if len(jobs) != 1 {
				t.Errorf("initial observation grew: %d", len(jobs))
			}
			close(start)
			<-release
		}
		for _, j := range jobs {
			seen = append(seen, j.id)
		}
		return true
	}
	w := newPacketBatchLanes(1, 0, func(p packetJob, s, c bool) bool { return visit([]packetJob{p}, s, c) }, visit, func(j packetJob, cause rejectionCause) {
		if cause != rejectAdmission {
			t.Errorf("unexpected rejection: %d", cause)
		}
		displaced = append(displaced, j.id)
	})
	released := false
	defer func() {
		if !released {
			close(release)
		}
		w.stop()
	}()
	first := inboundDatagram(1, 1)
	if !w.submit(first) {
		t.Fatal("initial refusal")
	}
	select {
	case <-start:
	case <-time.After(time.Second):
		t.Fatal("first observation stalled")
	}
	for i := 2; i <= limit; i++ {
		if !w.submit(inboundDatagram(uint32(i), 1)) {
			t.Fatal("idle slot refused", i)
		}
	}
	if w.submit(inboundDatagram(limit+1, 1)) {
		t.Fatal("exceeded combined limit")
	}
	for i := 1; i <= SharedAttributionReserve+1; i++ {
		if !w.submit(job(uint32(100+i), 9000+i)) {
			t.Fatal("quiet endpoint refused", i)
		}
	}
	w.mu.Lock()
	key := first.key()
	ok := w.activeBatch[key] == 1 && len(w.jobs[key]) == limit-1 && w.count == MaxAttributionPackets && w.bytes == MaxAttributionPackets*first.size
	w.mu.Unlock()
	if !ok || !slices.Equal(displaced, []uint32{limit}) {
		t.Fatalf("charge or displacement: %v", displaced)
	}
	close(release)
	released = true
	waitWorkerState(t, w, func() bool { return w.count == 0 })
	var busy []uint32
	for _, id := range seen {
		if id < 100 {
			busy = append(busy, id)
		}
	}
	if len(seen) != MaxAttributionPackets || len(busy) != limit-1 {
		t.Fatal(seen)
	}
	for i, id := range busy {
		if id != uint32(i+1) {
			t.Fatalf("reordered burst %v", busy)
		}
	}
}

func TestIncomingUDPIdleCapacityBoundaries(t *testing.T) {
	for _, name := range []string{"compatible", "different token", "reply", "different interface", "mixed", "census", "reserve", "bytes"} {
		t.Run(name, func(t *testing.T) {
			w := newPacketBatchLanes(0, 0, nil, func([]packetJob, bool, bool) bool { return true }, func(packetJob, rejectionCause) { t.Error("idle borrower displaced existing work") })
			defer w.stop()
			next := inboundDatagram(MaxAttributionPerEndpoint+1, 2)
			for i := 1; i <= MaxAttributionPerEndpoint; i++ {
				p := inboundDatagram(uint32(i), byte(i%3+1))
				if name == "mixed" && i == 6 {
					p.flow.Interface++
				}
				if name == "bytes" {
					p.size = (MaxAttributionBytes - SharedAttributionByteReserve) / MaxAttributionPerEndpoint
				}
				if name == "reply" {
					p.token = phasea.OrdinaryReply
				}
				if !w.submit(p) {
					t.Fatal(i)
				}
			}
			switch name {
			case "different token":
				next.token = phasea.Reply
			case "reply":
				next.token = phasea.OrdinaryReply
			case "different interface":
				next.flow.Interface++
			case "census":
				w.census[next.key()] = true
			case "reserve":
				for i := 0; i < MaxAttributionPackets-SharedAttributionReserve-MaxAttributionPerEndpoint; i++ {
					if !w.submit(job(uint32(100+i), 9000+i)) {
						t.Fatal(i)
					}
				}
			}
			if got := w.submit(next); got != (name == "compatible") {
				t.Fatal("admitted", got)
			}
		})
	}
}
