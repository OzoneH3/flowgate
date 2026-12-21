package queue

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestLaneCreditMatchesReference(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	now := time.Now()
	w.synWorkers = 7
	w.openingProgress = now
	for count := 0; count <= MaxAttributionPackets; count++ {
		w.count = count
		for _, lanes := range []bool{false, true} {
			w.mixedLanes = lanes
			for _, bytes := range []int{0, MaxAttributionBytes} {
				w.bytes = bytes
				for _, stop := range []bool{true, false} {
					w.stopped = stop
					for _, drain := range []bool{false, true} {
						w.handoff = handoffPressure{active: drain, through: 20, until: now.Add(time.Second)}
						// f314b2e2: pause := !w.stopped && !w.handoff.draining(s.last+1, now) && (full || w.paceOpeningAdmissionLocked("", now))
						// Every job in this fixture is a distinct outgoing opening.
						// Pin the old result independently of the live pacing helper.
						pace := count >= 32 && count < 48
						if lanes && count < MaxAttributionPackets-CensusWorkers {
							pace = false
						}
						want := !stop && !drain && (count >= MaxAttributionPackets || bytes > MaxAttributionBytes-(65535+40) || pace)
						if w.pauseReadLocked(9, now) != want {
							t.Fatalf("count=%d bytes=%d lanes=%t stop=%t drain=%t", count, bytes, lanes, stop, drain)
						}
					}
				}
			}
		}
		p := job(uint32(count+1), 1000+count)
		p.flow.Protocol = "tcp"
		w.jobs[p.key()] = []packetJob{p}
	}
	w.count, w.bytes, w.synWorkers = 0, 0, 0
	clear(w.jobs)
}

func TestLaneTurnBound(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	for i := 0; i < 4; i++ {
		p := job(uint32(i+1), 1000+i)
		if i == 0 {
			p.flow.Protocol = "tcp"
		}
		if !w.submit(p) {
			t.Fatal("admission")
		}
	}
	now := time.Now()
	if w.generalTurnLocked(now) != 0 || w.healthGauges().MixedLanes {
		t.Fatal("unexpected default priority")
	}
	w.mixedLanes = true
	w.synWidth, w.synWorkers = 7, 7
	if !w.healthGauges().MixedLanes {
		t.Fatal("missing gauge")
	}
	for _, want := range []int{1, 1, 0} {
		if w.paceSYNLocked(now) {
			t.Fatal("mixed work blocked")
		}
		got := w.generalTurnLocked(now)
		if got != want {
			t.Fatalf("got %d want %d", got, want)
		}
		if want == 0 {
			w.openSYNLocked(now)
			if w.synWorkers != AttributionWorkers {
				t.Fatal("expected FIFO to borrow the eighth worker")
			}
			w.synWorkers = 0
		}
		w.ready[0] = append(w.ready[0][:got], w.ready[0][got+1:]...)
	}
	g := w.healthGauges()
	b, err := json.Marshal(g)
	var fields map[string]any
	if err != nil || json.Unmarshal(b, &fields) != nil || fields["mixed_lanes"] != true || fields["lane_udp_overtakes"] != float64(2) || fields["lane_fifo_turns"] != float64(1) {
		t.Fatalf("missing lane evidence: %s (%v)", b, err)
	}
	if g.LaneUDP != 2 || g.LaneFIFO != 1 {
		t.Fatal("turn counters", g)
	}
}

func TestLaneStallProgress(t *testing.T) {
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
	w.mixedLanes = true
	w.synWidth = AttributionWorkers - 1
	w.mu.Unlock()
	defer func() {
		close(unblock)
		w.stop()
		if w.count != 0 || w.bytes != 0 || w.synWorkers != 0 || w.coldWorkers != 0 || w.censusCount != 0 || len(w.ready[0]) != 0 || len(w.jobs) != 0 || len(w.active) != 0 {
			t.Fatal("incomplete cleanup")
		}
	}()
	for i := 1; i <= 27; i++ {
		p := job(uint32(i), 2000+i)
		p.flow.Protocol = "tcp"
		if !w.submitNow(context.Background(), p) {
			t.Fatal("full")
		}
	}
	for i := 0; i < 7; i++ {
		receiveID(t, started)
	}
	w.mu.Lock()
	reserved := w.synWorkers == 7 && w.paceSYNLocked(time.Now().Add(AttributionTimeout))
	w.mu.Unlock()
	if !reserved {
		t.Fatal("homogeneous burst took last worker")
	}
	// Release a single worker without adding a key. The next queued
	// opening must start even though the TCP-only reserve is still active.
	unblock <- struct{}{}
	if next := receiveID(t, started); next < 8 || next > 27 {
		t.Fatalf("unexpected opening after completion: %d", next)
	}
	if !w.submitNow(context.Background(), job(28, 2200)) {
		t.Fatal("udp rejected")
	}
	if got := receiveID(t, started); got != 28 {
		t.Fatalf("got %d, wanted datagram", got)
	}
}

func TestLaneColdProofEscape(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	p := job(1, 2001)
	p.flow.Protocol = "tcp"
	if !w.submit(p) {
		t.Fatal("opening admission")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.ready[0]) != 1 {
		t.Fatal("expected a ready opening")
	}
	now := time.Now()
	w.mixedLanes = true
	w.synWidth = AttributionWorkers - 1
	w.coldWorkers = 1
	w.synProgress = now
	for n := 0; n < AttributionWorkers; n++ {
		w.synWorkers = n
		if w.paceSYNLocked(now.Add(synTurnWait-time.Nanosecond)) != (n >= 5) {
			t.Fatalf("wrong reservation at %d before cold timer", n)
		}
		if w.paceSYNLocked(now.Add(synTurnWait)) != (n == 7) {
			t.Fatalf("wrong reservation at %d after cold timer", n)
		}
		if n < 7 && w.laneHolds != 0 {
			t.Fatal("reserved below seven")
		}
	}
	w.synWorkers, w.coldWorkers = 0, 0
}
