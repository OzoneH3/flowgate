package queue

import (
	"testing"
	"time"
)

// Inspect turns with time and admissions frozen. Several peer destinations
// must not generate extra turns on a single ordering key.
func TestMixedWorkUsesBoundedTurns(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	tcp := job(1, 1111)
	tcp.flow.Protocol = "tcp"
	udp := job(2, 2222)
	for _, p := range []packetJob{tcp, udp, job(3, 3333)} {
		if !w.submit(p) {
			t.Fatal("admission")
		}
	}
	w.synWidth = 2
	now := time.Now()
	if w.generalTurnLocked(now) != 0 {
		t.Fatal("unsaturated FIFO")
	}
	w.synWorkers = 2
	for i := 0; i < MaxRecentPreferredTurns; i++ {
		if w.generalTurnLocked(now) != 1 {
			t.Fatal("cold UDP behind paced SYN")
		}
	}
	w.recent[udp.key()] = now
	if w.generalTurnLocked(now) != 0 {
		t.Fatal("recent traffic bypassed turn bound")
	}
	if w.generalTurnLocked(now) != 1 {
		t.Fatal("recent turn lost")
	}
	w.stopped = true
	delete(w.recent, udp.key())
	if w.generalTurnLocked(now) != 0 {
		t.Fatal("special shutdown priority")
	}
}
func TestSYNStallOpensOneProbePerWindow(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.synWidth, w.synWorkers = 2, 2
	now := time.Now()
	w.synProgress = now.Add(-synProgressWindow)
	if w.paceSYNLocked(now) {
		t.Fatal("stalled pipeline")
	}
	w.openSYNLocked(now)
	if !w.paceSYNLocked(now) {
		t.Fatal("one slow observation released every worker")
	}
	defer w.synWatch.Stop()
	if w.paceSYNLocked(now.Add(synProgressWindow)) {
		t.Fatal("blocked recovery")
	}
}

// A cold inventory may stall completely. Probes must remain possible,
// without granting a new 20 ms admission wait or an extra holding slot.
func TestColdProbeAndRelease(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.synWidth, w.coldWorkers = 2, 1
	now := time.Now()
	if !w.paceSYNLocked(now) {
		t.Fatal("no cold service turn")
	}
	defer w.synWatch.Stop()
	if w.paceSYNLocked(now.Add(synTurnWait)) {
		t.Fatal("stalled inventory starved unrelated SYN")
	}
	w.openSYNLocked(now.Add(synTurnWait))
	if !w.paceSYNLocked(now.Add(synTurnWait)) {
		t.Fatal("unbounded probes")
	}
	w.coldWorkers = 0
	if w.paceSYNLocked(now.Add(synTurnWait)) {
		t.Fatal("idle capacity not returned")
	}
	w.synWidth = 8
	w.coldWorkers = 8
	if w.openingTargetLocked() < 6 {
		t.Fatal("more than two turns borrowed")
	}
}

func TestColdWorkerStallAndShutdown(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan uint32, 4)
	w := newPacketLanes(3, 0, func(p packetJob, _, _ bool) bool { entered <- p.id; <-gate; return true }, nil)
	defer func() {
		close(gate)
		w.stop()
		if w.coldWorkers != 0 || w.count != 0 {
			t.Error("accounting at shutdown", w.coldWorkers, w.count)
		}
	}()
	w.enableFirstProofHolding(nil)
	w.mu.Lock()
	w.synWidth = 2
	w.mu.Unlock()
	if !w.submit(job(1, 1111)) {
		t.Fatal("cold submit")
	}
	receiveID(t, entered)
	w.mu.Lock()
	active := w.coldWorkers
	w.mu.Unlock()
	if active != 1 {
		t.Fatalf("expected one active proof, got %d", active)
	}
	syn := job(2, 2222)
	syn.flow.Protocol = "tcp"
	if !w.submit(syn) {
		t.Fatal("SYN rejected")
	}
	receiveID(t, entered)
}

func TestColdProbeResetsAtLastProof(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.coldWorkers = 2
	w.synWatch = time.AfterFunc(time.Hour, func() {})
	defer w.synWatch.Stop()
	w.releaseProofTurnLocked()
	if w.synWatch == nil {
		t.Fatal("cancelled pending recovery with another cold worker active")
	}
	w.releaseProofTurnLocked()
	if w.synWatch != nil {
		t.Fatal("cold probe blocked ordinary stall timer")
	}
	w.synWatch = time.AfterFunc(time.Hour, func() {})
	w.synWatch.Stop() // Stop returns false when a callback has already won.
	w.coldWorkers = 1
	w.releaseProofTurnLocked()
	if w.synWatch == nil {
		t.Fatal("stole timer from queued callback")
	}
}
