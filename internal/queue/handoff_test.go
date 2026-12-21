package queue

import (
	"context"
	"flowgate/internal/queuehealth"
	"sync"
	"testing"
	"time"
)

func TestHandoffRequiresPressureAndBoundsRecovery(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	now := time.Now()
	for _, r := range []*queuehealth.KernelSample{nil, {Packets: 111, Sequence: 100, QueueDrops: 1}, {Packets: 129, Sequence: 100, QueueDrops: 1}, {Packets: 128, Sequence: 150, QueueDrops: 1}, {Packets: 128, Sequence: 10, QueueDrops: 1}} {
		w.observeHandoff(10, r, now)
		if w.handoff.active {
			t.Fatalf("armed for %+v", r)
		}
	}
	row := &queuehealth.KernelSample{Packets: 128, Sequence: 100, QueueDrops: 1}
	w.observeHandoff(10, row, now)
	if !w.handoff.draining(11, now) {
		t.Fatal("no progress on full queue")
	}
	row.Sequence++
	row.QueueDrops++
	w.observeHandoff(11, row, now.Add(time.Millisecond))
	if w.handoff.through != 137 || w.handoff.until != now.Add(AdmissionWait) || w.handoff.rounds != 1 {
		t.Fatal(w.handoff)
	}
	if !w.handoff.draining(137, now) || w.handoff.draining(138, now) {
		t.Fatal("unbounded drain")
	}
	w.observeHandoff(11, row, now)
	if w.handoff.active {
		t.Fatal("renewed recovery without yielding")
	}
	now = now.Add(AdmissionWait)
	w.observeHandoff(11, row, now)
	if !w.handoff.active || w.handoff.draining(20, now.Add(AdmissionWait)) {
		t.Fatal("deadline extended")
	}
	now = now.Add(AdmissionWait)
	row.Sequence = 2
	row.QueueDrops++
	w.observeHandoff(^uint32(0)-3, row, now)
	if !w.handoff.draining(0, now) || !w.handoff.draining(2, now) || w.handoff.draining(124, now) {
		t.Fatal("wrong wrap handling")
	}
}

func TestHandoffUsesOnlyAvailableAttributionSlots(t *testing.T) {
	w := newPacketLanes(0, 0, nil, func(packetJob, rejectionCause) { t.Error("displaced charged packet") })
	defer w.stop()
	for i := 1; i <= openingWatermark; i++ {
		if !w.submit(pressureJob(i)) {
			t.Fatal(i)
		}
	}
	w.openSYNLocked(time.Now())
	row := &queuehealth.KernelSample{Packets: 128, Sequence: 122, QueueDrops: 1}
	w.observeHandoff(openingWatermark, row, time.Now())
	for i := openingWatermark + 1; i <= MaxAttributionPackets; i++ {
		if !w.submitWait(context.Background(), pressureJob(i)) {
			t.Fatal(i)
		}
	}
	if w.submitWait(context.Background(), pressureJob(49)) {
		t.Fatal("capacity increased")
	}
	g := w.healthGauges()
	if g.AttributionPackets != MaxAttributionPackets || g.AdmissionWaits != "0" || g.HandoffRefusals != "1" || g.GlobalRefusals != "1" || g.HandoffRecoveries != "1" {
		t.Fatal(g)
	}
	w.observeHandoff(row.Sequence, row, time.Now())
	if w.handoff.active {
		t.Fatal("caught-up check did not stop drain")
	}
}

func TestHandoffWorkerStopRaces(t *testing.T) {
	for i := 0; i < 50; i++ {
		var mu sync.Mutex
		completed := map[uint32]int{}
		finish := func(p packetJob) { mu.Lock(); completed[p.id]++; mu.Unlock() }
		start := make(chan struct{})
		w := newPacketLanes(2, 0, func(p packetJob, stop, census bool) bool { <-start; finish(p); return true }, func(p packetJob, _ rejectionCause) { finish(p) })
		for id := 1; id <= MaxAttributionPackets; id++ {
			if !w.submit(pressureJob(id)) {
				t.Fatal(id)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan bool, 1)
		go func() { done <- w.submitWait(ctx, pressureJob(49)) }()
		stopped := make(chan struct{})
		go func() {
			w.observeHandoff(48, &queuehealth.KernelSample{Packets: 128, QueueDrops: 1, Sequence: 120}, time.Now())
			w.stop()
			close(stopped)
		}()
		close(start)
		cancel()
		admitted := <-done
		<-stopped
		want := MaxAttributionPackets
		if admitted {
			want++
		}
		if len(completed) != want || w.count != 0 || w.bytes != 0 {
			t.Fatal(admitted, completed, w.count, w.bytes)
		}
		for id := 1; id <= want; id++ {
			if completed[uint32(id)] != 1 {
				t.Fatal(id, completed)
			}
		}
	}
}
