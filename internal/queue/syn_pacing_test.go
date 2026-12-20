package queue

import (
	"sync"
	"testing"
	"time"
)

func TestSYNProgress(t *testing.T) {

	p := job(1, 1111)
	p.flow.Protocol = "tcp"
	k := p.key()
	w := packetWorkers{synWidth: 2, synWorkers: 2, jobs: map[string][]packetJob{k: {p}}}
	w.ready[0] = []string{k}
	w.wake[0] = sync.NewCond(&w.mu)
	now := time.Now()

	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.paceSYNLocked(now) {
		t.Fatal("unpaced burst")
	}
	timer := w.synWatch
	defer timer.Stop()
	if w.paceSYNLocked(now.Add(synProgressWindow)) {
		t.Fatal("stalled workers held the lane")
	}
	if w.synWatch != timer {
		t.Fatal("duplicate timer")
	}
	w.jobs[k][0].flow.Direction = "incoming"
	if w.paceSYNLocked(now) {
		t.Fatal("listener blocked")
	}
	w.jobs[k][0].flow.Protocol = "udp"
	if w.paceSYNLocked(now) {
		t.Fatal("UDP blocked")
	}
}

func TestSYNStallReleasesGeneralLane(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan uint32, 4)
	w := newPacketLanes(4, 0, func(p packetJob, _, _ bool) bool {
		entered <- p.id
		<-release
		return true
	}, nil)
	defer func() { close(release); w.stop() }()
	w.mu.Lock()
	w.synWidth = 2
	w.mu.Unlock()
	for i := 0; i < 4; i++ {
		p := job(uint32(i), 1111+i)
		p.flow.Protocol = "tcp"
		if !w.submit(p) {
			t.Fatal("submit", i)
		}
	}
	for i := 0; i < 4; i++ {
		receiveID(t, entered)
	}
}
