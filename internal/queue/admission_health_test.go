package queue

import (
	"context"
	"testing"
	"time"
)

func TestAdmissionPressureGauges(t *testing.T) {
	w := newPacketWorkers(0, func(packetJob, bool) {})
	defer w.stop()
	for i := 0; i < MaxAttributionPackets; i++ {
		p := job(uint32(i), 8000+i)
		if i%2 == 0 {
			p.flow.Protocol = "tcp"
		}
		if !w.submit(p) {
			t.Fatal(i)
		}
	}
	if g := w.healthGauges(); g.AttributionTCP != 24 || g.AttributionUDP != 24 || g.AttributionPeak != 48 || g.ReadyEndpoints != 48 || g.ActiveWorkers != 0 {
		t.Fatal(g)
	}
	// A capacity signal without a release must not count as a second wait.
	w.signalCapacity()
	p := job(60, 7000)
	result := make(chan bool, 1)
	go func() { result <- w.submitWait(context.Background(), p) }()
	until := time.Now().Add(time.Second)
	for len(w.capacity) != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	w.mu.Lock()
	k := w.ready[0][0]
	w.ready[0] = w.ready[0][1:]
	w.bytes -= w.jobs[k][0].size
	w.count--
	delete(w.jobs, k)
	w.mu.Unlock()
	w.signalCapacity()
	if !<-result {
		t.Fatal("did not resume")
	}
	if g := w.healthGauges(); g.AttributionTCP != 23 || g.AttributionUDP != 25 || g.AdmissionWaits != "1" || g.AdmittedAfterWait != "1" || g.GlobalRefusals != "0" {
		t.Fatal(g)
	}
	p.deadline = time.Now().Add(10 * time.Millisecond)
	if w.submitWait(context.Background(), p) {
		t.Fatal("overflow")
	}
	if g := w.healthGauges(); g.GlobalRefusals != "1" || g.EndpointRefusals != "0" || g.AdmissionWaits != "2" {
		t.Fatal(g)
	}
}

func TestAdmissionEndpointLimitDistinct(t *testing.T) {
	w := newPacketWorkers(0, func(packetJob, bool) {})
	defer w.stop()
	p := job(1, 1111)
	for i := 0; i < MaxAttributionPerEndpoint; i++ {
		if !w.submit(p) {
			t.Fatal(i)
		}
	}
	if w.submitWait(context.Background(), p) {
		t.Fatal("overflow")
	}
	if g := w.healthGauges(); g.EndpointRefusals != "1" || g.GlobalRefusals != "0" || g.AdmissionWaits != "0" {
		t.Fatal(g)
	}
}
