package queue

import (
	"context"
	"flowgate/internal/socketgrant"
	"testing"
	"time"
)

func pressureJob(i int) packetJob {
	p := job(uint32(i), 8000+i)
	p.flow.Protocol = "tcp"
	return p
}

func TestOpeningHeadroomRespectsProgressAndRank(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	for i := 1; i < openingWatermark; i++ {
		if !w.submit(pressureJob(i)) {
			t.Fatal("fill", i)
		}
	}
	now := time.Now()
	incoming := pressureJob(100)
	key := incoming.key()
	w.openSYNLocked(now)
	if w.paceOpeningAdmissionLocked(key, now) {
		t.Fatal("paced below watermark")
	}
	udp := job(60, 6060)
	if !w.submit(udp) || w.paceOpeningAdmissionLocked(key, now) {
		t.Fatal("counted UDP as SYN")
	}
	if !w.submit(pressureJob(openingWatermark)) || !w.paceOpeningAdmissionLocked(key, now) {
		t.Fatal("no headroom")
	}
	if w.paceOpeningAdmissionLocked(pressureJob(1).key(), now) {
		t.Fatal("existing queue")
	}
	w.recent[key] = now
	if w.paceOpeningAdmissionLocked(key, now) {
		t.Fatal("recent competitor")
	}
	delete(w.recent, key)
	if !w.paceOpeningAdmissionLocked(key, now.Add(openingStall-time.Nanosecond)) {
		t.Fatal("abandoned headroom during a transient scan")
	}
	w.openSYNLocked(now.Add(synTurnWait))
	if w.paceOpeningAdmissionLocked(key, now.Add(openingStall)) {
		t.Fatal("probe extended stall")
	}
	w.openingProgress = time.Now()
	if w.trySubmit(incoming, true) || !w.trySubmit(incoming, false) {
		t.Fatal("headroom remained locked after grace")
	}
	if !w.submit(job(80, 6080)) {
		t.Fatal("headroom withheld from independent traffic")
	}
	for w.count < MaxAttributionPackets {
		if !w.submit(pressureJob(w.count + 100)) {
			t.Fatal("capacity reduced")
		}
	}
	if w.paceOpeningAdmissionLocked(pressureJob(500).key(), w.openingProgress) {
		t.Fatal("changed full queue fairness")
	}
}

func TestOpeningHeadroomCallback(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		w := newPacketLanes(0, 0, nil, nil)
		for i := 0; i < openingWatermark; i++ {
			if !w.submit(pressureJob(i)) {
				t.Fatal(i)
			}
		}
		ctx, stop := context.WithCancel(context.Background())
		w.openSYNLocked(time.Now())
		if cancel {
			stop()
		}
		if w.submitWait(ctx, pressureJob(200)) == cancel {
			t.Fatal("admission after cancel or lost at cutoff")
		}
		stop()
		if !cancel && (w.waits != 1 || w.afterWait != 1 || w.count != openingWatermark+1 || w.globalRefusals != 0) {
			t.Fatal("incorrect accounting", w.healthGauges())
		}
		w.stop()
	}
}

func TestSplitAdmissionKeepsHeadroomAndWakesBothReaders(t *testing.T) {
	w := newPacketLanes(0, 0, nil, nil)
	defer w.stop()
	tcp := &queueBinding{tcp: true}
	for i := range openingWatermark {
		p := pressureJob(i)
		p.binding = tcp
		if !w.submit(p) {
			t.Fatal(i)
		}
	}
	p := pressureJob(100)
	p.binding = tcp
	if w.submit(p) {
		t.Fatal("borrowed datagram headroom")
	}
	if !w.submit(job(0, 7777)) {
		t.Fatal("no room for UDP")
	}
	p.flow.Direction = "incoming"
	if !w.submit(p) {
		t.Fatal("incoming was charged as an opening")
	}
	w.signalCapacity()
	for _, wake := range []chan struct{}{w.capacity, w.tcpCapacity} {
		select {
		case <-wake:
		default:
			t.Fatal("missing wake")
		}
	}
}

func TestSplitSequenceIsolation(t *testing.T) {
	ctx := socketgrant.WithQueueOrder(context.Background())
	order := socketgrant.OrderFrom(ctx)
	defer order.Close()
	if bindingOrder(order, true) != nil || bindingOrder(order, false) != order {
		t.Fatal("TCP ID could release pending UDP barrier")
	}
}
