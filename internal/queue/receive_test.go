package queue

import (
	"context"
	"sync"
	"testing"
	"time"

	"flowgate/internal/queuehealth"
	"github.com/mdlayher/netlink"
)

type testReceiveSocket struct {
	netlink.Socket
	sent     chan uint32
	reads    chan struct{}
	deadline chan struct{}
	closed   chan struct{}
}

func (f *testReceiveSocket) Close() error                 { close(f.closed); return nil }
func (f *testReceiveSocket) Send(m netlink.Message) error { f.sent <- m.Header.PID; return nil }
func (f *testReceiveSocket) Receive() ([]netlink.Message, error) {
	f.reads <- struct{}{}
	return []netlink.Message{{Header: netlink.Header{Type: 16}}, {Header: netlink.Header{Type: 16}}}, nil
}
func (f *testReceiveSocket) SetDeadline(time.Time) error      { return nil }
func (f *testReceiveSocket) SetReadDeadline(time.Time) error  { f.deadline <- struct{}{}; return nil }
func (f *testReceiveSocket) SetWriteDeadline(time.Time) error { return nil }

func TestReceiveCreditSocket(t *testing.T) {
	for _, event := range []string{"deadline", "both", "pressure", "cancel", "capacity", "stop", "watchdog"} {
		t.Run(event, func(t *testing.T) {
			w := newPacketLanes(0, 0, nil, nil)
			defer w.stop()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			raw := &testReceiveSocket{sent: make(chan uint32, 1), reads: make(chan struct{}, 1), deadline: make(chan struct{}, 1), closed: make(chan struct{})}
			inner := netlink.NewConn(raw, 91)
			gate := &receiveSocket{Conn: inner, ctx: ctx, workers: w, interrupt: make(chan struct{}), last: ^uint32(0)}
			c := netlink.NewConn(gate, inner.PID())
			w.count = MaxAttributionPackets
			// An unbuffered hint establishes that the gate is waiting and
			// forces a recheck. It is never a capacity grant.
			w.capacity = make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				if rows, e := c.Receive(); e != nil || len(rows) != 2 {
					t.Error(rows, e)
				}
			}()
			select {
			case w.capacity <- struct{}{}:
			case <-done:
				t.Fatal("skipped read gate")
			}
			if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Send(netlink.Message{}); err != nil || <-raw.sent != 91 || c.PID() != 91 {
				t.Fatal("lost socket binding", err)
			}
			switch event {
			case "both":
				if err := gate.SetDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
			case "deadline":
				if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				<-raw.deadline
			case "pressure":
				w.observeHandoff(gate.last, &queuehealth.KernelSample{Packets: 128, Sequence: 80}, time.Now())
			case "cancel":
				cancel()
			case "capacity":
				w.mu.Lock()
				w.count--
				w.mu.Unlock()
				w.signalCapacity()
			case "stop":
				w.stop()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("stalled receiver")
			}
			if len(raw.reads) != 1 || w.readPauses != 1 || w.readMax <= 0 || w.readTotal != w.readMax || w.waits != 0 {
				t.Fatal("incorrect accounting")
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			<-raw.closed
		})
	}
}

func TestReceiveBoundedBurst(t *testing.T) {
	w := newPacketLanes(0, 0, nil, func(packetJob, rejectionCause) { t.Error("displaced opening") })
	defer w.stop()
	var rejected int
	w.admissionRejected = func(mask uint8) {
		if mask != 2 {
			t.Fatalf("mask %d", mask)
		}
		rejected++
	}
	for i := 1; i <= kernelQueueDepth; i++ {
		if ok := w.submitNow(context.Background(), pressureJob(i)); ok != (i <= MaxAttributionPackets) {
			t.Fatal(i, ok)
		}
	}
	if w.count != MaxAttributionPackets || w.waits != 0 || rejected != kernelQueueDepth-MaxAttributionPackets || w.globalRefusals != uint64(rejected) {
		t.Fatal(w.healthGauges())
	}
}

func TestReceiveStopAccounting(t *testing.T) {
	for range 25 {
		var mu sync.Mutex
		seen := map[uint32]int{}
		finish := func(p packetJob) { mu.Lock(); seen[p.id]++; mu.Unlock() }
		release := make(chan struct{})
		w := newPacketLanes(2, 0, func(p packetJob, _, _ bool) bool { <-release; finish(p); return true }, func(p packetJob, _ rejectionCause) { finish(p) })
		ctx, cancel := context.WithCancel(context.Background())
		for id := 1; id <= MaxAttributionPackets; id++ {
			if !w.submitNow(ctx, pressureJob(id)) {
				t.Fatal(id)
			}
		}
		done := make(chan struct{})
		go func() { cancel(); w.stop(); close(done) }()
		close(release)
		p := pressureJob(49)
		if !w.submitNow(ctx, p) {
			finish(p)
		}
		<-done
		for i := 1; i <= 49; i++ {
			if seen[uint32(i)] != 1 {
				t.Fatalf("completion %d: %v", i, seen)
			}
		}
		if w.bytes != 0 || w.count != 0 || len(w.jobs) != 0 {
			t.Fatal(w.healthGauges())
		}
	}
}
