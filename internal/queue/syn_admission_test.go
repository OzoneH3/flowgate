package queue

import (
	"context"
	"testing"
	"time"
)

// A full general queue has one active head and every other endpoint has
// exactly one waiting packet. Hold the worker to make victim selection stable.
func TestSYNAdmission(t *testing.T) {
	for _, tc := range []string{"equal", "active finishes", "deadline", "cancel", "UDP", "recent", "nonwaiting"} {
		t.Run(tc, func(t *testing.T) {
			start := make(chan struct{})
			release := make(chan struct{})
			ready := release
			dropped := make(chan uint32, 2)
			w := newPacketLanes(1, 0, func(p packetJob, stop, census bool) bool {
				if p.id == 0 {
					close(start)
					<-ready
				}
				return true
			}, func(p packetJob, c rejectionCause) {
				if c != rejectAdmission {
					t.Errorf("cause %v", c)
				}
				dropped <- p.id
			})
			defer func() {
				if release != nil {
					close(release)
				}
				w.stop()
			}()
			syn := func(i int) packetJob { p := job(uint32(i), 8000+i); p.flow.Protocol = "tcp"; p.token = "syn"; return p }
			for i := 0; i < MaxAttributionPackets; i++ {
				if !w.submit(syn(i)) {
					t.Fatal("fill", i)
				}
				if i == 0 {
					<-start
				}
			}
			p := syn(200)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch tc {
			case "equal":
				if w.trySubmit(p, true) {
					t.Fatal("displaced equal peer")
				}
				if !w.submitWait(ctx, p) {
					t.Fatal("never retried displacement")
				}
			case "active finishes":
				if w.trySubmit(p, true) {
					t.Fatal("displaced equal peer")
				}
				close(release)
				release = nil
				if !w.submitWait(ctx, p) {
					t.Fatal("capacity did not reopen")
				}
			case "deadline":
				p.deadline = time.Now().Add(time.Millisecond)
				if w.submitWait(ctx, p) {
					t.Fatal("extended deadline")
				}
			case "cancel":
				cancel()
				if w.submitWait(ctx, p) {
					t.Fatal("cancelled admission")
				}
			case "UDP":
				if !w.trySubmit(job(201, 9000), true) {
					t.Fatal("UDP lost priority")
				}
			case "recent":
				w.mu.Lock()
				w.recent[p.key()] = time.Now()
				w.mu.Unlock()
				if !w.trySubmit(p, true) {
					t.Fatal("recent peer lost priority")
				}
			case "nonwaiting":
				if !w.submit(p) {
					t.Fatal("nonwaiting displacement unavailable")
				}
			}
			select {
			case id := <-dropped:
				if id == 0 || tc == "active finishes" || tc == "deadline" || tc == "cancel" {
					t.Fatal("unexpected displacement", id)
				}
			default:
				if tc != "active finishes" && tc != "deadline" && tc != "cancel" {
					t.Fatal("missing displacement")
				}
			}
		})
	}
}
