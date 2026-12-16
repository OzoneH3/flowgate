//go:build go1.25

package queue

import (
	"context"
	"flowgate/internal/daemon"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// A 250 us timer can cost much more in a real scheduler. Use virtual time to
// check exactly which arrivals and boundaries should wake a collecting worker.
func TestIncomingUDPCollection(t *testing.T) {
	for _, mode := range []string{"sparse", "full", "boundary", "closed", "deadline", "shutdown", "recent", "stale", "train"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var order []uint32
				var started []time.Time
				var stopped bool
				emit := func(batch []packetJob, stop, census bool) bool {
					if census {
						t.Error("unexpected census")
					}
					started = append(started, time.Now())
					stopped = stop
					for _, j := range batch {
						order = append(order, j.id)
					}
					return true
				}
				w := newPacketBatchLanes(0, 0, func(p packetJob, s, c bool) bool { return emit([]packetJob{p}, s, c) }, emit, nil)
				defer w.stop()
				first := inboundDatagram(1, 1)
				key := first.key()
				collecting := func() bool {
					w.mu.Lock()
					defer w.mu.Unlock()
					return w.collecting[key] != nil
				}
				start := time.Now()
				if mode == "recent" || mode == "train" {
					w.completedLocked(key, start)
				}
				if mode == "stale" {
					w.completedLocked(key, start.Add(-recentCompletionWindow))
				}
				if mode == "deadline" {
					first.deadline = start.Add(w.coalesceWindow / 2)
				}
				if !w.submit(first) {
					t.Fatal("head refused")
				}
				if mode == "train" && !w.submit(inboundDatagram(2, 2)) {
					t.Fatal("second arrival refused")
				}
				boundary := inboundDatagram(2, 2)
				boundary.token = "new"
				if mode == "closed" && !w.submit(boundary) {
					t.Fatal("boundary refused")
				}
				w.wg.Add(1)
				go w.run(0)
				synctest.Wait()
				want := []uint32{1}
				switch mode {
				case "recent":
				case "closed":
					want = append(want, 2)
				default:
					if !collecting() {
						t.Fatal("head skipped collection")
					}
					switch mode {
					case "full":
						for i := 2; i <= daemon.MaxUDPObservationBatch; i++ {
							if !w.submit(inboundDatagram(uint32(i), byte(i%2+1))) {
								t.Fatal("full prefix refused", i)
							}
							want = append(want, uint32(i))
						}
					case "boundary":
						if !w.submit(boundary) {
							t.Fatal("boundary refused")
						}
						want = append(want, 2)
					case "shutdown":
						w.stop()
					default:
						if mode == "train" {
							want = append(want, 2)
						}
						wait := min(w.coalesceWindow, time.Until(first.deadline))
						time.Sleep(wait - time.Nanosecond)
						synctest.Wait()
						if !collecting() {
							t.Fatal("early timer")
						}
						start = start.Add(wait)
						time.Sleep(time.Nanosecond)
					}
				}
				synctest.Wait()
				w.stop()
				if !slices.Equal(order, want) || started[0] != start || stopped != (mode == "shutdown") || len(w.collecting) != 0 || w.count != 0 {
					t.Fatalf("order=%v starts=%v want start=%v stopped=%v", order, started, start, stopped)
				}
			})
		})
	}
}

func TestIncomingUDPBlockedCallbackKeepsAbsoluteCutoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		block := func([]packetJob, bool, bool) bool { <-release; return true }
		w := newPacketBatchLanes(0, 0, func(j packetJob, s, c bool) bool { return block([]packetJob{j}, s, c) }, block, nil)
		defer func() { close(release); w.stop() }()
		for i := range 16 {
			if !w.submit(inboundDatagram(uint32(i+1), byte(i%2+1))) {
				t.Fatal(i)
			}
		}
		w.wg.Add(1)
		go w.run(0)
		synctest.Wait()
		for i := range 16 {
			if !w.submit(inboundDatagram(uint32(i+17), 1)) {
				t.Fatal(i)
			}
		}
		p := inboundDatagram(33, 2)
		p.deadline = time.Now().Add(EndpointBurstWait / 2)
		result := make(chan bool, 1)
		go func() { result <- w.submitWait(context.Background(), p) }()
		synctest.Wait()
		// An unrelated completion is just a hint. It may never restart a budget.
		for range 3 {
			time.Sleep(EndpointBurstWait / 8)
			w.signalCapacity()
			synctest.Wait()
			if len(result) != 0 {
				t.Fatal("callback returned before its deadline")
			}
		}
		time.Sleep(EndpointBurstWait / 8)
		synctest.Wait()
		if len(result) != 1 || <-result || w.count != 32 || w.waitingUDPKey != "" || w.burstSpent != EndpointBurstWait/2 {
			t.Fatalf("callback lost its bound: %d %v", w.count, w.burstSpent)
		}
	})
}
