//go:build go1.25

package queue

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Use virtual time to place the receive callback inside its 2 ms burst wait.
// The first batch cannot complete and signal capacity until we release it.
func TestUDPBatchFreezeResumesWaitingPacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var batches [][]packetJob
		release := make(chan struct{}, 1)
		process := func(batch []packetJob, _, _ bool) bool {
			batches = append(batches, batch)
			<-release
			return true
		}
		w := newPacketBatchLanes(1, 0, func(p packetJob, stop, census bool) bool {
			return process([]packetJob{p}, stop, census)
		}, process, nil)
		defer func() { close(release); w.stop() }()

		p := job(1, 8000)
		p.flow.Direction = "incoming"
		if !w.submit(p) {
			t.Fatal("head refused")
		}
		synctest.Wait() // worker reserves the head and waits for coalescing
		for p.id = 2; p.id <= 1+MaxAttributionPerEndpoint; p.id++ {
			if !w.submit(p) {
				t.Fatal("waiting slot refused", p.id)
			}
		}
		result := make(chan bool, 1)
		go func() { result <- w.submitWait(context.Background(), p) }()
		synctest.Wait()
		w.mu.Lock()
		waiting := w.activeBatch[p.key()] == 1 && w.count == 17
		w.mu.Unlock()
		if !waiting || len(result) != 0 {
			t.Fatal("packet 18 must wait behind one active and 16 queued packets")
		}

		time.Sleep(w.coalesceWindow)
		synctest.Wait()
		if len(batches) != 1 || len(batches[0]) != 16 {
			t.Fatal("first batch did not freeze at 16 packets")
		}
		select {
		case ok := <-result:
			if !ok {
				t.Fatal("packet 18 refused despite free waiting slots")
			}
		default:
			t.Fatal("packet 18 still waiting after freeze freed endpoint capacity")
		}
		w.mu.Lock()
		charged := w.count == 18 && w.bytes == 18*p.size && w.activeBatch[p.key()] == 16
		w.mu.Unlock()
		if !charged {
			t.Fatal("admission changed frozen membership or lost a global charge")
		}

		release <- struct{}{}
		synctest.Wait()
		time.Sleep(w.coalesceWindow)
		synctest.Wait()
		if len(batches) != 2 || len(batches[1]) != 2 || batches[1][0].id != 17 || batches[1][1] != p {
			t.Fatal("packets 17 and 18 must keep FIFO order and the original deadline in a fresh batch")
		}
	})
}
