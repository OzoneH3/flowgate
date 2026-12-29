package queue

import (
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
)

func TestSessionDispatchKeepsFrozenBoundary(t *testing.T) {
	for _, direction := range []string{"incoming", "outgoing"} {
		t.Run(direction, func(t *testing.T) {
			w := newPacketBatchLanes(0, 0, nil, func([]packetJob, bool, bool) bool { return true }, nil)
			w.coalesceWindow = time.Hour
			first := inboundDatagram(1, 1)
			first.flow.Direction = direction
			key := first.key()
			hint := false
			w.sessionObservation = func(f identity.Flow) bool { return hint && f == first.flow }
			for n := 1; n <= daemon.MaxUDPObservationBatch; n++ {
				j := first
				j.id = uint32(n)
				w.jobs[key] = append(w.jobs[key], j)
				for _, want := range []bool{false, true} {
					hint = want
					run, frozen, collect := w.nextBatchLocked(key, 0)
					if run != n || frozen != n || collect != (n < daemon.MaxUDPObservationBatch && (!want || n > 1)) {
						t.Fatalf("hint %v count %d run %d frozen %d collect %v", want, n, run, frozen, collect)
					}
				}
			}
			w.activeBatch[key] = 1
			if n, k, wait := w.nextBatchLocked(key, 0); n != 1 || k != 1 || wait {
				t.Fatal("continuation widened")
			}
		})
	}
}
