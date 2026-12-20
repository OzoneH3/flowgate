package queue

import (
	"testing"
	"time"
)

// A Linux client can open concurrent connections to different destinations
// using one source port. They share an ordering key but not a remote.
func TestSYNDistinctPeersShareGrace(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		depth                          int
		duplicate, recent, grace, wait bool
	}{
		{"two destinations", 2, false, false, true, true},
		{"same destination", 2, true, false, true, false},
		{"backlog", 3, false, false, true, false},
		{"recent arrival", 2, false, true, true, false},
		{"elapsed", 2, false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newPacketLanes(0, 0, nil, func(packetJob, rejectionCause) {})
			defer w.stop()
			syn := func(i int) packetJob { p := job(uint32(i), 8000+i); p.flow.Protocol = "tcp"; return p }
			for i := 0; i < MaxAttributionPackets; i++ {
				p := syn(i)
				if i < tc.depth {
					p.flow.Local = syn(0).flow.Local
					if !tc.duplicate {
						p.flow.Remote = syn(100 + i).flow.Local
					}
				}
				if !w.submit(p) {
					t.Fatal("fill", i)
				}
			}
			p := syn(200)
			if tc.recent {
				w.recent[p.key()] = time.Now()
			}
			if got := w.trySubmit(p, tc.grace); got == tc.wait {
				t.Fatalf("admitted %v", got)
			}
			if tc.wait && !w.trySubmit(p, false) {
				t.Fatal("grace did not end")
			}
			if w.count != MaxAttributionPackets || len(w.jobs[syn(0).key()]) != tc.depth-1 || w.jobs[syn(0).key()][0].id != 0 {
				t.Fatal("budget or head changed")
			}
		})
	}
}
