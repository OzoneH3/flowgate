package queue

import (
	"testing"
	"time"
)

func TestSYNGraceForActiveDatagramTail(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		active, census, recent, grace, wait bool
	}{
		{"draining", true, false, false, true, true},
		{"idle", false, false, false, true, false},
		{"census", true, true, false, true, false},
		{"recent", true, false, true, true, false},
		{"cutoff", true, false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var drops []uint32
			w := newPacketLanes(0, 0, nil, func(p packetJob, _ rejectionCause) { drops = append(drops, p.id) })
			defer w.stop()
			h := job(1, 1111)
			key := h.key()
			if !w.submit(h) {
				t.Fatal("head")
			}
			if tc.active {
				w.active[key] = true
				w.activeBatch[key] = 1
			}
			if tc.census {
				w.census[key] = true
				w.censusCount = 1
				w.censusBytes = h.size
			}
			for i := 2; i <= MaxAttributionPerEndpoint+1; i++ {
				if i > MaxAttributionPerEndpoint && !tc.active {
					break
				}
				p := h
				p.id = uint32(i)
				if !w.submit(p) {
					t.Fatal("fill datagrams", i)
				}
			}
			tail := w.jobs[key][len(w.jobs[key])-1]
			for w.count < MaxAttributionPackets {
				p := job(uint32(w.count+1), 9000+w.count)
				p.flow.Protocol = "tcp"
				if !w.submit(p) {
					t.Fatal("fill openings")
				}
			}
			syn := job(100, 3000)
			syn.flow.Protocol = "tcp"
			if tc.recent {
				w.recent[syn.key()] = time.Now()
			}
			if w.trySubmit(syn, tc.grace) == tc.wait {
				t.Fatal("wrong scheduling rank")
			}
			if tc.wait && (len(drops) != 0 || w.count != MaxAttributionPackets || !w.trySubmit(syn, false)) {
				t.Fatal("renewed wait or premature loss")
			}
			if len(drops) != 1 || drops[0] != tail.id || w.jobs[key][0].id != h.id || w.count != MaxAttributionPackets {
				t.Fatal("victim or budget changed", drops)
			}
		})
	}
}
