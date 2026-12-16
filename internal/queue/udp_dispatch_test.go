package queue

import (
	"context"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/phasea"
	"flowgate/internal/policy"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func inboundDatagram(id uint32, peer byte) packetJob {
	p := job(id, 8000)
	p.flow.Direction = "incoming"
	p.flow.Local = netip.MustParseAddrPort("192.0.2.10:8000")
	p.flow.Remote = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, peer}), 9000)
	return p
}

func TestUDPDispatchBoundaries(t *testing.T) {
	a, b := inboundDatagram(1, 1), inboundDatagram(2, 2)
	for _, tc := range []struct {
		name   string
		change func(*packetJob)
	}{
		{"token", func(p *packetJob) { p.token = "other" }},
		{"direction", func(p *packetJob) { p.flow.Direction = "outgoing" }},
		{"TCP", func(p *packetJob) { p.flow.Protocol = "tcp" }},
		{"interface", func(p *packetJob) { p.flow.Interface++ }},
		{"network", func(p *packetJob) { p.flow.NetworkScope.Revision = "new" }},
		{"namespace", func(p *packetJob) { p.flow.NetNS = "changed" }},
		{"port", func(p *packetJob) { p.flow.Local = netip.MustParseAddrPort("192.0.2.10:8001") }},
		{"family", func(p *packetJob) { p.flow.Remote = netip.MustParseAddrPort("[2001:db8::1]:8000") }},
		{"localhost", func(p *packetJob) { p.flow.Remote = netip.MustParseAddrPort("127.0.0.1:8000") }},
		{"link local", func(p *packetJob) { p.flow.Remote = netip.MustParseAddrPort("169.254.1.1:8000") }},
		{"multicast", func(p *packetJob) { p.flow.Remote = netip.MustParseAddrPort("224.0.0.1:8000") }},
		{"first proof", func(p *packetJob) { p.firstProof = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := b
			tc.change(&changed)
			for _, q := range [][]packetJob{{a, a, changed, a}, {changed, changed, a, b}} {
				if run, frozen := udpDispatch(q); run != 2 || frozen != 2 {
					t.Fatalf("run=%d frozen=%d", run, frozen)
				}
			}
		})
	}
	for _, token := range []string{phasea.Reply, phasea.OrdinaryReply} {
		h, tail := a, b
		h.token, tail.token = token, token
		if run, frozen := udpDispatch([]packetJob{h, tail}); run != 1 || frozen != 1 {
			t.Fatalf("reply token %q entered a mixed dispatch %d/%d", token, run, frozen)
		}
	}
	q := make([]packetJob, 0, 20)
	for i := range 20 {
		q = append(q, inboundDatagram(uint32(i), byte(i%4+1)))
	}
	if n, m := udpDispatch(q); n != 1 || m != daemon.MaxUDPObservationBatch {
		t.Fatalf("mixed prefix %d/%d", n, m)
	}
	for i := range q {
		q[i].flow = a.flow
	}
	if n, m := udpDispatch(q); n != daemon.MaxUDPObservationBatch || m != n {
		t.Fatalf("single peer %d/%d", n, m)
	}
}

// Use the daemon's actual observer for each run. A single endpoint has two
// eligible owners in succession and distinct peer-specific rules. No result or
// permission can move across a peer boundary or survive the application change.
func TestIncomingDispatchChecksEachPeerAndCurrentRule(t *testing.T) {
	e := daemon.New(time.Minute)
	e.LocalPeer = nil
	apps := []identity.Application{{Kind: "native", Key: "synthetic-a", Revision: "r1"}, {Kind: "native", Key: "synthetic-b", Revision: "r2"}}
	a, b, c := inboundDatagram(1, 1), inboundDatagram(2, 2), inboundDatagram(3, 3)
	var seen []netip.AddrPort
	e.Resolve = func(f identity.Flow) identity.Attribution {
		app := &apps[0]
		if len(seen) >= 4 {
			app = &apps[1]
		}
		seen = append(seen, f.Remote)
		return identity.Attribution{Application: app, Owners: []identity.Process{{UID: 1000, Start: "1"}}, Fingerprint: app.Key}
	}
	rule := func(id, action string, p packetJob, app identity.Application) policy.Rule {
		return policy.Rule{ID: id, Action: action, Filter: policy.Filter{Application: app.Key, Revision: app.Revision, UID: 1000, Direction: "incoming", Protocol: "udp", Remote: p.flow.Remote.String()}}
	}
	rules := []policy.Rule{rule("one", "allow", a, apps[0]), rule("two", "block", b, apps[0]), rule("three", "ask", c, apps[0]), rule("other", "block", a, apps[1])}
	if err := e.SetRules(rules); err != nil {
		t.Fatal(err)
	}
	var expired atomic.Uint64
	var accepted, blocked, held []uint32
	p := packetProcessor{ctx: context.Background(), expired: &expired, batchObserve: e.PrepareUDPBatch, observe: e.Observe, tryObserve: e.TryObserve, record: func(daemon.Event, string, error) {},
		retain: func(id uint32, _ int, _ daemon.Event) bool { held = append(held, id); return true },
		verdict: func(id uint32, allow bool, _ func() bool) (bool, error) {
			if allow {
				accepted = append(accepted, id)
			} else {
				blocked = append(blocked, id)
			}
			if id == 1 {
				rules[0].Action = "block"
				rules[0].Version++
				if err := e.SetRules(rules); err != nil {
					t.Error(err)
				}
			}
			if id == 3 {
				rules[0].Action = "allow"
				rules[0].Version++
				if err := e.SetRules(rules); err != nil {
					t.Error(err)
				}
			}
			return allow, nil
		}}
	w := newPacketBatchLanes(0, 0, p.processStage, p.processBatch, nil)
	defer w.stop()
	for i, j := range []packetJob{a, a, b, c, b, a} {
		j.id = uint32(i + 1)
		if !w.submit(j) {
			t.Fatal("submit", i)
		}
	}
	w.wg.Add(1)
	go w.run(0)
	waitWorkerState(t, w, func() bool { return w.count == 0 })
	if !slices.Equal(seen, []netip.AddrPort{a.flow.Remote, b.flow.Remote, c.flow.Remote, b.flow.Remote, a.flow.Remote}) ||
		!slices.Equal(accepted, []uint32{1}) || !slices.Equal(blocked, []uint32{2, 3, 5, 6}) || !slices.Equal(held, []uint32{4}) {
		t.Fatalf("lookups %v accepted %v blocked %v held %v", seen, accepted, blocked, held)
	}
}

func TestUDPDispatchProtectsOnlyFrozenJobsAndYields(t *testing.T) {
	var order, refused []uint32
	started, release := make(chan struct{}), make(chan struct{})
	emit := func(batch []packetJob, _, _ bool) bool {
		if batch[0].id == 1 {
			close(started)
			<-release
		}
		for _, j := range batch {
			if j.id <= 17 && len(batch) != 1 {
				t.Errorf("run crossed a dispatch or peer boundary: %v", batch)
			}
			order = append(order, j.id)
		}
		return true
	}
	reject := func(j packetJob, _ rejectionCause) { refused = append(refused, j.id) }
	w := newPacketBatchLanes(0, 0, func(p packetJob, s, c bool) bool { return emit([]packetJob{p}, s, c) }, emit, reject)
	defer w.stop()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	var jobs []packetJob
	for i := 1; i <= 32; i++ {
		// IDs 16 and 17 have the same peer across the frozen boundary.
		peer := i%2 + 1
		if i > 16 {
			peer = 3 - peer
		}
		jobs = append(jobs, inboundDatagram(uint32(i), byte(peer)))
	}
	for _, p := range jobs[:16] {
		if !w.submit(p) {
			t.Fatal("initial admission", p.id)
		}
	}
	w.wg.Add(1)
	go w.run(0)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dispatch did not start")
	}
	for _, p := range jobs[16:] {
		if !w.submit(p) {
			t.Fatal("waiting slot", p.id)
		}
	}
	if w.submit(inboundDatagram(100, 3)) {
		t.Fatal("admitted a seventeenth waiting packet")
	}
	for id := 33; id <= 49; id++ {
		p := job(uint32(id), 9000+id)
		p.flow.Protocol = "tcp"
		if !w.submit(p) {
			t.Fatal("quiet endpoint refused", id)
		}
	}
	key := jobs[0].key()
	w.mu.Lock()
	ok := w.count == MaxAttributionPackets && w.bytes == MaxAttributionPackets*jobs[0].size &&
		w.activeBatch[key] == 16 && slices.Equal(w.jobs[key], jobs[:31])
	w.mu.Unlock()
	if !ok || !slices.Equal(refused, []uint32{32}) {
		t.Fatalf("bad frozen charges or victim: %v", refused)
	}
	close(release)
	released = true
	waitWorkerState(t, w, func() bool { return w.count == 0 })
	var busy, quiet []uint32
	for _, id := range order {
		if id <= 32 {
			busy = append(busy, id)
		} else {
			quiet = append(quiet, id)
		}
	}
	if len(busy) != 31 || len(quiet) != 17 || slices.Index(order, uint32(33)) > 1+MaxRecentPreferredTurns {
		t.Fatalf("service or fairness failure: %v", order)
	}
	for i, id := range busy {
		if id != uint32(i+1) {
			t.Fatalf("reordered: %v", order)
		}
	}
	for i, id := range quiet {
		if id != uint32(33+i) {
			t.Fatalf("quiet endpoint order: %v", order)
		}
	}
	if g := w.healthGauges(); g.ActiveWorkers != 0 || g.AttributionBytes != 0 {
		t.Fatal(g)
	}
}

func TestUDPDispatchCensusDefersOnlyUnprocessedSuffix(t *testing.T) {
	for _, full := range []bool{false, true} {
		name := "transfer"
		if full {
			name = "refuse"
		}
		t.Run(name, func(t *testing.T) {
			var general, census, rejected []uint32
			var w *packetWorkers
			jobs := []packetJob{inboundDatagram(1, 1), inboundDatagram(2, 2), inboundDatagram(3, 2), inboundDatagram(4, 1)}
			for i := range jobs {
				if full {
					jobs[i].size = 1
				}
			}
			if full {
				jobs[1].size = MaxCensusBytes + 1
			}
			emit := func(batch []packetJob, _ bool, slow bool) bool {
				for _, p := range batch {
					if p.deadline != jobs[p.id-1].deadline || p.flow != jobs[p.id-1].flow {
						t.Error("original job changed")
					}
					if slow {
						census = append(census, p.id)
					} else {
						general = append(general, p.id)
					}
				}
				if slow && batch[0].id == 2 {
					if g := w.healthGauges(); g.AttributionPackets != 3 || g.CensusPackets != 3 || g.CensusBytes != 3*jobs[1].size {
						t.Errorf("lost transfer charge: %+v", g)
					}
				}
				return slow || batch[0].id != 2
			}
			w = newPacketBatchLanes(0, 1, func(j packetJob, s, c bool) bool { return emit([]packetJob{j}, s, c) }, emit, func(j packetJob, c rejectionCause) {
				if c != rejectCensus {
					t.Errorf("bad cause: %v", c)
				}
				rejected = append(rejected, j.id)
			})
			defer w.stop()
			for _, j := range jobs {
				if !w.submit(j) {
					t.Fatal("admission")
				}
			}
			w.wg.Add(1)
			go w.run(0)
			waitWorkerState(t, w, func() bool { return w.count == 0 })
			if full {
				if !slices.Equal(general, []uint32{1, 2, 3, 4}) || len(census) != 0 || !slices.Equal(rejected, []uint32{2, 3}) {
					t.Fatal(general, census, rejected)
				}
			} else if !slices.Equal(general, []uint32{1, 2, 3}) || !slices.Equal(census, []uint32{2, 3, 4}) || len(rejected) != 0 {
				t.Fatal(general, census, rejected)
			}
			if g := w.healthGauges(); g.CensusBytes != 0 || g.AttributionBytes != 0 || g.ActiveWorkers != 0 {
				t.Fatal(g)
			}
		})
	}
}
