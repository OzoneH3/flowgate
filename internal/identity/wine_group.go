package identity

import (
	"fmt"
	"sync"
	"time"
)

type wineGroupSession struct {
	resolve func(*WineTable) []Attribution
	rows    []Attribution
}

// MaxRuntimeObservationFlows bounds one scheduler-frozen observation group.
// Packet membership is owned by the scheduler; this API never accepts arrivals.
const MaxRuntimeObservationFlows = 8

// ResolveFrozenRuntime shares fresh raw discovery only. Each verified session
// finishes independently, so a slow prefix is not a whole-group verdict barrier.
// A nil attribution asks the caller to use its unchanged ordinary resolver.
func (m *WineObservers) ResolveFrozenRuntime(flows []Flow, emit func(int, *Attribution)) {
	m.resolveFrozen(flows, "udp", emit)
}

// ResolveShapingTCP shares only the fresh bookending scans and checks scoped
// to this frozen group. Keep TCP out of the UDP grant API. Missing evidence
// returns a zero attribution, never a successful renewal.
func (m *WineObservers) ResolveShapingTCP(flows []Flow) []Attribution {
	if len(flows) == 0 || len(flows) > MaxRuntimeObservationFlows {
		return nil
	}
	seen := map[string]bool{}
	for _, f := range flows {
		if f.Protocol != "tcp" || f.Direction != "outgoing" || f.NetNS == "" || f.NetNS != flows[0].NetNS || seen[f.Key()] {
			return nil
		}
		seen[f.Key()] = true
	}
	out := make([]Attribution, len(flows))
	m.resolveFrozen(flows, "tcp", func(i int, a *Attribution) {
		if a != nil {
			out[i] = *a
		}
	})
	return out
}

func (m *WineObservers) resolveFrozen(flows []Flow, protocol string, emit func(int, *Attribution)) {
	started := time.Now()
	defer func() { m.renewalCount.Add(1); m.renewalTotalNS.Add(uint64(time.Since(started))) }()
	if len(flows) == 0 {
		return
	}
	if len(flows) > MaxRuntimeObservationFlows {
		for i := range flows {
			emit(i, nil)
		}
		return
	}
	for _, f := range flows {
		if f.Protocol != protocol || f.NetNS != flows[0].NetNS || f.Direction != flows[0].Direction {
			for i := range flows {
				emit(i, nil)
			}
			return
		}
	}
	phaseStart := renewalBootNow()
	observed := time.Now()
	initial := ResolveBatch(flows)
	initialDone := renewalBootNow()
	type prefixWork struct {
		broker  *Process
		bin     string
		indices []int
	}
	groups := []*prefixWork{}
	byKey := map[string]*prefixWork{}
	for i, a := range initial {
		broker, bin, _ := m.selectBroker(a)
		if broker == nil {
			// An incomplete union scan must not change non-runtime outcomes.
			// The ordinary path obtains its own fresh evidence.
			emit(i, nil)
			continue
		}
		if !a.VisibilityComplete {
			// A union census cannot attribute a refusal to this flow. Start
			// the ordinary, per-flow proof with an independent holder scan.
			if flows[i].Direction == "outgoing" && a.DescriptorReadFailure != nil {
				emit(i, nil)
				continue
			}
			a.Application = nil
			a.Association = nil
			a.Status = "unidentified"
			emit(i, &a)
			continue
		}
		key := wineSessionKey(*broker)
		g := byKey[key]
		if g == nil {
			g = &prefixWork{broker: broker, bin: bin}
			byKey[key] = g
			groups = append(groups, g)
		}
		g.indices = append(g.indices, i)
	}
	var wg sync.WaitGroup
	for _, g := range groups {
		wg.Add(1)
		go func(g *prefixWork) {
			defer wg.Done()
			fs := make([]Flow, len(g.indices))
			as := make([]Attribution, len(g.indices))
			for j, i := range g.indices {
				fs[j] = flows[i]
				as[j] = initial[i]
			}
			phase := &renewalPhase{Flow: fs[0].Key(), Start: phaseStart, InitialDone: initialDone, GroupSize: len(fs)}
			as[0].renewalPhase = phase
			defer func() { phase.Finished = renewalBootNow(); m.renewalPhases.add(*phase) }()
			session := &wineGroupSession{resolve: func(w *WineTable) []Attribution {
				return w.resolveFrozenPrefix(fs, as, observed)
			}}
			m.sessionResolvePriority(fs[0], as[0], g.broker, g.bin, true, true, session)
			if len(session.rows) == 0 {
				for _, i := range g.indices {
					emit(i, nil)
				}
				return
			}
			for j, i := range g.indices {
				a := session.rows[j]
				a.renewalPhase = nil
				emit(i, &a)
			}
		}(g)
	}
	wg.Wait()
}

func (w *WineTable) resolveFrozenPrefix(flows []Flow, initial []Attribution, observed time.Time) []Attribution {
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Since(observed) >= wineDispatchTTL {
		observed = time.Now()
		initial = ResolveBatch(flows)
	}
	out := make([]Attribution, len(flows))
	prepared := make([]*preparedWineCensus, len(flows))
	pending := []int{}
	finalFlows := []Flow{}
	// Helper and image checks are fresh within this frozen prefix group only.
	// Keys include exact process generation/revision; no later group reuses them.
	servers := map[string]bool{}
	serverValid := func(b *Process) bool {
		key := fmt.Sprintf("%d:%s:%s", b.PID, b.Start, b.ExecutableRevision)
		if ok, exists := servers[key]; exists {
			return ok
		}
		ok := w.sameServer(b)
		servers[key] = ok
		return ok
	}
	// Scope both raw observations to this frozen group and observer.
	// Each row still goes through the independent per-flow checks.
	var first, last wineTCPObservation
	for i, f := range flows {
		a := initial[i]
		var firstTable *wineTCPObservation
		if groupShapingTables && len(flows) > 1 && f.Protocol == "tcp" {
			firstTable = &first
		}
		flowObserved := observed
		if time.Since(observed) >= wineDispatchTTL {
			flowObserved = time.Now()
			a = Resolve(f)
			firstTable = nil // independent Linux refresh needs a new Windows bookend
		}
		a.diagnosticSource = "frozen_runtime_group"
		a.diagnosticHintAge = time.Since(flowObserved)
		p, result := w.prepareWithRows(f, a, serverValid, firstTable)
		if p == nil {
			out[i] = result
			continue
		}
		prepared[i] = p
		pending = append(pending, i)
		finalFlows = append(finalFlows, f)
	}
	// Starts only AFTER every included first runtime snapshot. Other prefixes
	// never participate in this barrier or wait for it before their completion.
	final := ResolveBatch(finalFlows)
	images := map[string]wineImageProof{}
	imageVisible := func(b *Process, path, revision string) wineImageProof {
		key := fmt.Sprintf("%d:%s:%s:%s", b.PID, b.Start, path, revision)
		if ok, exists := images[key]; exists {
			return ok
		}
		ok := w.imageRevisionProof(b, path, revision)
		images[key] = ok
		return ok
	}
	for j, i := range pending {
		var lastTable *wineTCPObservation
		if groupShapingTables && len(pending) > 1 && flows[i].Protocol == "tcp" {
			lastTable = &last
		}
		out[i] = w.completeWithTable(prepared[i], final[j], imageVisible, lastTable)
	}
	return out
}
