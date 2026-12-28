package identity

import (
	"encoding/binary"
	"errors"
	diagnostics "flowgate/internal/serveprofile"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Only live queue callers may rendezvous. No packet, decision or result is
// indexed for later use. A waiting caller still occupies its original worker,
// endpoint and packet slot. A slow predecessor cannot hold the next round.
var openingScans openingRounds

// Only the initial queue resolver uses the brief return window. Explicit
// experiments and follow-up observations keep their original scheduling.
var queuedScans = openingRounds{window: 2400 * time.Microsecond}
var groupOpenings = os.Getenv("FLOWGATE_EXPERIMENTAL_OPENINGS") == "1"

// GroupedOpeningsEnabled selects scheduling only. Every flow still
// requires its own live NFQUEUE interface and current namespace.
func GroupedOpeningsEnabled() bool {
	return groupOpenings && link("/proc/self/ns/pid") == initialPIDNamespace
}

type openingRounds struct {
	mu      sync.Mutex
	busy    bool
	pending []*openingCall

	window      time.Duration
	gatherUntil time.Time
	need        int
	enough      chan struct{}
}

type openingCall struct {
	flow   Flow
	turn   chan []*openingCall
	result Attribution
}

func Resolve(f Flow) Attribution {
	if groupOpenings && QueuedOpening(f) && GroupedOpeningsEnabled() {
		return openingScans.resolve(f, resolveOpenings, 20*time.Millisecond)
	}
	return resolveOne(f)
}

// QueueOpeningResolver is installed only on the initial packet worker.
// An explicit experiment keeps its original selection and scheduling.
func QueueOpeningResolver(wines *WineObservers) func(Flow) (Attribution, bool) {
	if _, set := os.LookupEnv("FLOWGATE_EXPERIMENTAL_OPENINGS"); set || os.Getenv("FLOWGATE_EXPERIMENTAL_RECEIVER") == "1" || !openingRoster() {
		return nil
	}
	return func(f Flow) (Attribution, bool) {
		if wines != nil {
			return wines.resolveDispatch(f, false, resolvePacketOpening)
		}
		return resolvePacketOpening(f), true
	}
}

func openingRoster() bool {
	r := holderIterator.Load()
	return r != nil && r.HasRoster() && link("/proc/self/ns/pid") == initialPIDNamespace
}

func resolvePacketOpening(f Flow) Attribution {
	if !QueuedOpening(f) || !openingRoster() {
		return resolveOne(f)
	}
	return queuedScans.resolve(f, resolveQueuedOpenings, 20*time.Millisecond)
}

// Even under sustained load a waiting round can have just one caller.
// Keep the per-flow dumps and holder budget. A lone first observation is
// eligible for the same double inventory as a larger queued opening group.
func resolveQueuedOpenings(flows []Flow) []Attribution {
	if len(flows) == 1 {
		return []Attribution{resolveSingle(flows[0], true)}
	}
	return resolveOpenings(flows)
}

// QueuedOpening checks packet scope, never authority. A copied interface
// witness alone cannot select grouping on a later interaction or recheck.
func QueuedOpening(f Flow) bool {
	if _, ok := f.QueueOutputInterface(); !ok || f.Protocol != "tcp" || f.Direction != "outgoing" || f.Local.Port() == 0 || f.NetNS == "" {
		return false
	}
	return f.NetNS == NetNS()
}

func (r *openingRounds) resolve(f Flow, observe func([]Flow) []Attribution, wait time.Duration) Attribution {
	me := &openingCall{flow: f}
	calls := []*openingCall{me}
	r.mu.Lock()
	if r.busy {
		if len(r.pending) >= MaxResolveBatch || len(r.pending) > 0 && r.pending[0].flow.NetNS != f.NetNS {
			r.mu.Unlock()
			return resolveOne(f)
		}
		me.turn = make(chan []*openingCall, 1)
		r.pending = append(r.pending, me)
		if r.enough != nil && len(r.pending) >= r.need {
			close(r.enough)
			r.enough = nil
		}
		r.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case calls = <-me.turn:
			timer.Stop()
		case <-timer.C:
			// Only a still-unclaimed call can withdraw. Once frozen the
			// observation replaces this worker's usual synchronous scan.
			r.mu.Lock()
			i := slices.Index(r.pending, me)
			if i >= 0 {
				r.pending = slices.Delete(r.pending, i, i+1)
			}
			r.mu.Unlock()
			if i >= 0 {
				return resolveOne(f)
			}
			calls = <-me.turn
		}
		if calls == nil {
			return me.result
		}
	} else {
		r.busy = true
		r.mu.Unlock()
	}

	if r.window > 0 {
		calls = r.gather(calls)
	}
	// Membership is now frozen for both socket dumps and the entire census.
	defer r.finish(calls)
	flows := make([]Flow, len(calls))
	for i, p := range calls {
		flows[i] = p.flow
	}
	results := observe(flows)
	for i, p := range calls {
		p.result = results[i]
	}
	return me.result
}

// A large round can leave a lone worker at the next handoff. Give returning
// workers a chance to join it, up to a fixed instant measured from completion
// of the previous round. Arrivals never extend this window. A cold leader
// starts immediately. Pending callers can still withdraw until claimed.
func (r *openingRounds) gather(calls []*openingCall) []*openingCall {
	const target = 6 // leave one of the seven opening workers free to arrive later
	r.mu.Lock()
	if remaining := time.Until(r.gatherUntil); remaining > 0 && len(calls)+len(r.pending) < target {
		enough := make(chan struct{})
		r.enough = enough
		r.need = target - len(calls)
		r.mu.Unlock()
		timer := time.NewTimer(remaining)
		select {
		case <-timer.C:
		case <-enough:
			timer.Stop()
		}
		r.mu.Lock()
		r.enough = nil
	}
	if len(r.pending) > 0 && r.pending[0].flow.NetNS == calls[0].flow.NetNS && len(r.pending)+len(calls) <= MaxResolveBatch {
		calls = append(calls, r.pending...)
		r.pending = nil
	}
	r.mu.Unlock()
	return calls
}

func (r *openingRounds) finish(calls []*openingCall) {
	r.mu.Lock()
	if r.window > 0 && len(calls) >= 4 {
		r.gatherUntil = time.Now().Add(r.window)
	} else {
		r.gatherUntil = time.Time{}
	}
	if len(r.pending) > 0 {
		// Claim the next leader and its waiting followers together.
		group := r.pending
		r.pending = nil
		group[0].turn <- group
	} else {
		r.busy = false
	}
	r.mu.Unlock()
	for _, p := range calls[1:] {
		close(p.turn)
	}
}

// A rejected filter must never silently look like a fast filtered dump.
func openingFallback(err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, unix.EINVAL):
		openingInvalid.Add(1)
	case errors.Is(err, unix.EOPNOTSUPP):
		openingUnsupported.Add(1)
	case errors.Is(err, ErrSocketCensusCapacity):
		openingCapacity.Add(1)
	default:
		return false
	}
	return true
}

func resolveOpenings(flows []Flow) []Attribution {
	if len(flows) == 1 {
		return []Attribution{resolveOne(flows[0])}
	}
	openingGroups.Add(1)
	openingMembers.Add(uint64(len(flows)))
	req := openingRequest(flows)
	return observeGroup(flows, MaxResolveBatch, func() ([]Socket, error) {
		defer diagnostics.Begin(diagnostics.SocketCensus).End()
		msgs, err := readDiag(req, tcpDiagGetSock, 3*1024*1024/72, nil)
		if openingFallback(err) {
			return Sockets()
		}
		if err != nil {
			return nil, err
		}
		rows, err := appendSocketRows(nil, msgs, unix.AF_UNSPEC, unix.IPPROTO_TCP, 0, nil)
		if err != nil {
			return nil, err
		}
		openingFiltered.Add(1)
		slices.SortStableFunc(rows, func(a, b Socket) int { return int(a.Family) - int(b.Family) })
		return rows, nil
	}, true)
}

// The Linux bytecode auditor walks the "yes" edges to identify valid
// branch targets. Each comparison must fall through to a JMP on match.
// A miss skips that JMP to reach the next comparison. The last comparison
// accepts at the end of the program and rejects one word beyond it.
func openingRequest(flows []Flow) []byte {
	return appendPortUnion(tcpPortRequest(0), flows)
}

func appendPortUnion(req []byte, flows []Flow) []byte {
	const (
		jump        = 1  // INET_DIAG_BC_JMP
		sourceEqual = 11 // INET_DIAG_BC_S_EQ
	)
	// Each non-final port needs twelve bytes. The last needs eight.
	base := len(req)
	req = append(req, make([]byte, 12*len(flows))...)
	binary.NativeEndian.PutUint16(req[base:], uint16(len(req)-base))
	binary.NativeEndian.PutUint16(req[base+2:], 1) // INET_DIAG_REQ_BYTECODE
	for i, f := range flows {
		op := req[base+4+12*i:]
		op[0], op[1] = sourceEqual, 8
		binary.NativeEndian.PutUint16(op[2:], 12)
		binary.NativeEndian.PutUint16(op[6:], f.Local.Port())
		if len(op) > 8 {
			// JMP always takes the "no" edge, relative to the JMP itself.
			op[8], op[9] = jump, 4
			binary.NativeEndian.PutUint16(op[10:], uint16(len(op)-8))
		}
	}
	return req
}

// No names, group witnesses or application keys are inferred from the
// union. Only the complete set of wanted inodes can select the fast reader.
func openingHolders(wanted map[string]bool) (HolderCensus, holderIdentities) {
	if len(wanted) == 0 || len(wanted) > MaxResolveBatch {
		return resolveHolderIdentities(wanted, inspectWithProvenance, nil)
	}
	targets := make([]uint64, 0, len(wanted))
	for k, v := range wanted {
		inode, _ := singleIteratorTarget(map[string]bool{k: v})
		if inode == 0 {
			return resolveHolderIdentities(wanted, inspectWithProvenance, nil)
		}
		targets = append(targets, inode)
	}
	return resolveInventory(wanted, targets, true, true)
}

func privateOwner(p Process) Process {
	p.Provenance = cloneProvenance(p.Provenance)
	p.Application.Evidence = slices.Clone(p.Application.Evidence)
	if v := p.Application.AppImage; v != nil {
		c := *v
		p.Application.AppImage = &c
	}
	if v := p.Application.Hosted; v != nil {
		c := *v
		c.Chain = slices.Clone(c.Chain)
		p.Application.Hosted = &c
	}
	return p
}
