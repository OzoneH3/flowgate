package queue

import (
	"context"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/queuehealth"
	diagnostics "flowgate/internal/serveprofile"
	"fmt"
	"runtime"
	"sync"
	"time"
)

// Together with MaxRetainedPackets these leave room in the 128-packet kernel
// queue for callback processing. Attribution owns no packet payload copies.
const MaxAttributionPackets = 48
const MaxAttributionBytes = 1 << 20
const MaxAttributionPerEndpoint = 16

// SharedAttributionReserve is the reclaimable part of MaxAttributionPackets.
// An endpoint within its base allowance can reclaim a borrowed tail before
// displacing base work, including from a recently progressing endpoint.
// Usually only waiting jobs count toward MaxAttributionPerEndpoint. Ordinary
// incoming UDP can also borrow idle slots up to the same combined limit when
// the active dispatch is short or has yet to start (see inboundRoomLocked).
// Active batches are never reclaimed. All jobs count toward global limits.
const SharedAttributionReserve = MaxAttributionPerEndpoint

// SharedAttributionByteReserve is the matching share of MaxAttributionBytes
// that packets queued behind an endpoint's own active batch may not use.
const SharedAttributionByteReserve = MaxAttributionBytes * SharedAttributionReserve / MaxAttributionPackets
const AttributionWorkers = 8
const CensusWorkers = 2
const MaxCensusPackets = 32
const MaxCensusBytes = 1 << 19
const AttributionTimeout = 5 * time.Second

// A cold SYN gains nothing by replacing another isolated SYN of equal
// scheduling priority. Give a running general worker a bounded chance to
// complete first, using only the existing NFQUEUE callback slot.
const synTurnWait = 20 * time.Millisecond
const AdmissionWait = 250 * time.Millisecond
const EndpointBurstWait = 2 * time.Millisecond
const endpointStallWindow = 100 * time.Millisecond
const endpointStallBudget = 10 * time.Millisecond
const recentCompletionWindow = time.Second
const MaxRecentPreferredTurns = 2

// Cold endpoints and queued trains can collect briefly before observation.
// A closed prefix wakes its worker early. No wait extends a packet deadline.
const udpCoalesceWindow = 250 * time.Microsecond

type packetJob struct {
	binding         *queueBinding // immutable source of the packet ID and all verdicts
	id              uint32
	size            int
	flow            identity.Flow
	token           string
	deadline        time.Time
	censusEntered   time.Time
	firstProof      bool
	endpoint, exact string // immutable queue keys, never proof or eligibility
}

// The scheduling key is deliberately broader than a flow: all remotes on the
// same local endpoint run serially. It is ordering only, never identity evidence.
func (p packetJob) key() string {
	if p.endpoint != "" {
		return p.endpoint
	}
	return p.flow.NetNS + "|" + p.flow.Direction + "|" + p.flow.Protocol + "|" + p.flow.Local.String()
}

func (p packetJob) flowKey() string {
	if p.exact != "" {
		return p.exact
	}
	return p.flow.Key()
}

type rejectionCause uint8

const (
	rejectCensus rejectionCause = iota
	rejectShutdown
	rejectAdmission
)

type packetWorkers struct {
	// Enabled only with grouped openings and bounded lane reservations.
	mixedLanes, reserveMixed            bool
	reservedTurns                       uint64
	laneHolds, laneUDP, laneFIFO        uint64
	readPauses                          uint64
	readTotal, readMax                  time.Duration
	handoff                             handoffPressure
	openingProgress                     time.Time // first worker start or actual completion, never probe dispatch
	coldWorkers                         int
	synWorkers                          int
	synWidth                            int
	synWatch                            *time.Timer
	synProgress                         time.Time
	firstHolding                        bool
	firstSeen                           map[string]firstProofDecision
	policyEpoch                         func() uint64
	seenEpoch                           uint64
	firstAdmissions, firstDisplacements uint64
	firstEvictions, firstFull           uint64
	nextFirstPrune                      time.Time
	firstPreferredTurns                 int
	diagnosticActive                    map[string]time.Time
	collecting                          map[string]chan struct{} // inbound unicast collectors, at most one per general worker
	sessionObservation                  func(identity.Flow) bool // lock-free dispatch hint, never a proof
	coalesceWindow                      time.Duration            // constructor default; zero disables in benchmarks/tests
	mu                                  sync.Mutex
	wake                                [2]*sync.Cond
	jobs                                map[string][]packetJob // includes active jobs, even across lane transfer
	activeBatch                         map[string]int         // unprocessed prefix of each frozen dispatch
	active                              map[string]bool        // protected during collection, service and between dispatch turns
	recent                              map[string]time.Time   // bounded scheduling hints, never ownership/policy evidence
	recentPreferredTurns                int                    // bounded overtaking of the oldest general endpoint
	census                              map[string]bool        // ordering only; never permission authority
	ready                               [2][]string
	count, bytes                        int
	peak                                int
	waits, afterWait                    uint64
	endpointRefusals, globalRefusals    uint64
	reasons                             queuehealth.AdmissionReasons
	censusCount, censusBytes            int
	burstWindow                         time.Time
	burstSpent                          time.Duration
	stopped                             bool
	capacity                            chan struct{}
	tcpCapacity                         chan struct{}
	waitingUDPKey                       string // single receive callback waiting for an endpoint slot
	waitingUDPSize                      int
	stopping                            chan struct{}
	displacing                          bool // at most one callback-owned displaced packet at a time
	wg                                  sync.WaitGroup
	processBatch                        func([]packetJob, bool, bool) bool
	process                             func(packetJob, bool, bool) bool // true = completed, false = needs census
	reject                              func(packetJob, rejectionCause)  // lane overflow or shutdown, exactly one drop
	admissionRejected                   func(uint8)                      // last observed limit mask, diagnostics only
}

// Single-lane adapter used by ordering/bounds tests.
func newPacketWorkers(n int, process func(packetJob, bool)) *packetWorkers {
	return newPacketLanes(n, 0, func(p packetJob, stop, census bool) bool { process(p, stop); return true }, nil)
}

func newPacketLanes(general, census int, process func(packetJob, bool, bool) bool, reject func(packetJob, rejectionCause)) *packetWorkers {
	return newPacketBatchLanes(general, census, process, nil, reject)
}

func newPacketBatchLanes(general, census int, process func(packetJob, bool, bool) bool, batch func([]packetJob, bool, bool) bool, reject func(packetJob, rejectionCause)) *packetWorkers {
	w := &packetWorkers{coalesceWindow: udpCoalesceWindow, jobs: make(map[string][]packetJob), census: make(map[string]bool), active: make(map[string]bool), activeBatch: make(map[string]int), recent: make(map[string]time.Time), capacity: make(chan struct{}, 1), tcpCapacity: make(chan struct{}, 1), stopping: make(chan struct{}), process: process, processBatch: batch, reject: reject}
	w.synWidth = max(2, runtime.GOMAXPROCS(0))
	for lane, n := range []int{general, census} {
		w.wake[lane] = sync.NewCond(&w.mu)
		for i := 0; i < n; i++ {
			w.wg.Add(1)
			go w.run(lane)
		}
	}
	return w
}

const openingWatermark = MaxAttributionPackets - SharedAttributionReserve

// Abandon early pacing after one admission turn per general worker
// without a completion. This is a progress watchdog across callbacks,
// never an extension of the grace available to an individual packet.
const openingStall = AttributionWorkers * synTurnWait

// Two serial binders can both wait for space. Keep the existing shared
// reserve available to non-openings even when SYN progress stalls. A SYN
// waits on its own binding, under the original admission and packet cutoffs.
func (w *packetWorkers) openingShareFullLocked(p packetJob) bool {
	if p.binding == nil || !p.binding.tcp || p.flow.Direction != "outgoing" {
		return false
	}
	const byteLimit = MaxAttributionBytes * openingWatermark / MaxAttributionPackets
	if w.count < openingWatermark && w.bytes+p.size <= byteLimit {
		return false
	}
	count, bytes := 0, p.size
	for _, jobs := range w.jobs {
		if len(jobs) == 0 || jobs[0].binding != p.binding || jobs[0].flow.Direction != "outgoing" {
			continue
		}
		count += len(jobs)
		for _, j := range jobs {
			bytes += j.size
		}
	}
	return count >= openingWatermark || bytes > byteLimit
}

// Use the very same cold SYN callback turn before a homogeneous burst
// consumes the shared headroom. Waiting for one completion at the hard
// cap leaves no room if a later inventory stalls. Instead, while workers
// make progress, drain toward the watermark. The absolute grace cutoff
// always restores normal borrowing and displacement. There is no separate
// holding queue and a wakeup never renews the turn.
//
// Only distinct, non-recent openings yield. Never withhold free capacity
// indefinitely when a worker stalls. A probe dispatch is not progress.
func (w *packetWorkers) paceOpeningAdmissionLocked(key string, now time.Time) bool {
	if w.count < openingWatermark || w.count >= MaxAttributionPackets ||
		w.synWorkers == 0 || len(w.jobs[key]) != 0 || w.recentlyCompletedLocked(key, now) {
		return false
	}
	if w.openingProgress.IsZero() || now.Sub(w.openingProgress) >= openingStall {
		return false
	}
	// Jobs sharing an ordering key must have the same protocol and
	// direction. Only scan under pressure, over at most 48 endpoints.
	n := 0
	for _, q := range w.jobs {
		if len(q) > 0 && q[0].flow.Protocol == "tcp" && q[0].flow.Direction == "outgoing" {
			n += len(q)
			if n >= openingWatermark {
				return true
			}
		}
	}
	return false
}

// submitWait runs serially per NFQUEUE binding. On a short
// burst, leave subsequent packets in bounded kernel/netlink buffers while workers
// make room, instead of immediately dropping this connection's SYN. This owns
// just the callback's existing packet; it creates no goroutines or extra queue.
// Never renew the packet's attribution deadline, and bound head-of-line delay.
func (w *packetWorkers) submitWait(ctx context.Context, p packetJob) (admitted bool) {
	defer diagnostics.Begin(diagnostics.AdmissionWait).End()
	var mask uint8
	var cause admissionCause
	waited := false
	defer func() {
		if waited || !admitted && mask != 0 {
			live := ctx.Err() == nil
			w.mu.Lock()
			if waited {
				w.waits++
				if admitted {
					w.afterWait++
				}
			}
			// Limit bits can overlap. A stop or cancelled callback is not
			// counted as a capacity refusal.
			if !admitted && mask&8 == 0 && !w.stopped && live {
				w.recordRefusalLocked(mask, cause)
			}
			w.mu.Unlock()
		}
		if !admitted && p.binding != nil {
			p.binding.refused(mask)
		} else if !admitted && w.admissionRejected != nil {
			w.admissionRejected(mask)
		}
	}()
	capacity := w.capacity
	if p.binding != nil && p.binding.tcp {
		capacity = w.tcpCapacity
	}
	started := time.Now()
	until := started.Add(AdmissionWait)
	if p.deadline.Before(until) {
		until = p.deadline
	}
	if p.size < 0 || p.size > MaxAttributionBytes {
		return false
	}
	// Only cache the two string representations. Each attempt still checks
	// policy epoch, credit and the current contents of the first-proof map.
	p.endpoint = p.key()
	if p.flow.Protocol == "udp" && p.flow.Direction == "outgoing" && p.flow.Local.Addr().Is4() && p.flow.Remote.Addr().Is4() {
		p.exact = p.flow.Key()
	}
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if ctx.Err() != nil || !time.Now().Before(until) {
			return false
		}
		grace := started.Add(synTurnWait)
		spare := p.flow.Protocol == "tcp" && p.flow.Direction == "outgoing" && time.Now().Before(grace)
		var refused admissionCause
		if w.tryAdmit(p, spare, &refused) {
			return true
		}
		if refused != 0 {
			cause = refused
			mask = 2
			return false
		}
		w.mu.Lock()
		key := p.key()
		// An active or recently progressing general endpoint may absorb a short burst,
		// but never use the much longer global-pressure wait for its own cap.
		// This is scheduling only: every admitted packet still gets a fresh
		// attribution/policy check. Global count/byte bounds never increase; the
		// per-endpoint bound counts waiting packets (see endpointFullLocked).
		endpointFull := w.endpointFullForLocked(p)
		now := time.Now()
		remaining := w.endpointWaitBudgetLocked(now)
		firstPressure := w.firstEligibleLocked(p) && (endpointFull || w.count >= MaxAttributionPackets || p.size > MaxAttributionBytes-w.bytes)
		burst := (firstPressure || endpointFull && !w.census[key] && (w.active[key] || w.recentlyCompletedLocked(key, now))) && remaining > 0
		eligible := !w.stopped && (!firstPressure || burst) && (!endpointFull || burst) &&
			(!w.census[key] || w.censusRoomLocked(p))
		// Recheck under the lock. A completion between the first
		// attempt and here may have removed the reason to wait.
		reserve := w.openingShareFullLocked(p)
		pace := reserve || spare && w.paceOpeningAdmissionLocked(key, now)
		full := endpointFull || w.count >= MaxAttributionPackets || p.size > MaxAttributionBytes-w.bytes
		mask, cause = w.limitsLocked(p, key)
		if reserve {
			cause |= openingShare
			mask |= 2
		}
		// Register before unlocking so a freeze cannot race the wait. First-proof
		// limits count active packets too, so freezing cannot relieve them.
		if eligible && endpointFull && !firstPressure && p.flow.Protocol == "udp" {
			w.waitingUDPKey, w.waitingUDPSize = key, p.size
		}
		var rejection any
		if mask&4 != 0 && !eligible && !diagnostics.ObservationTime().IsZero() {
			holders := make([]map[string]any, 0, 2)
			endpoints := 0
			for k, c := range w.census {
				if c {
					endpoints++
				}
				if c && w.active[k] && len(w.jobs[k]) > 0 {
					var elapsed any
					if at := w.diagnosticActive[k]; !at.IsZero() {
						elapsed = now.Sub(at).Nanoseconds()
					}
					holders = append(holders, map[string]any{"flow": w.jobs[k][0].flow, "batch": w.activeBatch[k], "started": w.diagnosticActive[k], "elapsed_ns": elapsed})
				}
			}
			rejection = map[string]any{"kind": "census_rejection", "at": now, "flow": p.flow, "mask": mask, "census_count": w.censusCount, "census_bytes": w.censusBytes, "census_endpoints": endpoints, "global_count": w.count, "global_bytes": w.bytes, "active_census": holders}
		}
		w.mu.Unlock()
		if rejection != nil {
			diagnostics.QueueEvidence("queue:"+p.flowKey(), func() any { return rejection })
		}
		if !eligible {
			return false
		}
		if burst {
			limit := started.Add(EndpointBurstWait)
			if budgetLimit := now.Add(remaining); budgetLimit.Before(limit) {
				limit = budgetLimit
			}
			if limit.Before(until) {
				until = limit
			}
		}
		if !full && !pace {
			continue // capacity opened between submit and this inspection
		}
		// Most callbacks submit immediately. Only create a timer when admission
		// actually blocks, still measured from the original absolute cutoff.
		wake := until
		if spare && grace.Before(wake) {
			wake = grace
		}
		if timer == nil {
			timer = time.NewTimer(time.Until(wake))
		} else {
			timer.Reset(time.Until(wake))
		}
		waited = true
		waitStart := time.Now()
		resume := false
		select {
		case <-ctx.Done():
		case <-w.stopping:
		case <-timer.C:
			resume = wake.Before(until)
		case <-capacity:
			resume = true
		}
		diagnostics.Since(diagnostics.AdmissionBlocked, waitStart)
		if burst {
			// Only the datagram receiver can register an endpoint wait. Count actual
			// blocked time, including scheduler delay, on every exit path.
			w.mu.Lock()
			if w.waitingUDPKey == key {
				w.waitingUDPKey, w.waitingUDPSize = "", 0
			}
			w.burstSpent += time.Since(waitStart)
			w.mu.Unlock()
		}
		if !resume {
			return false
		}
	}
}

// Each serial callback needs its own wake hint. An earlier pending hint
// already guarantees a fresh admission check.
func (w *packetWorkers) signalCapacity() {
	select {
	case w.tcpCapacity <- struct{}{}:
	default:
	}
	select {
	case w.capacity <- struct{}{}:
	default:
	}
}

// endpointFullLocked applies the per-endpoint waiting bound. Beyond the base
// allowance, a follower may borrow idle global packet slots but cannot displace
// another endpoint at the global limit. Keep the conservative byte reserve:
// one displaced tail need not free enough bytes for a larger incoming packet.
func (w *packetWorkers) endpointFullLocked(key string, size int) bool {
	return w.waitingLimitLocked(key, size) != 0
}

func (w *packetWorkers) waitingLimitLocked(key string, size int) admissionCause {
	total := len(w.jobs[key])
	waiting := total
	if w.active[key] {
		waiting -= w.activeBatch[key]
	}
	if waiting >= MaxAttributionPerEndpoint {
		return waitingFull
	}
	if total >= MaxAttributionPerEndpoint && (w.count >= MaxAttributionPackets || size > MaxAttributionBytes-SharedAttributionByteReserve-w.bytes) {
		return followerReserve
	}
	return 0
}

// A worker can start with one incoming packet just before a burst, or still
// be waiting for a turn. In either case let a compatible train borrow the
// unused part of one dispatch. Leave both global reserves free and keep
// all additional jobs reclaimable, outside every existing observation.
func (w *packetWorkers) inboundRoomLocked(key string, p packetJob) bool {
	q := w.jobs[key]
	if w.processBatch == nil || w.reject == nil || w.census[key] || !peerDispatch(p) {
		return false
	}
	if len(q) >= MaxAttributionPerEndpoint+daemon.MaxUDPObservationBatch ||
		w.count >= MaxAttributionPackets-SharedAttributionReserve ||
		p.size > MaxAttributionBytes-SharedAttributionByteReserve-w.bytes {
		return false
	}
	for _, prev := range q {
		if !sameDispatch(p, prev) {
			return false
		}
	}
	return true
}

func (w *packetWorkers) endpointWaitBudgetLocked(now time.Time) time.Duration {
	if w.burstWindow.IsZero() || now.Sub(w.burstWindow) >= endpointStallWindow {
		w.burstWindow, w.burstSpent = now, 0
	}
	return endpointStallBudget - w.burstSpent
}

// submit never waits for attribution or a worker. At capacity, an idle endpoint
// can displace one queued packet from another endpoint. General-lane followers
// can also displace waiting census work or a substantially deeper general queue.
// Recent general progress is preferred over cold work. The displaced packet
// takes the incoming callback's temporary slot until its drop verdict completes;
// it is never processed or allowed. Active heads and surviving endpoint FIFO
// are preserved. Global count/byte limits and the census subset do not increase.
func (w *packetWorkers) submit(p packetJob) bool {
	return w.trySubmit(p, false)
}

func (w *packetWorkers) trySubmit(p packetJob, spare bool) bool {
	return w.tryAdmit(p, spare, nil)
}

func (w *packetWorkers) globalLimitLocked(size int) admissionCause {
	var cause admissionCause
	if w.count >= MaxAttributionPackets {
		cause |= globalPackets
	}
	if size > MaxAttributionBytes-w.bytes {
		cause |= globalBytes
	}
	return cause
}

func (w *packetWorkers) limitsLocked(p packetJob, key string) (uint8, admissionCause) {
	var mask uint8
	cause := w.endpointLimitLocked(p)
	if cause != 0 {
		mask |= 1
		waiting := len(w.jobs[key])
		if w.active[key] {
			waiting -= w.activeBatch[key]
		}
		if waiting < MaxAttributionPerEndpoint && !w.firstEligibleLocked(p) {
			mask |= 16
		} // shared global reserve, not a full waiting batch
	}
	if g := w.globalLimitLocked(p.size); g != 0 {
		cause |= g
		mask |= 2
	}
	if w.census[key] && !w.censusRoomLocked(p) {
		mask |= 4
	}
	if w.stopped {
		mask |= 8
	}
	return mask, cause
}

// The same last locked observation as the legacy masks. These are
// overlapping reasons for a refusal, never extra refused packets.
func (w *packetWorkers) recordRefusalLocked(mask uint8, cause admissionCause) {
	if mask&1 != 0 {
		w.endpointRefusals++
	}
	if mask&2 != 0 {
		w.globalRefusals++
	}
	if mask&4 != 0 {
		w.reasons.Census++
	}
	if cause&waitingFull != 0 {
		w.reasons.Waiting++
	}
	if cause&followerReserve != 0 {
		w.reasons.Headroom++
	}
	if cause&initialPackets != 0 {
		w.reasons.InitialPackets++
	}
	if cause&initialBytes != 0 {
		w.reasons.InitialBytes++
	}
	if cause&globalPackets != 0 {
		w.reasons.GlobalPackets++
	}
	if cause&globalBytes != 0 {
		w.reasons.GlobalBytes++
	}
	if cause&openingShare != 0 {
		w.reasons.OpeningShare++
	}
}
func (w *packetWorkers) tryAdmit(p packetJob, spare bool, refused *admissionCause) bool {
	return w.admit(p, spare, refused, false)
}
func (w *packetWorkers) admit(p packetJob, spare bool, refused *admissionCause, immediate bool) bool {
	lock := diagnostics.Begin(diagnostics.AdmissionLock)
	w.mu.Lock()
	lock.End()
	key := p.key()
	q := w.jobs[key]
	var extra admissionCause
	refuse := func() bool {
		if !immediate {
			w.mu.Unlock()
			return false
		}
		mask, cause := w.limitsLocked(p, key)
		if !w.stopped {
			w.recordRefusalLocked(mask, cause|extra)
		}
		w.mu.Unlock()
		if w.admissionRejected != nil {
			w.admissionRejected(mask)
		}
		return false
	}
	p.firstProof = w.firstEligibleLocked(p)
	if w.stopped || p.size < 0 || p.size > MaxAttributionBytes || w.endpointFullForLocked(p) {
		return refuse()
	}
	if w.openingShareFullLocked(p) {
		extra = openingShare
		return refuse()
	}
	// Once read, an opening cannot take a second grace period or push
	// another admitted packet out to make room.
	if immediate && p.flow.Protocol == "tcp" && p.flow.Direction == "outgoing" && (w.count >= MaxAttributionPackets || p.size > MaxAttributionBytes-w.bytes) {
		if (p.binding == nil || !p.binding.tcp) && w.handoff.draining(p.id, time.Now()) {
			w.handoff.refused++
		}
		return refuse()
	}
	// During a saturated handoff, spend the free headroom immediately.
	// When completely full, reject this opening rather than stalling the
	// receiver or displacing work already ordered behind a UDP proof.
	if refused != nil && spare && (p.binding == nil || !p.binding.tcp) && w.handoff.draining(p.id, time.Now()) {
		if w.count >= MaxAttributionPackets || p.size > MaxAttributionBytes-w.bytes {
			*refused = w.globalLimitLocked(p.size)
			w.handoff.refused++
			return refuse()
		}
	} else if spare && w.count >= openingWatermark && w.paceOpeningAdmissionLocked(key, time.Now()) {
		return refuse()
	}
	lane := 0
	if w.census[key] {
		if !w.censusRoomLocked(p) {
			return refuse()
		}
		lane = 1
	}
	var displaced *packetJob
	if w.count >= MaxAttributionPackets || p.size > MaxAttributionBytes-w.bytes {
		// Census followers do not compete for general capacity. Only the
		// callback owns a displaced drop; concurrent submitters cannot accumulate it.
		if (lane == 1 && !p.firstProof) || w.reject == nil || w.displacing {
			return refuse()
		}
		if p.firstProof {
			displaced = w.displaceDeniedTailLocked(p, key)
		}
		if displaced == nil && lane == 0 && !p.firstProof {
			displaced = w.selectDisplacementLocked(p, key, len(q), spare)
		}
		if displaced == nil {
			return refuse()
		}
		w.displacing = true
		w.wg.Add(1) // shutdown must wait for this drop before closing the queue socket
	}
	if lane == 1 {
		p.censusEntered = diagnostics.ObservationTime()
		w.censusCount++
		w.censusBytes += p.size
	}
	if p.firstProof {
		if w.firstSeen == nil {
			w.firstSeen = map[string]firstProofDecision{}
		}
		if _, ok := w.firstSeen[p.flowKey()]; !ok {
			w.makeFirstRoomLocked()
			w.firstSeen[p.flowKey()] = firstProofDecision{until: p.deadline}
		}
		w.firstAdmissions++
	}
	// Scratch belongs to admission only, not the queued job.
	p.endpoint, p.exact = "", ""
	w.jobs[key] = append(q, p)
	// Only the collecting worker can freeze membership. This signal is a
	// hint because another endpoint may still displace the new tail.
	if ch := w.collecting[key]; ch != nil && (len(q)+1 >= daemon.MaxUDPObservationBatch || !sameDispatch(q[0], p)) {
		delete(w.collecting, key)
		close(ch)
	}
	w.count++
	w.peak = max(w.peak, w.count)
	w.bytes += p.size
	if len(q) == 0 {
		w.ready[lane] = append(w.ready[lane], key)
		w.wake[lane].Signal()
	}
	// A cold UDP endpoint can fill its waiting allowance before the worker
	// signalled above runs. Give it one scheduling opportunity on that
	// transition, without granting another slot or extending any deadline.
	var handoff time.Time
	if !immediate && len(q)+1 == MaxAttributionPerEndpoint && lane == 0 && displaced == nil &&
		w.processBatch != nil && p.flow.Protocol == "udp" && !p.firstProof && !w.active[key] {
		now := time.Now()
		if now.Before(p.deadline) && !w.recentlyCompletedLocked(key, now) && w.endpointWaitBudgetLocked(now) > 0 {
			handoff = now
		}
	}
	w.mu.Unlock()
	if !handoff.IsZero() {
		runtime.Gosched()
		// Rescheduling can be slow under load. Charge the full callback pause
		// to the same stall budget as the existing endpoint admission wait.
		w.mu.Lock()
		w.burstSpent += time.Since(handoff)
		w.mu.Unlock()
	}
	if displaced != nil {
		// Netlink I/O and cancellation callbacks run outside the scheduler lock.
		w.reject(*displaced, rejectAdmission)
		w.mu.Lock()
		w.displacing = false
		w.mu.Unlock()
		w.wg.Done()
	}
	return true
}

// Prefer waiting census work, then the most backlogged endpoint and its oldest
// queued tail. A single victim must free enough bytes: no speculative drops and
// no unbounded sequence of verdict writes in the admission callback.
func (w *packetWorkers) displaceLocked(incoming packetJob, incomingKey string, incomingDepth int) *packetJob {
	return w.selectDisplacementLocked(incoming, incomingKey, incomingDepth, false)
}

func (w *packetWorkers) selectDisplacementLocked(incoming packetJob, incomingKey string, incomingDepth int, spare bool) *packetJob {
	now := time.Now()
	incomingRecent := w.recentlyCompletedLocked(incomingKey, now)
	needed := incoming.size - (MaxAttributionBytes - w.bytes)
	victimKey := ""
	var victim packetJob
	depth := 0
	victimBorrowed := false
	for key, q := range w.jobs {
		if key == incomingKey || len(q) == 0 || (w.active[key] && len(q) <= max(1, w.activeBatch[key])) {
			continue
		}
		// General followers may use slow-lane waiting capacity. Against
		// another general queue they must reduce a backlog imbalance instead
		// of taking its sole waiting head.
		victimRecent := w.recentlyCompletedLocked(key, now)
		borrowed := incomingDepth < MaxAttributionPerEndpoint && len(q) > MaxAttributionPerEndpoint
		// Fresh cold endpoints cannot displace established base work; borrowed
		// tails are reclaimable regardless of recent-progress hints.
		// This grants scheduling only, never a policy result or attribution.
		if !borrowed && victimRecent && !incomingRecent {
			continue
		}
		if !borrowed && !w.census[key] && (!incomingRecent || victimRecent) && incomingDepth > 0 && len(q) <= incomingDepth+1 {
			continue
		}
		tail := q[len(q)-1]
		if tail.size < needed {
			continue
		}
		if depth == 0 || borrowed && !victimBorrowed || borrowed == victimBorrowed && (w.census[key] && !w.census[victimKey] || w.census[key] == w.census[victimKey] && (len(q) > depth || len(q) == depth && tail.deadline.Before(victim.deadline))) {
			victimKey, victim, depth = key, tail, len(q)
			victimBorrowed = borrowed
		}
	}
	if depth == 0 {
		return nil
	}
	// Keep the original ranking and victim. Only an isolated cold
	// SYN can yield its existing callback turn. In addition to equal
	// SYN peers, let an actively draining datagram endpoint finish a
	// batch. Its waiting tail may have arrived after the first verdict
	// and no longer carry firstProof. Never spare an idle or census
	// backlog. At the absolute cutoff every tail is reclaimable as before.
	if spare && incomingDepth == 0 && !incomingRecent && !w.census[victimKey] &&
		incoming.flow.Protocol == "tcp" && incoming.flow.Direction == "outgoing" {
		// Source port reuse puts distinct peers on a single FIFO.
		isolated := depth == 1 || depth == 2 && w.jobs[victimKey][0].flow.Remote != victim.flow.Remote
		peer := isolated && victim.flow.Protocol == "tcp" && victim.flow.Direction == "outgoing"
		draining := w.active[victimKey] && victim.flow.Protocol == "udp" && victim.flow.Direction == "outgoing"
		if peer || draining {
			return nil
		}
	}
	lane := 0
	if w.census[victimKey] {
		lane = 1
		w.censusCount--
		w.censusBytes -= victim.size
	}
	w.count--
	w.bytes -= victim.size
	if depth > 1 {
		w.jobs[victimKey] = w.jobs[victimKey][:depth-1]
	} else {
		delete(w.jobs, victimKey)
		delete(w.census, victimKey)
		for i, key := range w.ready[lane] {
			if key == victimKey {
				w.ready[lane] = append(w.ready[lane][:i], w.ready[lane][i+1:]...)
				break
			}
		}
	}
	return &victim
}

// udpBatchSize returns one uninterrupted run for a single fresh observation.
func udpBatchSize(q []packetJob) int {
	n := 1
	for n < daemon.MaxUDPObservationBatch && n < len(q) && q[n].flow == q[0].flow && q[n].token == q[0].token {
		n++
	}
	return n
}

// A dispatch protects an ordered prefix of one endpoint against displacement.
// Vary only the remote on ordinary inbound unicast. Each identical flow run
// still has its own scheduler turn, fresh observation and per-packet policy.
func peerDispatch(p packetJob) bool {
	f := p.flow
	return !p.firstProof && p.token == "udp" && f.Protocol == "udp" && f.Direction == "incoming" &&
		f.Local.Addr().IsGlobalUnicast() && f.Remote.Addr().IsGlobalUnicast() &&
		f.Local.Addr().BitLen() == f.Remote.Addr().BitLen()
}

// The caller already checked peerDispatch(head).
func sameDispatch(head, p packetJob) bool {
	f := head.flow
	f.Remote = p.flow.Remote
	return peerDispatch(p) && f == p.flow && head.token == p.token
}

func udpDispatch(q []packetJob) (run, frozen int) {
	run = udpBatchSize(q)
	frozen = run
	if frozen < len(q) && peerDispatch(q[0]) {
		for frozen < daemon.MaxUDPObservationBatch && frozen < len(q) && sameDispatch(q[0], q[frozen]) {
			frozen++
		}
	}
	return run, frozen
}

func (w *packetWorkers) nextBatchLocked(key string, lane int) (run, frozen int, collect bool) {
	q := w.jobs[key]
	if w.processBatch == nil || q[0].flow.Protocol != "udp" {
		return 1, 1, false
	}
	if prior := w.activeBatch[key]; prior != 0 {
		// A continuation cannot widen its frozen membership, even when a
		// later arrival matches the final tuple.
		return udpBatchSize(q[:prior]), prior, false
	}
	if lane != 0 || w.stopped {
		n := udpBatchSize(q)
		return n, n, false
	}
	run, frozen = udpDispatch(q)
	// Never sleep behind a closed prefix. An isolated incoming packet on
	// a recently serviced endpoint skips collection. A train already
	// forming can still fill the available dispatch slots.
	collect = w.coalesceWindow > 0 && len(q) < daemon.MaxUDPObservationBatch && frozen == len(q)
	if collect && len(q) == 1 {
		// The collection timer can outlive a short socket. Start a potential
		// process permission's independent observation now. Existing trains,
		// continuations, admission charges and the original deadline are unchanged.
		if w.sessionObservation != nil && w.sessionObservation(q[0].flow) {
			collect = false
		} else if q[0].flow.Direction == "incoming" {
			collect = !w.recentlyCompletedLocked(key, time.Now())
		}
	}
	return run, frozen, collect
}

// A first proof blocks the entire ordered endpoint, including every
// still-unresolved follower. While one is running, pace two fewer
// concurrent opening scans. A small machine can reach a target of
// zero, so even the first SYN must get a timed probe. Existing work
// keeps its worker. Release unused turns as soon as the proof returns.
func (w *packetWorkers) openingTargetLocked() int {
	if w.coldWorkers > 0 && w.synWidth > 1 {
		return w.synWidth - 2
	}
	return w.synWidth
}

func (w *packetWorkers) releaseProofTurnLocked() {
	w.coldWorkers--
	if w.coldWorkers == 0 {
		// A pending cold probe could outlive the normal stall window.
		// If Stop loses, the callback owns the pointer and wakeup.
		if w.synWatch != nil && w.synWatch.Stop() {
			w.synWatch = nil
		}
		w.wake[0].Broadcast()
	}
}

// A ready non-opening endpoint breaks SYN pacing. Give the worker
// it wakes to that class instead of starting another expensive SYN.
// Share the existing bounded priority turns with recent completions.
// FIFO is mandatory after two overtakes, irrespective of traffic class.
func (w *packetWorkers) generalTurnLocked(now time.Time) int {
	// When the opening allocation is exhausted the remaining general
	// worker can only serve other protocols or directions. Pick the oldest
	// eligible head. Preserve FIFO debt for the next eligible opening turn.
	if w.mixedLanes && w.reserveMixed && !w.stopped && w.synWorkers >= AttributionWorkers-1 {
		for i, key := range w.ready[0] {
			f := w.jobs[key][0].flow
			if f.Protocol == "tcp" && f.Direction == "outgoing" {
				continue
			}
			w.reservedTurns++
			if i != 0 {
				w.recentPreferredTurns = MaxRecentPreferredTurns
				if f.Protocol == "udp" {
					w.laneUDP++
				}
			}
			return i
		}
	}
	next := 0
	if w.recentPreferredTurns < MaxRecentPreferredTurns {
		mixed := !w.stopped && w.synWidth > 0 && w.synWorkers >= w.openingTargetLocked()
		for i, k := range w.ready[0] {
			f := w.jobs[k][0].flow
			// A datagram need not have completed a previous observation to
			// compete for a priority turn. The same two-turn cap still applies.
			udpTurn := w.mixedLanes && !w.stopped && f.Protocol == "udp"
			if udpTurn || w.recentlyCompletedLocked(k, now) || mixed && (f.Protocol != "tcp" || f.Direction != "outgoing") {
				if udpTurn && i != 0 {
					w.laneUDP++
				}
				next = i
				break
			}
		}
	}
	if next > 0 {
		w.recentPreferredTurns++
	} else {
		if w.mixedLanes && !w.stopped && w.recentPreferredTurns >= MaxRecentPreferredTurns {
			w.laneFIFO++
		}
		w.recentPreferredTurns = 0
	}
	return next
}

// Pace CPU-intensive outgoing inventories. A slow observation must
// not pin the lane, but releasing every waiter simultaneously compounds
// contention. Re-arm the escape interval after each extra dispatch.
func (w *packetWorkers) openSYNLocked(now time.Time) {
	if w.synWorkers == 0 {
		w.openingProgress = now
	}
	if w.synWorkers >= w.openingTargetLocked() {
		w.synProgress = now
	} else if w.synWorkers == 0 {
		w.synProgress = time.Time{}
	}
	w.synWorkers++
}

const synProgressWindow = 6 * time.Millisecond

func (w *packetWorkers) paceSYNLocked(now time.Time) bool {
	if w.stopped || w.synWorkers < w.openingTargetLocked() || w.synWidth == 0 {
		return false
	}
	for _, k := range w.ready[0] {
		if f := w.jobs[k][0].flow; f.Protocol != "tcp" || f.Direction != "outgoing" {
			return false
		}
	}
	// Do not dispatch the last worker as a speculative probe when
	// every ready endpoint is another opening. A mixed arrival wakes
	// this worker above. Ordinary LANES allows FIFO borrowing. The
	// reserved mode keeps the cap until an opening worker is released.
	if w.mixedLanes && w.synWorkers >= AttributionWorkers-1 {
		w.laneHolds++
		return true
	}
	if w.synProgress.IsZero() {
		w.synProgress = now
	}
	window := synProgressWindow
	if w.coldWorkers > 0 {
		// Do not compound a slow first census with a wave of
		// speculative probes. This only paces dispatch. It never
		// renews a callback wait or extends a packet deadline.
		window = synTurnWait
	}
	left := window - now.Sub(w.synProgress)
	if left <= 0 {
		return false
	}
	if w.synWatch == nil {
		w.synWatch = time.AfterFunc(left, func() {
			w.mu.Lock()
			w.synWatch = nil
			w.wake[0].Broadcast()
			w.mu.Unlock()
		})
	}
	return true
}

func (w *packetWorkers) run(lane int) {
	defer w.wg.Done()
	for {
		w.mu.Lock()
		for !w.stopped && (len(w.ready[lane]) == 0 || lane == 0 && w.synWorkers >= w.openingTargetLocked() && w.paceSYNLocked(time.Now())) {
			w.wake[lane].Wait()
		}
		if len(w.ready[lane]) == 0 && w.stopped {
			w.mu.Unlock()
			return
		}
		// Keep short-burst priority, but bound how often hot endpoints can
		// overtake the oldest queued general endpoint. Then require a FIFO turn.
		next := 0
		if lane == 1 && w.firstPreferredTurns < MaxRecentPreferredTurns {
			for i, k := range w.ready[1] {
				if w.jobs[k][0].firstProof {
					next = i
					break
				}
			}
		}
		if lane == 1 {
			if next > 0 {
				w.firstPreferredTurns++
			} else {
				w.firstPreferredTurns = 0
			}
		}
		if lane == 0 {
			next = w.generalTurnLocked(time.Now())
		}
		key := w.ready[lane][next]
		w.ready[lane] = append(w.ready[lane][:next], w.ready[lane][next+1:]...)
		p := w.jobs[key][0]
		n, frozen, collect := w.nextBatchLocked(key, lane)
		if p.firstProof {
			w.coldWorkers++
		}
		if collect {
			// Reserve the endpoint/head while waiting so another worker cannot
			// overtake it. Tail packets remain bounded and displaceable until frozen.
			w.active[key], w.activeBatch[key] = true, 1
			var fullOrClosed chan struct{}
			if peerDispatch(p) {
				if w.collecting == nil {
					w.collecting = make(map[string]chan struct{})
				}
				fullOrClosed = make(chan struct{})
				w.collecting[key] = fullOrClosed
			}
			until := time.Now().Add(w.coalesceWindow)
			if p.deadline.Before(until) {
				until = p.deadline
			}
			w.mu.Unlock()
			timer := time.NewTimer(time.Until(until))
			select {
			case <-timer.C:
			case <-fullOrClosed:
			case <-w.stopping:
			}
			timer.Stop()
			w.mu.Lock()
			delete(w.collecting, key)
			n, frozen = udpDispatch(w.jobs[key])
		}
		// The dispatch may span peers, but only the exact head run reaches
		// the observer. All frozen packet IDs remain charged and protected.
		batch := append([]packetJob(nil), w.jobs[key][:n]...)
		w.activeBatch[key] = frozen
		w.active[key] = true
		opening := lane == 0 && p.flow.Protocol == "tcp" && p.flow.Direction == "outgoing"
		if opening {
			w.openSYNLocked(time.Now())
		}
		stop := w.stopped
		// Moving queued packets into the dispatch can free waiting slots
		// before attribution finishes. Global charges and reserves still apply.
		if w.waitingUDPKey == key && lane == 0 && !stop && !w.endpointFullLocked(key, w.waitingUDPSize) {
			w.signalCapacity()
		}
		if at := diagnostics.ObservationTime(); !at.IsZero() {
			if w.diagnosticActive == nil {
				w.diagnosticActive = map[string]time.Time{}
			}
			w.diagnosticActive[key] = at
		}
		w.mu.Unlock()
		for _, item := range batch {
			diagnostics.Since(diagnostics.QueueResidence, item.deadline.Add(-AttributionTimeout))
		}
		diagnostics.Count(diagnostics.WorkerVisits, uint64(n))
		diagnostics.Batch(n)
		work := diagnostics.Begin(diagnostics.WorkerBatch)
		var censusWork diagnostics.Span
		if lane == 1 {
			for _, item := range batch {
				diagnostics.Since(diagnostics.CensusResidence, item.deadline.Add(-AttributionTimeout))
				diagnostics.Since(diagnostics.CensusWait, item.censusEntered)
			}
			censusWork = diagnostics.Begin(diagnostics.CensusService)
		}
		var done bool
		if n > 1 {
			done = w.processBatch(batch, stop, lane == 1)
		} else {
			done = w.process(p, stop, lane == 1)
		}
		censusWork.End()
		work.End()
		if done {
			diagnostics.Count(diagnostics.CompletedVisits, uint64(n))
		}
		w.mu.Lock()
		if p.firstProof {
			w.releaseProofTurnLocked()
		}
		if opening {
			w.synWorkers--
			w.openingProgress = time.Now()
			w.synProgress = w.openingProgress
			w.wake[0].Signal()
		}
		delete(w.diagnosticActive, key)
		if !done {
			delete(w.recent, key)
			// Move the entire endpoint, including its active head, without releasing
			// global accounting. Later packets must not overtake this cold lookup.
			// Packets beyond the base per-endpoint allowance (a waiting second
			// batch) may not fit the census subset. Keep the frozen batch, the base
			// allowance and FIFO order; refuse only that extra tail, as base
			// admission would have. Within the base allowance nothing changes.
			q := w.jobs[key]
			keep, size := len(q), 0
			for _, j := range q {
				size += j.size
			}
			for keep > MaxAttributionPerEndpoint && keep > frozen && !w.queueCensusRoomLocked(q[:keep]) {
				keep--
				size -= q[keep].size
			}
			if lane == 0 && !w.stopped && w.queueCensusRoomLocked(q[:keep]) {
				// The trimmed tail is detached from the endpoint but stays charged
				// against the global count/byte bounds until its drop verdict is done.
				tail := append([]packetJob(nil), q[keep:]...)
				w.jobs[key] = q[:keep]
				entered := diagnostics.ObservationTime()
				for i := range w.jobs[key] {
					w.jobs[key][i].censusEntered = entered
				}
				w.census[key] = true
				w.censusCount += keep
				w.censusBytes += size
				delete(w.active, key)
				delete(w.activeBatch, key)
				w.ready[1] = append(w.ready[1], key)
				w.wake[1].Signal()
				w.mu.Unlock()
				for _, item := range tail {
					if w.reject != nil {
						w.reject(item, rejectCensus)
					}
					w.mu.Lock()
					w.count--
					w.bytes -= item.size
					w.mu.Unlock()
					w.signalCapacity()
				}
				continue
			}
			stop = w.stopped
			w.mu.Unlock()
			cause := rejectCensus
			if stop {
				cause = rejectShutdown
			}
			for _, item := range batch {
				w.reject(item, cause)
			}
			w.mu.Lock()
		}
		if done && lane == 0 && !w.stopped {
			w.completedLocked(key, time.Now())
		}
		if n < frozen {
			// Serve the next run via normal scheduler priority. Keep only the
			// original unprocessed dispatch protected and globally charged.
			w.activeBatch[key] = frozen - n
		} else {
			delete(w.active, key)
			delete(w.activeBatch, key)
		}
		q := w.jobs[key][n:]
		size := 0
		for _, item := range batch {
			size += item.size
		}
		w.count -= n
		w.bytes -= size
		w.signalCapacity()
		if lane == 1 {
			w.censusCount -= n
			w.censusBytes -= size
		}
		if len(q) == 0 {
			delete(w.jobs, key)
			delete(w.census, key)
		} else {
			w.jobs[key] = q
			w.ready[lane] = append(w.ready[lane], key)
			w.wake[lane].Signal()
		}
		w.mu.Unlock()
	}
}

// The hint expires after one second, holds at most the global packet bound,
// and is revoked as soon as a general lookup needs census. Socket replacement
// may inherit scheduling priority but never attribution or permission authority.
func (w *packetWorkers) recentlyCompletedLocked(key string, now time.Time) bool {
	at, ok := w.recent[key]
	return ok && !now.Before(at) && now.Sub(at) < recentCompletionWindow
}

func (w *packetWorkers) completedLocked(key string, now time.Time) {
	if _, ok := w.recent[key]; !ok && len(w.recent) >= MaxAttributionPackets {
		oldestKey := ""
		var oldest time.Time
		for candidate, at := range w.recent {
			if oldestKey == "" || at.Before(oldest) {
				oldestKey, oldest = candidate, at
			}
		}
		delete(w.recent, oldestKey)
	}
	w.recent[key] = now
}

// The owner cancels first; both lanes drain before the queue socket closes.
func (w *packetWorkers) stop() {
	w.mu.Lock()
	if !w.stopped {
		close(w.stopping)
	}
	w.stopped = true
	for _, wake := range w.wake {
		wake.Broadcast()
	}
	w.mu.Unlock()
	w.wg.Wait()
}

// Diagnostic snapshot only; count/bytes include active jobs and lane transfers.
func (w *packetWorkers) healthGauges() queuehealth.Gauges {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Remainders waiting for a scheduler turn still hold their original
	// charges, but do not occupy a worker.
	workers := len(w.activeBatch)
	for _, key := range w.ready[0] {
		if w.active[key] {
			workers--
		}
	}
	// Compute the split only on demand. The scan is bounded by the
	// unchanged global job limit and cannot outlive this lock.
	tcp, udp := 0, 0
	for _, q := range w.jobs {
		if len(q) == 0 {
			continue
		}
		switch q[0].flow.Protocol {
		case "tcp":
			tcp += len(q)
		case "udp":
			udp += len(q)
		}
	}
	return queuehealth.Gauges{
		ReservedMixed: w.reserveMixed, ReservedTurns: w.reservedTurns, MixedLanes: w.mixedLanes, LaneHolds: w.laneHolds, LaneUDP: w.laneUDP, LaneFIFO: w.laneFIFO,
		HandoffRecoveries: fmt.Sprint(w.handoff.rounds), HandoffRefusals: fmt.Sprint(w.handoff.refused),
		AttributionTCP: tcp, AttributionUDP: udp, AttributionPeak: w.peak,
		OpeningWorkers: w.synWorkers, ReadyEndpoints: len(w.ready[0]) + len(w.ready[1]),
		ReadPauses: fmt.Sprint(w.readPauses), ReadTotalNS: fmt.Sprint(w.readTotal.Nanoseconds()), ReadMaxNS: fmt.Sprint(w.readMax.Nanoseconds()),
		AdmissionWaits: fmt.Sprint(w.waits), AdmittedAfterWait: fmt.Sprint(w.afterWait),
		AdmissionReasons: w.reasons, EndpointRefusals: fmt.Sprint(w.endpointRefusals), GlobalRefusals: fmt.Sprint(w.globalRefusals),
		FirstProofAdmissions:       fmt.Sprint(w.firstAdmissions),
		FirstProofDisplacements:    fmt.Sprint(w.firstDisplacements),
		FirstProofHistory:          len(w.firstSeen),
		FirstProofHistoryEvictions: fmt.Sprint(w.firstEvictions),
		FirstProofHistoryFull:      fmt.Sprint(w.firstFull),
		AttributionPackets:         w.count,
		AttributionBytes:           w.bytes,
		CensusPackets:              w.censusCount,
		CensusBytes:                w.censusBytes,
		ActiveWorkers:              workers,
	}
}
