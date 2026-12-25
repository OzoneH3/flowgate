package socketgrant

import (
	"context"
	"encoding/binary"
	"flowgate/internal/identity"
	"log"
	"sync"
	"time"
)

// QueueOrder belongs to one OUTPUT queue and its routed gates. A queued
// tuple contains no trusted cookie. It can delay acceleration for a grant
// on that route, never select a socket or authorize a packet.
type QueueOrder struct {
	mu         sync.Mutex
	closed     bool
	sampleBusy bool
	head       uint32
	caughtUp   func(uint32) bool
	packets    map[uint32]Key
	counts     map[Key]int
	grants     map[Key]*publication
	retry      *retryWorker
	fence      *fenceWorker
	reconsider func(*publication)
	stats      HandoffStats
	drain      func(*publication)
}

type queueOrderKey struct{}

// Twice the queue length allows for userspace completions racing reuse of
// the kernel slots. This is bookkeeping only, not extra packet capacity.
const maxOrderPackets = 256

// WithQueueOrder shares a fresh handoff between the queue (which starts
// first) and the gate factory in this protection session only.
func WithQueueOrder(ctx context.Context) context.Context {
	return context.WithValue(ctx, queueOrderKey{}, &QueueOrder{
		packets: make(map[uint32]Key), counts: make(map[Key]int), grants: make(map[Key]*publication),
	})
}

func OrderFrom(ctx context.Context) *QueueOrder {
	q, _ := ctx.Value(queueOrderKey{}).(*QueueOrder)
	return q
}

// Bind runs before the first callback. The watermark includes packets
// already queued by the kernel that have yet to reach the receive loop.
func (q *QueueOrder) Bind(caughtUp func(uint32) bool) {
	q.bind(caughtUp, false)
}

// BindPressure also samples backlog while a route is busy. The result
// of such a sample can never establish that the route drained.
func (q *QueueOrder) BindPressure(caughtUp func(uint32) bool) {
	q.bind(caughtUp, true)
}

func (q *QueueOrder) bind(caughtUp func(uint32) bool, sampleBusy bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.caughtUp = caughtUp
	q.sampleBusy = sampleBusy
}

// Abort prevents publication without waiting for scheduler or kernel locks.
// The queue owner joins the worker in Close after unwinding the verdict path.
func (q *QueueOrder) Abort() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopLocked()
}

func (q *QueueOrder) Close() {
	q.mu.Lock()
	q.stopLocked()
	w := q.retry
	f := q.fence
	q.mu.Unlock()
	if w != nil {
		<-w.done
	}
	if f != nil {
		<-f.done
	}
}

func (q *QueueOrder) stopLocked() {
	if q.closed {
		return
	}
	q.closed = true
	if q.fence != nil {
		close(q.fence.stop)
	}
	q.drain = nil
	q.reconsider = nil
	q.caughtUp = nil
	if q.retry != nil {
		q.retry.cancel()
	}
	q.invalidateLocked(0)
	clear(q.packets)
	clear(q.counts)
}

func route(k Key) Key { k.Cookie = 0; return k }

// Enqueue runs on the single receive callback before worker submission,
// including for packets which can be rejected immediately at admission.
func (q *QueueOrder) Enqueue(id uint32, f identity.Flow) {
	var k Key
	if dev, ok := f.QueueOutputInterface(); ok && f.Direction == "outgoing" && f.Protocol == "udp" && f.Local.Addr().Is4() && f.Remote.Addr().Is4() {
		k.Interface = dev
		k.Source = f.Local.Addr().As4()
		k.Destination = f.Remote.Addr().As4()
		binary.BigEndian.PutUint16(k.SourcePort[:], f.Local.Port())
		binary.BigEndian.PutUint16(k.DestinationPort[:], f.Remote.Port())
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.head = id
	q.signalLocked()
	if k.Interface == 0 {
		return
	}
	// Normally bounded by the kernel queue. Account for completed writes
	// racing new callbacks and device flushes. On ambiguity stay queued.
	if _, ok := q.packets[id]; ok || len(q.packets) >= maxOrderPackets {
		q.stopLocked()
		log.Print("cannot track UDP startup order, keeping new connections on ordinary inspection for this session")
		return
	}
	q.packets[id] = k
	q.counts[k]++
}

// Verdict runs only after the terminal netlink write, including for a
// retained request. A Drop can release a barrier on an existing pending grant only.
func (q *QueueOrder) Verdict(id uint32, allowed bool) {
	q.mu.Lock()
	k, ok := q.packets[id]
	if !ok || q.closed {
		q.mu.Unlock()
		return
	}
	delete(q.packets, id)
	q.counts[k]--
	if q.counts[k] != 0 {
		if allowed {
			q.deferLocked(q.grants[k])
		}
		q.mu.Unlock()
		return
	}
	delete(q.counts, k)
	grant, tracked := q.grants[k]
	drain := q.drain
	if !allowed && tracked && !grant.since.IsZero() {
		q.signalLocked()
	}
	q.mu.Unlock()
	// Never call a kernel backend while holding the callback lock.
	if allowed && tracked && drain != nil {
		drain(grant)
	}
}

func (q *QueueOrder) track(k Key, drain func(*publication)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	// The same 64-key bound as the routed grant map. Replacements on the
	// same tuple must still wait for outstanding earlier verdicts.
	if _, ok := q.grants[route(k)]; !ok && len(q.grants) >= MaxEntries {
		return
	}
	q.drain = drain
	q.removeLocked(route(k))
	q.grants[route(k)] = &publication{key: k}
}

func (q *QueueOrder) forget(k Key) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if g := q.grants[route(k)]; g != nil && g.key == k {
		q.removeLocked(route(k))
	}
}

func (q *QueueOrder) invalidateLocked(dev uint32) {
	for r := range q.grants {
		if dev == 0 || r.Interface == dev {
			q.removeLocked(r)
		}
	}
}

func (q *QueueOrder) removeLocked(r Key) {
	if g := q.grants[r]; g != nil && !g.since.IsZero() {
		q.stats.Invalidated++
		q.stats.Pending--
		if q.stats.Pending == 0 {
			q.retry.waiting = false
		}
	}
	delete(q.grants, r)
	if q.fence != nil {
		delete(q.fence.pending, r)
	}
}

// A fresh object also distinguishes successive publications of the same key.
type publication struct {
	key   Key
	since time.Time
}

func (q *QueueOrder) deferLocked(g *publication) {
	if q.retry != nil && g != nil && g.since.IsZero() {
		g.since = time.Now()
		q.stats.Pending++
	}
}

func (q *QueueOrder) current(g *publication) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return !q.closed && q.grants[route(g.key)] == g
}

type barrierResult uint8

const (
	barrierFailed barrierResult = iota
	barrierUnchanged
	barrierWritten
)

// Caller serializes the slow-counter read and map update with grant changes.
// Only the final bounded map operation runs under the callback lock.
func (q *QueueOrder) publish(k Key, expected *publication, commit func() barrierResult) bool {
	q.mu.Lock()
	r := route(k)
	g := q.grants[r]
	if q.closed || g == nil || g.key != k || q.caughtUp == nil || (expected != nil && (expected != g || g.since.IsZero())) {
		q.mu.Unlock()
		return false
	}
	q.stats.Attempts++
	busy := q.counts[r] != 0
	check, head := q.caughtUp, q.head
	if expected != nil && q.retry.read != nil {
		read := q.retry.read
		check = func(h uint32) bool { seq, ok := read(); return ok && seq == h }
	}
	sample := !busy || (expected == nil && q.sampleBusy)
	q.mu.Unlock()
	ok := sample && check(head)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.grants[r] != g || (q.retry != nil && q.retry.ctx.Err() != nil) {
		return false
	}
	if busy || q.counts[r] != 0 {
		q.stats.Busy++
		q.deferLocked(g)
		if q.counts[r] == 0 {
			q.signalLocked()
		}
		return false
	}
	if !ok || ((q.retry != nil || q.fence != nil) && q.head != head) {
		q.stats.Watermark++
		if q.retry != nil {
			q.deferLocked(g)
			// Do not lose progress that raced the unlocked observation.
			if q.head != head {
				q.signalLocked()
			}
		}
		return false
	}
	var result barrierResult
	// Ordered kernel writes must exclude Abort and Enqueue through commit.
	if q.retry == nil && q.fence == nil {
		q.mu.Unlock()
		result = commit()
		q.mu.Lock()
	} else {
		result = commit()
	}
	if result == barrierUnchanged {
		q.stats.Unchanged++
		if !g.since.IsZero() {
			q.stats.Pending--
			g.since = time.Time{}
		}
		return false
	}
	if result == barrierFailed {
		q.stats.Failed++
		return false
	}
	q.stats.Published++
	if expected != nil {
		q.stats.RetryPublished++
	}
	if !g.since.IsZero() {
		q.stats.Pending--
		d := time.Since(g.since)
		q.stats.MaxDelay = max(q.stats.MaxDelay, d)
		q.stats.TotalDelay += d
		q.stats.Recovered++
		g.since = time.Time{}
	}
	return true
}
