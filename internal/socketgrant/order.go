package socketgrant

import (
	"context"
	"encoding/binary"
	"flowgate/internal/identity"
	"log"
	"sync"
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
	grants     map[Key]Key
	drain      func(Key)
}

type queueOrderKey struct{}

// Twice the queue length allows for userspace completions racing reuse of
// the kernel slots. This is bookkeeping only, not extra packet capacity.
const maxOrderPackets = 256

// WithQueueOrder shares a fresh handoff between the queue (which starts
// first) and the gate factory in this protection session only.
func WithQueueOrder(ctx context.Context) context.Context {
	return context.WithValue(ctx, queueOrderKey{}, &QueueOrder{
		packets: make(map[uint32]Key), counts: make(map[Key]int), grants: make(map[Key]Key),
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

func (q *QueueOrder) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.drain = nil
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
	if k.Interface == 0 {
		return
	}
	// Normally bounded by the kernel queue. Account for completed writes
	// racing new callbacks and device flushes. On ambiguity stay queued.
	if _, ok := q.packets[id]; ok || len(q.packets) >= maxOrderPackets {
		q.closed = true
		log.Print("cannot track UDP startup order, keeping new connections on ordinary inspection for this session")
		return
	}
	q.packets[id] = k
	q.counts[k]++
}

// Verdict runs only after the terminal netlink write, including for a
// retained request. No notification is sent for a failed or refused Allow.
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
		q.mu.Unlock()
		return
	}
	delete(q.counts, k)
	grant, tracked := q.grants[k]
	drain := q.drain
	q.mu.Unlock()
	// Never call a kernel backend while holding the callback lock.
	if allowed && tracked && drain != nil {
		drain(grant)
	}
}

func (q *QueueOrder) watch(k Key, drain func(Key)) {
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
	q.grants[route(k)] = k
}

func (q *QueueOrder) forget(k Key) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.grants[route(k)] == k {
		delete(q.grants, route(k))
	}
}

func (q *QueueOrder) drained(k Key) bool {
	q.mu.Lock()
	routeKey := route(k)
	if q.closed || q.grants[routeKey] != k || q.caughtUp == nil {
		q.mu.Unlock()
		return false
	}
	// Even while a route is busy, the observer can signal admission
	// pressure. A positive sample cannot waive this initial order barrier.
	busy := q.counts[routeKey] != 0
	if busy && !q.sampleBusy {
		q.mu.Unlock()
		return false
	}
	check, head := q.caughtUp, q.head
	q.mu.Unlock()
	// Do not block the receive callback on procfs.
	if !check(head) || busy {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return !q.closed && q.grants[routeKey] == k && q.counts[routeKey] == 0
}
