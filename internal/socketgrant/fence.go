package socketgrant

import (
	"log"
	"time"
)

// A fence covers slow selections already made when the worker takes its
// snapshot. Later selections advance slow and cannot use the older drain.
// Tickets contain no packet data and grant no permission.
type fenceTicket struct {
	pub   *publication
	slow  uint64
	retry bool
}

// Stop all new handoffs for this queue. Existing authorization is still
// subject to its own grant lifecycle. Future Put calls start closed.
func (q *QueueOrder) disableFence() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stats.FenceDisabled = true
	q.stopLocked()
}

func (q *QueueOrder) FenceDisabled() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.stats.FenceDisabled
}

type fenceWorker struct {
	active           bool
	wake, stop, done chan struct{}
	pending          map[Key]fenceTicket
	wait             func() error
	finish           func(fenceTicket)
}

func (q *QueueOrder) bindFence(wait func() error, finish func(fenceTicket)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.fence != nil {
		return
	}
	w := &fenceWorker{wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}), pending: make(map[Key]fenceTicket), wait: wait, finish: finish}
	q.fence = w
	go q.runFence(w)
}

func (q *QueueOrder) schedule(k Key, expected *publication, slow uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r := route(k)
	g, w := q.grants[r], q.fence
	if q.closed || w == nil || g == nil || g.key != k || expected != nil && (expected != g || g.since.IsZero()) {
		return
	}
	w.pending[r] = fenceTicket{g, slow, expected != nil}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (q *QueueOrder) runFence(w *fenceWorker) {
	defer close(w.done)
	for {
		select {
		case <-w.stop:
			return
		case <-w.wake:
		}
		var snapshot [MaxEntries]fenceTicket
		n := 0
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return
		}
		for r, t := range w.pending {
			snapshot[n] = t
			n++
			delete(w.pending, r)
			w.active = true
		}
		q.mu.Unlock()
		if n == 0 {
			continue
		}
		start := time.Now()
		err := w.wait()
		q.mu.Lock()
		q.stats.Fences++
		q.stats.FenceTime += time.Since(start)
		if err != nil {
			q.stats.FenceErrors++
			q.stats.FenceDisabled = true
			q.stopLocked()
			w.active = false
		}
		closed := q.closed
		q.mu.Unlock()
		if err != nil {
			log.Printf("UDP ordering barrier failed, disabling new handoffs for this queue: %v", err)
		}
		if closed {
			return
		}
		for _, t := range snapshot[:n] {
			if q.current(t.pub) {
				w.finish(t)
			}
		}
		q.mu.Lock()
		w.active = false
		q.mu.Unlock()
	}
}
