package socketgrant

import (
	"context"
	"time"
)

// HandoffStats counts barrier operations, never datagrams or accelerated hits.
// Delay spans the first busy or watermark deferral of this publication to commit.
type HandoffStats struct {
	FenceDisabled                                                      bool
	Fences, FenceErrors, FenceChanged                                  uint64
	FenceTime                                                          time.Duration
	Attempts, Busy, Watermark, Failed, Unchanged, Published            uint64
	Signals, Probes, Resamples, Recovered, RetryPublished, Invalidated uint64
	Pending, Outstanding                                               int
	TotalDelay, MaxDelay                                               time.Duration
}

func (q *QueueOrder) Handoffs() HandoffStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := q.stats
	s.Outstanding = len(q.packets)
	return s
}

type retryWorker struct {
	ctx        context.Context
	cancel     context.CancelFunc
	wake, done chan struct{}
	read       func() (uint32, bool)
	target     uint32
	waiting    bool
}

// EnableRetry is session-local. A single queued edge covers all notifications
// since the last probe. There are no timers and no retained packets here.
func (q *QueueOrder) EnableRetry(ctx context.Context, read func() (uint32, bool)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.retry != nil {
		return
	}
	child, cancel := context.WithCancel(ctx)
	w := &retryWorker{ctx: child, cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{}), read: read}
	q.retry = w
	go q.runRetry(w)
}

func (q *QueueOrder) setRetry(fn func(*publication)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.reconsider = fn
	}
}

func (q *QueueOrder) invalidate(dev uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.invalidateLocked(dev)
}

func (q *QueueOrder) signalLocked() {
	if q.retry == nil || q.stats.Pending == 0 {
		return
	}
	// This is only a suppression hint. Never infer eligibility from sequence arithmetic.
	if q.retry.waiting && int32(q.head-q.retry.target) < 0 {
		return
	}
	q.retry.waiting = false
	select {
	case q.retry.wake <- struct{}{}:
		q.stats.Signals++
	default:
	}
}

func (q *QueueOrder) runRetry(w *retryWorker) {
	defer close(w.done)
	defer func() { q.mu.Lock(); q.stopLocked(); q.mu.Unlock() }()
	for {
		select {
		case <-w.ctx.Done():
			return
		case <-w.wake:
		}
		q.mu.Lock()
		fn, check, head := q.reconsider, q.caughtUp, q.head
		if q.closed || w.ctx.Err() != nil {
			q.mu.Unlock()
			return
		}
		if fn == nil || check == nil || q.stats.Pending == 0 {
			q.mu.Unlock()
			continue
		}
		q.stats.Probes++
		q.mu.Unlock()
		// One shared negative observation suppresses a whole batch. A positive
		// observation grants nothing. Each callback must sample again after slow.
		if w.read != nil {
			seq, ok := w.read()
			if !ok || seq != head {
				q.mu.Lock()
				if ok && seq-q.head > 0 && seq-q.head <= maxOrderPackets {
					w.target = seq
					w.waiting = true
				}
				q.mu.Unlock()
				continue
			}
		} else if !check(head) {
			continue
		}
		q.mu.Lock()
		var batch [MaxEntries]*publication
		n := 0
		if !q.closed && q.head == head {
			for r, g := range q.grants {
				if !g.since.IsZero() && q.counts[r] == 0 {
					batch[n] = g
					n++
				}
			}
		}

		q.mu.Unlock()
		for _, g := range batch[:n] {
			if w.ctx.Err() != nil {
				return
			}
			q.mu.Lock()
			if q.head != head {
				q.mu.Unlock()
				break
			}
			q.stats.Resamples++
			q.mu.Unlock()
			fn(g)
		}
	}
}

// ObserveHead reuses the ordinary queue health sample to recover from a
// transient read error. The worker must still obtain fresh observations.
func (q *QueueOrder) ObserveHead(seq uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if seq == q.head && !q.closed && q.retry != nil {
		q.signalLocked()
	}
}
