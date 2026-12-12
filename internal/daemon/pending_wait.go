package daemon

import (
	"strconv"
	"time"
)

const PendingWakeCapability = "pending-wakeup-v1"

// Most publications contain no new prompts. Only decode the peer's list if
// there is a possible arrival, using exactly the ordinary list visibility and
// expiry checks. Advance over invisible entries without reporting them.
func (p *publishedList) pendingAfter(after uint64, uid uint32, admin bool, now time.Time) (bool, uint64, error) {
	latest := after
	for _, since := range p.pending {
		latest = max(latest, since)
	}
	if latest == after {
		return false, after, nil
	}
	view, err := p.read(uid, admin, now)
	if err != nil {
		return false, after, err
	}
	for _, row := range view.Events {
		if row.State == "awaiting-decision" && p.pending[row.ID] > after {
			return true, latest, nil
		}
	}
	return false, latest, nil
}

// A one-shot hint, never a request, a policy snapshot or an acknowledgement.
// Only the normal authenticated list may supply content to the desktop.
func (e *Engine) pendingHint(q Request, uid uint32, admin, readonly bool) Response {
	r := Response{Version: 1, Generation: e.Generation, Mode: e.Mode, ReadOnly: true, ServerTime: time.Now()}
	if readonly || e.Mode == "host-monitor" || !e.activityAuthorized(uid) {
		r.ErrorCode, r.Error = "forbidden", "Control endpoint required"
		return r
	}
	after, err := strconv.ParseUint(q.AfterSnapshot, 10, 64)
	if q.Generation != e.Generation || err != nil || after == 0 {
		r.ErrorCode, r.Error = "invalid_request", "Expected current generation and snapshot revision"
		return r
	}
	s := &e.listReads
	// Reserve the majority of the ordinary API slots for reads and decisions.
	count := s.waiters.Add(1)
	defer s.waiters.Add(-1)
	if count > 4 {
		r.ErrorCode, r.Error = "busy", "Too many pending waits"
		return r
	}
	r.Capabilities = []string{PendingWakeCapability}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		p := s.published.Load()
		if p == nil {
			r.ErrorCode, r.Error = "snapshot_unavailable", "No published snapshot"
			return r
		}
		arrived, latest, err := p.pendingAfter(after, uid, admin, time.Now())
		if err != nil {
			r.ErrorCode, r.Error = "snapshot_unavailable", err.Error()
			return r
		}
		if arrived {
			r.SnapshotRevision, r.SnapshotAt = p.revision, p.at
			r.ServerTime = time.Now()
			return r
		}
		after = latest
		select {
		case <-timer.C:
			r.ServerTime = time.Now()
			return r
		case <-p.next:
		}
	}
}
