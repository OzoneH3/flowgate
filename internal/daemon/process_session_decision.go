package daemon

import (
	"encoding/json"
	"slices"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/phasea"
)

func validSessionMatch(m *SessionMatch) bool {
	return m != nil && (m.Address == "current" || m.Address == "any") && (m.Port == "current" || m.Port == "any")
}

func staleSession() error {
	return mutationError("stale_decision", "Request, policy or process changed. Refresh and review again.")
}

func (e *Engine) sessionReviewLocked(q Request, uid uint32, admin bool) *sessionReview {
	r := e.sessionReviews[q.PreviewToken]
	if r == nil || r.uid != uid || r.admin != admin || r.epoch != e.QueuePolicyEpoch() || r.lease.EventID != q.ID || r.lease.Action != q.Action ||
		!r.lease.session.acceptsReview(q) || r.match != *q.SessionMatch || !e.Now().Before(r.preview.ExpiresAt) {
		return nil
	}
	return r
}

// All callers have already selected one reviewed ID under mu and obtained
// uncached attribution outside it. A match never stands in for a live binding.
func (e *Engine) sessionTargetLocked(id string, uid uint32, admin, windows bool) (*Event, identity.Attribution, error) {
	e.refreshZonesLocked()
	now := e.Now()
	e.expire(now)
	for _, v := range e.events {
		if v.ID != id || !admin && !owned(v.Attribution, uid) {
			continue
		}
		if why := sessionUnavailableFor(v, windows); why != "" {
			return nil, identity.Attribution{}, mutationError("process_scope_unavailable", why)
		}
		a, ok := e.resolvedEventLocked(v)
		var verified bool
		if windows {
			verified = e.WineProcessSessions && v.Attribution.SameWineExecution(a)
		} else {
			p, valid := sessionOwner(v.Flow, a)
			verified = valid && p.Cgroup == v.Attribution.Owners[0].Cgroup
		}
		if !ok || !verified || a.Fingerprint != v.Attribution.Fingerprint || v.Flow.NetworkScope != e.Zones.ClassifyFlow(v.Flow) ||
			!now.Before(v.Deadline) {
			break
		}
		action, rule, matches := e.evaluateLocked(e.rules, v.Flow, a, now)
		action, rule, _ = e.leaseOverlayLocked(action, rule, v.Flow, a, now)
		if action != "ask" || rule != v.Rule || !slices.Equal(matches, v.Conflicts) {
			break
		}
		if v.AskRule != nil {
			r := e.ruleLocked(rule)
			if r == nil || r.ID != v.AskRule.ID || r.Version != v.AskRule.Version || r.Disabled || r.Action != "ask" {
				break
			}
		} else if rule != "default-ask" {
			break
		}
		return v, a, nil
	}
	return nil, identity.Attribution{}, staleSession()
}

func (e *Engine) previewSession(q Request, uid uint32, admin bool) (*SessionPreview, error) {
	windows := q.Operation == winePreview
	timed := q.Operation == scopedPreview
	if timed {
		if q.TemporaryMatch == nil {
			return nil, staleSession()
		}
		q.SessionMatch = &SessionMatch{Address: q.TemporaryMatch.Address, Port: q.TemporaryMatch.Port}
	}
	var watch *identity.SessionProcess
	if windows && !e.WineProcessSessions {
		return nil, mutationError("unavailable", "Wine process permissions are not enabled")
	}
	e.lockResolvedAfter(e.requestSelection(q.ID, uid, admin, false), e.ResolveBlockGroup, func(id string, a identity.Attribution) {
		if timed && id == q.ID && e.WineProcessSessions && a.Table != nil && a.Application != nil && a.Application.Kind == "wine" {
			windows = true
		}
		if windows && e.WineProcessSessions && id == q.ID && watch == nil {
			watch, _ = a.PinWineExecution(e.Generation)
		}
	})
	defer func() {
		if watch != nil {
			watch.Close()
		}
	}()
	defer e.unlockResolved()
	v, a, err := e.sessionTargetLocked(q.ID, uid, admin, windows)
	if err != nil {
		return nil, err
	}
	now := e.Now()
	e.pruneSessionsLocked(now)
	e.pruneLeasesLocked(now, false)
	n := 0
	for _, r := range e.sessionReviews {
		if r.uid == uid {
			n++
		}
	}
	if n >= maxSessionsPerUser || len(e.sessionReviews) >= maxProcessLeases {
		return nil, mutationError("capacity", "Too many active process previews")
	}
	p := a.Owners[0]
	var pin *identity.SessionProcess
	var exec identity.WineExecution
	if windows {
		p, exec, _ = windowsOwner(v.Flow, a)
		if watch == nil || !watch.MatchesWineExecution(a) || !watch.LeaderCurrent() {
			return nil, staleSession()
		}
		pin, watch = watch, nil
	} else {
		pin, err = identity.PinSessionProcess(e.Generation, p)
	}
	if err != nil {
		return nil, mutationError("process_scope_unavailable", "The operating system could not verify and pin this process")
	}
	l := newSession(v, p, pin, q.Action, *q.SessionMatch, now)
	if windows {
		l.session.describeExecution(exec)
	}
	l.session.creator = uid
	if timed {
		if !windows && (len(a.Owners) != 1 || a.Table != nil) || q.TemporaryMatch == nil || !q.TemporaryMatch.valid() {
			pin.Close()
			return nil, staleSession()
		}
		l.session.temporary = &temporaryLimit{match: *q.TemporaryMatch}
		l.session.describeTemporary(*q.TemporaryMatch, q.DurationSeconds)
	}
	if err := e.sessionConflictLocked(l); err != nil {
		pin.Close()
		return nil, err
	}
	// A matched Ask or secondary match expiring also ends this permission.
	for _, id := range append(slices.Clone(v.Conflicts), v.Rule) {
		if rule := e.ruleLocked(id); rule != nil {
			l.Until = sooner(l.Until, rule.Expires)
		}
	}
	// A restriction on a different server may be absent from this request's
	// matches. Its natural expiry, like deletion, must not expand the scope
	// reviewed here. Cap the review, live permission and all derived verdicts.
	shared := l.session.rootSources(e.rules)
	for i := range e.rules {
		r := &e.rules[i]
		if !r.Disabled && now.Before(r.Expires) && l.session.policyCandidate(r, shared) {
			l.Until = sooner(l.Until, r.Expires)
		}
	}
	if !l.Until.IsZero() {
		l.session.view.Description += " Policy expiry limits this permission to " + l.Until.UTC().Format(time.RFC3339Nano) + "."
	}
	until := sooner(sooner(now.Add(30*time.Second), v.Deadline), l.Until)
	if timed {
		if err := e.prepareTemporary(l, q, until); err != nil {
			pin.Close()
			return nil, err
		}
	}
	if !l.session.pending(v, e.Now()) || !e.Now().Before(until) {
		pin.Close()
		return nil, staleSession()
	}
	token := randomID() + randomID()
	view := SessionPreview{Token: token, ExpiresAt: until, Permission: l.session.view}
	for _, candidate := range e.events {
		if l.session.pending(candidate, now) {
			view.Matching++
		}
	}
	if e.sessionReviews == nil {
		e.sessionReviews = map[string]*sessionReview{}
	}
	e.sessionReviews[token] = &sessionReview{preview: view, uid: uid, admin: admin, epoch: e.QueuePolicyEpoch(), match: *q.SessionMatch, fingerprint: a.Fingerprint, lease: l}
	return &view, nil
}

func (e *Engine) installSession(q Request, uid uint32, admin bool) (*processLease, []string, error) {
	e.mu.Lock()
	review := e.sessionReviewLocked(q, uid, admin)
	windows := review != nil && review.lease.session.windows()
	e.mu.Unlock()
	if review == nil {
		return nil, nil, staleSession()
	}
	e.lockResolvedWith(e.requestSelection(q.ID, uid, admin, false), e.ResolveBlockGroup)
	defer e.unlockResolved()
	v, a, err := e.sessionTargetLocked(q.ID, uid, admin, windows)
	if err != nil {
		return nil, nil, err
	}
	now := e.Now()
	e.pruneSessionsLocked(now)
	e.pruneLeasesLocked(now, false)
	if e.sessionReviewLocked(q, uid, admin) != review {
		return nil, nil, staleSession()
	}
	l := review.lease
	s := l.session
	if a.Fingerprint != review.fingerprint || s.flow != v.Flow || !s.pending(v, now) || !s.matchesOwner(v.Flow, a) {
		return nil, nil, staleSession()
	}
	if err := e.sessionConflictLocked(l); err != nil {
		return nil, nil, err
	}
	count := 0
	for _, other := range e.sessions {
		if other.UID == l.UID {
			count++
		}
	}
	if count >= maxSessionsPerUser || len(e.sessions)+len(e.processLeases) >= maxProcessLeases {
		return nil, nil, mutationError("capacity", "Process permission capacity reached")
	}
	if err := e.revokeSocketGrantsLocked(); err != nil {
		return nil, nil, err
	}
	if err := phasea.Invalidate(); err != nil {
		return nil, nil, err
	}
	if !s.pin.LeaderCurrent() || e.sessionReviewLocked(q, uid, admin) != review || !e.Now().Before(v.Deadline) {
		return nil, nil, staleSession()
	}
	if _, ok := e.resolvedEventLocked(v); !ok {
		return nil, nil, staleSession()
	}
	delete(e.sessionReviews, q.PreviewToken)
	if s.temporary != nil {
		if s.commitLimit() != nil {
			s.pin.Close()
			return nil, nil, staleSession()
		}
		if _, ok := e.resolvedEventLocked(v); !ok || !e.Now().Before(v.Deadline) || !s.pin.Alive() {
			s.pin.Close()
			return nil, nil, staleSession()
		}
	}
	if e.sessions == nil {
		e.sessions = map[string]*processLease{}
	}
	e.sessions[l.ID] = l
	e.publishSessionHintsLocked()
	e.queuePolicyEpoch.Add(1)
	e.settleSessionLocked(v, l, uid)
	var others []string
	for _, candidate := range e.events {
		if s.pending(candidate, now) {
			others = append(others, candidate.ID)
		}
	}
	slices.Sort(others)
	return l, others, nil
}

func (e *Engine) settleSessionLocked(v *Event, l *processLease, uid uint32) {
	v.State = "blocked"
	if l.Action == "allow" {
		v.State = "allowed"
	}
	v.Rule, v.decided = sessionPrefix+l.ID, nil
	v.queuePolicyEpoch = e.QueuePolicyEpoch()
	v.leaseID, v.sessionPin, v.retryUntil = l.ID, l.session.pin, l.Until
	v.Reason, v.Permission = l.session.view.Description, l.session.view.Description
	v.Deadline = e.Now().Add(OnceWindow)
	v.scopedTemporary = l.session.temporary
	e.recordFinal(v, l.Action, "user", l.session.auditScope(), v.Reason, nil, &uid, "deferred", "")
	e.markRetainedDecidedLocked(v.ID)
}

func (e *Engine) settleSessionMember(id string, l *processLease, uid uint32, admin bool) bool {
	e.lockResolvedWith(e.requestSelection(id, uid, admin, false), e.ResolveBlockGroup)
	defer e.unlockResolved()
	v, a, err := e.sessionTargetLocked(id, uid, admin, l.session.windows())
	if err != nil {
		// A retransmit can settle this member while its census runs.
		for _, old := range e.events {
			if old.ID == id && old.sessionPin == l.session.pin && old.Rule == sessionPrefix+l.ID {
				return true
			}
		}
		return false
	}
	if e.sessions[l.ID] != l || !l.session.pending(v, e.Now()) || !l.session.matchesOwner(v.Flow, a) || !l.session.pin.LeaderCurrent() {
		return false
	}
	if _, ok := e.resolvedEventLocked(v); !ok || !e.Now().Before(v.Deadline) || !l.Until.IsZero() && !e.Now().Before(l.Until) {
		return false
	}
	e.settleSessionLocked(v, l, uid)
	return true
}

func (e *Engine) confirmSession(q Request, uid uint32, admin bool) (*ProcessSession, []SettledRequest, error) {
	return e.confirmSessionWithReport(q, uid, admin, nil)
}

func (e *Engine) confirmSessionWithReport(q Request, uid uint32, admin bool, unsettled *[]string) (*ProcessSession, []SettledRequest, error) {
	if q.Operation == scopedConfirm {
		if q.TemporaryMatch == nil {
			return nil, nil, staleSession()
		}
		q.SessionMatch = &SessionMatch{Address: q.TemporaryMatch.Address, Port: q.TemporaryMatch.Port}
	}
	until := e.Now().Add(2 * time.Second)
	l, ids, err := e.installSession(q, uid, admin)
	if err != nil {
		return nil, nil, err
	}
	state := "blocked"
	if l.Action == "allow" {
		state = "allowed"
	}
	settled := []SettledRequest{{ID: q.ID, State: state, Rule: sessionPrefix + l.ID}}
	for _, id := range ids {
		if e.Now().Before(until) && e.settleSessionMember(id, l, uid, admin) {
			settled = append(settled, SettledRequest{ID: id, State: state, Rule: sessionPrefix + l.ID})
		} else if unsettled != nil {
			*unsettled = append(*unsettled, id)
		}
	}
	view := l.session.inventory(e.Now())
	return &view, settled, nil
}

func (e *Engine) revokeSession(id string, uid uint32, admin bool) error {
	return e.revokePermission(id, uid, admin, false)
}
func (e *Engine) revokePermission(id string, uid uint32, admin, temporary bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.sessions[id]
	if l == nil || (l.session.temporary != nil) != temporary || !admin && l.UID != uid {
		return mutationError("unavailable", "No such active permission")
	}
	// Even a failing acceleration backend must not leave the permission live.
	err := e.revokeSocketGrantsLocked()
	if dropErr := e.retireSessionLocked(l, "manual revocation"); dropErr != nil {
		return dropErr
	}
	return err
}

func validSessionDocument(raw []byte, q Request) bool {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil || len(q.ID) != 32 {
		return false
	}
	allow := []string{"operation", "version", "generation", "id"}
	switch q.Operation {
	case "process-session-preview", "process-session-confirm", winePreview, wineConfirm:
		if !validSessionMatch(q.SessionMatch) || q.Action != "allow" && q.Action != "block" {
			return false
		}
		var m map[string]json.RawMessage
		if json.Unmarshal(keys["session_match"], &m) != nil || len(m) != 2 || m["address"] == nil || m["port"] == nil {
			return false
		}
		allow = append(allow, "action", "session_match")
		if q.Operation == "process-session-confirm" || q.Operation == wineConfirm {
			if len(q.PreviewToken) != 64 {
				return false
			}
			allow = append(allow, "preview_token")
		}
	case "process-session-revoke":
	default:
		return false
	}
	for key := range keys {
		if !slices.Contains(allow, key) {
			return false
		}
	}
	return true
}
