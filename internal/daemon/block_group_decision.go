package daemon

import (
	"encoding/json"
	"slices"
	"time"
)

// No action, duration, mutation receipt, paired admission or rule fields
// belong to this operation. Reject mixed documents before dispatch.
func validBlockDocument(raw []byte) bool {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return false
	}
	for k := range keys {
		switch k {
		case "operation", "version", "generation", "block_group", "event_ids":
		default:
			return false
		}
	}
	return true
}

type BlockGroupMember struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type BlockGroupResult struct {
	Blocked int                `json:"blocked"`
	Skipped int                `json:"skipped"`
	Members []BlockGroupMember `json:"members"`
}

// Only the visible, still pending subset in this one immutable publication
// contributes to the authenticated set. No history of issued sets is needed.
func (e *Engine) offerBlockGroups(p *publishedList, rows []Event, uid uint32, admin bool) {
	if len(p.blockScopes) < 2 {
		return
	}
	groups := make(map[string][]string)
	for i := range rows {
		v := &rows[i]
		if k := p.blockScopes[v.ID]; k != "" && v.State == "awaiting-decision" {
			groups[k] = append(groups[k], v.ID)
		}
	}
	tokens := make(map[string]string)
	for k, ids := range groups {
		if len(ids) >= 2 && len(ids) <= maxBlockGroup {
			tokens[k] = e.blockToken(k, ids, uid, admin)
		}
	}
	for i := range rows {
		v := &rows[i]
		if k := p.blockScopes[v.ID]; tokens[k] != "" && v.State == "awaiting-decision" {
			v.BlockGroup, v.BlockGroupCount = tokens[k], len(groups[k])
		}
	}
}

// The decision is per request, not transactional. Validate the entire signed
// set before the first census. Never restart from whatever is pending now.
func (e *Engine) blockGroupOnce(q Request, uid uint32, admin bool) (*BlockGroupResult, error) {
	if q.Generation == "" || q.Generation != e.Generation {
		return nil, mutationError("generation_conflict", "Daemon generation changed; refresh pending requests")
	}
	scope, err := e.reviewedBlockScope(q.BlockGroup, q.EventIDs, uid, admin)
	if err != nil {
		return nil, err
	}
	result := &BlockGroupResult{Members: make([]BlockGroupMember, len(q.EventIDs))}
	// Soft work limit. A slow resolver may finish later. Never extend an
	// individual deadline, retain a background job or age out a whole batch.
	until := e.Now().Add(2 * time.Second)
	for i, id := range q.EventIDs {
		status := "retry"
		if e.Now().Before(until) {
			if e.administrator(uid) != admin || !e.permissions(uid, false).CanDecide {
				status = "unavailable"
			} else {
				status = e.blockMember(id, scope, uid, admin)
			}
		}
		result.Members[i] = BlockGroupMember{ID: id, Status: status}
		if status == "blocked" {
			result.Blocked++
		} else {
			result.Skipped++
		}
	}
	return result, nil
}

func (e *Engine) blockMember(id, scope string, uid uint32, admin bool) string {
	// One fresh observation per selected member. Do not retain an early
	// result while resolving the rest of the group.
	e.lockResolvedWith(e.requestSelection(id, uid, admin, false), e.ResolveBlockGroup)
	defer e.unlockResolved()
	e.refreshZonesLocked()
	now := e.Now()
	e.expire(now)
	for _, v := range e.events {
		if v.ID != id || !admin && !owned(v.Attribution, uid) {
			continue
		}
		if v.State == "expired" && v.Revalidation == nil {
			return "expired"
		}
		if v.State != "awaiting-decision" {
			return "unavailable"
		}
		if e.blockScopeLocked(v, v.Attribution) != scope || e.Zones.ClassifyFlow(v.Flow) != v.Flow.NetworkScope {
			return "changed"
		}
		a, ok := e.resolvedEventLocked(v)
		if !ok {
			return "retry"
		}
		if a.Application == nil || a.Fingerprint != v.Attribution.Fingerprint {
			e.rejectPendingBindingLocked(v, a)
			return "changed"
		}
		if e.blockScopeLocked(v, a) != scope {
			return "changed"
		}
		action, rule, matches := e.evaluateLocked(e.rules, v.Flow, a, now)
		action, rule, _ = e.applyLeasesLocked(action, rule, matches, v.Flow, a, now)
		if action != "ask" || rule != v.Rule || !slices.Equal(matches, v.Conflicts) {
			return "changed"
		}
		// Reuse the ordinary Once commit, including the second deadline and
		// fingerprint checks, audit, retention and incoming UDP reprompt effect.
		now = e.Now()
		if !now.Before(v.Deadline) {
			e.rejectPendingDeadlineLocked(v)
			return "expired"
		}
		if _, ok := e.resolvedEventLocked(v); !ok {
			return "retry"
		}
		if _, err := e.decideAtLocked(id, "block", "once", uid, admin, nil, ForAWhileDuration, now); err != nil {
			if v.State == "expired" {
				return "expired"
			}
			return "changed"
		}
		return "blocked"
	}
	return "unavailable"
}
