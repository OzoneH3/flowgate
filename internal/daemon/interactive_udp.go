package daemon

import (
	"flowgate/internal/phasea"
	"time"
)

// The review event lives only in this queue callback. It must not be put
// in e.events, answered by Decide, or cached as an application permission.
func (e *Engine) offerUDP(p *phasea.Item, v *Event, deadline time.Time) {
	if v.State != "blocked" || v.Rule != "unsafe-attribution" {
		// Ordinary rule and prompt handling owns this packet.
		return
	}
	if v.capacity {
		p.Refusal("capacity")
		return
	}
	if !eligibleMissing(v.Attribution) || !v.Attribution.UDPReviewObserved() {
		p.Refusal(reviewInspectionReason(v.Attribution))
		return
	}
	if v.Flow.Key() != p.Flow.Key() || v.Flow.Interface != p.Flow.Interface {
		p.Refusal("flow_mismatch")
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	epoch, horizon := v.QueueSchedulingHint()
	deadline = sooner(deadline, horizon)
	if epoch != e.queuePolicyEpoch.Load() || !p.InZone(e.Zones.ClassifyFlow(p.Flow)) {
		p.Refusal("state_changed")
		return
	}
	if !time.Now().Before(deadline) {
		p.Refusal("deadline")
		return
	}
	if why := e.phaseVetoLocked(p.Flow, v.Attribution, e.Now(), p.PositiveClearance); why != "" {
		p.Refusal(reviewVetoReason(why))
		return
	}
	if phasea.Live.Offer(p, v.Attribution, epoch, deadline) {
		v.State = "awaiting-decision"
		v.Rule = phasea.NetworkReview
		v.Deadline = deadline
	}
}

func (e *Engine) RetainedUDP(p *phasea.Item, deadline time.Time) string {
	if !p.Held() || p.ReleaseEpoch != e.queuePolicyEpoch.Load() || !deadline.Equal(p.ReleaseUntil) || !time.Now().Before(deadline) {
		return "drop"
	}
	state := phasea.Live.Reviewed(p)
	if state != "reviewed" {
		return state
	}
	v := Event{Flow: p.Flow, Attribution: *p.OriginalObservation, State: "blocked", Token: "udp", Deadline: deadline,
		Rule: "unsafe-attribution", queuePolicyEpoch: p.ReleaseEpoch, historyOnly: true}
	if e.PreparePhaseA(p, &v, deadline) {
		return "allow"
	}
	return "drop"
}
