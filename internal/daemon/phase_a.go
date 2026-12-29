package daemon

import (
	"flowgate/internal/identity"
	"flowgate/internal/phasea"

	"flowgate/internal/policy"

	"net/netip"
	"strings"
	"time"
)

// A reply to a quarantined send is never an ordinary inbound request. It
// needs both a new per-item decision and an existing kernel reverse binding.
func (e *Engine) phaseReply(f identity.Flow, a identity.Attribution, now time.Time) Event {
	return Event{queuePolicyEpoch: e.queuePolicyEpoch.Load(), ID: randomID(), Flow: f, Attribution: a,
		State: "blocked", Token: phasea.Reply, FirstSeen: now, Deadline: now.Add(e.Timeout),
		Rule: phasea.Reply, Reason: "reply requires the corresponding temporary UDP grant", historyOnly: true}
}

func eligibleMissing(a identity.Attribution) bool {
	if a.Application != nil || a.ReportedWine != nil || a.Table != nil || a.Association != nil {
		return false
	}
	switch a.ReasonCode {
	case identity.ReasonNoSocketObserved, identity.ReasonSocketChanged, identity.ReasonMultipleCandidates, identity.ReasonProcessVisibilityIncomplete:
		return true
	}
	return false
}

// FlowCandidates has already checked direction, protocol and ports. An
// all-program restriction can only be discarded if an independently known
// part of its destination filter excludes this packet. Preserve restrictions
// on an unknown zone. Do not construct a fictitious application principal.
func phaseDestinationPossible(x policy.Filter, f identity.Flow) bool {
	if x.Remote != "" && x.Remote != f.Remote.String() {
		return false
	}
	if remote := x.RemoteAddress; remote != "" && remote != "*" {
		if prefix, err := netip.ParsePrefix(remote); err == nil {
			if !prefix.Contains(f.Remote.Addr()) {
				return false
			}
		} else if addr, err := netip.ParseAddr(remote); err == nil && addr != f.Remote.Addr() {
			return false
		}
	}
	if x.NetworkZone != "" {
		scope := f.NetworkScope
		if x.ZoneModel == identity.AutomaticZoneModel {
			if scope.Source != identity.AutomaticZoneModel {
				return true
			}
		} else if scope.Source == identity.AutomaticZoneModel {
			scope.Zone, scope.State = scope.LegacyZone, scope.LegacyState
		}
		return scope.State != "known" || scope.Zone == x.NetworkZone
	}
	return true
}

// A possible holder of this exact flow can veto, never grant. A rule for an
// unrelated program somewhere on the machine is not evidence of ownership.
// Preserve global explicit restrictions even with no visible socket owner.
func (e *Engine) phaseVetoLocked(f identity.Flow, a identity.Attribution, now time.Time, strict bool) string {
	return e.phaseVetoForPacketLocked(f, a, now, strict, nil)
}

// Only the interface of this one packet can be shared. A non-loopback
// observation rules out an exemption. Keep the usual live lookups for a
// possible exemption, and never cache a process, rule or ownership result.
func (e *Engine) phaseVetoForPacketLocked(f identity.Flow, a identity.Attribution, now time.Time, strict bool, nonLoopback *bool) string {
	if a.ReportedWine != nil || a.Table != nil || a.Association != nil {
		return "separate runtime consent"
	}
	f.NetworkScope = e.Zones.ClassifyFlow(f)
	// Incomplete visibility can veto an exception, never establish a session Allow.
	for _, l := range e.sessions {
		if l.Action != "block" || !l.session.covers(f) || l.session.expired() {
			continue
		}
		if strict || l.session.application() {
			return "possible process session restriction"
		}
		for _, p := range a.Owners {
			if l.PID == p.PID && l.Start == p.Start && l.UID == p.UID {
				return "restricted process session holder"
			}
		}
	}
	for _, r := range policy.FlowCandidates(e.rules, f) {
		if r.Disabled || (r.Action != "block" && r.Action != "ask") || (!r.Expires.IsZero() && !now.Before(r.Expires)) {
			continue
		}
		// Network-endpoint rules have a separate protocol-aware evaluator.
		x := r.Filter
		if x.Direction != f.Direction || !policy.ProtocolMatches(x.Protocol, f.Protocol) ||
			(x.RemotePort != 0 && x.RemotePort != f.Remote.Port()) ||
			(x.LocalPort != 0 && x.LocalPort != f.Local.Port()) || !phaseDestinationPossible(x, f) {
			continue
		}
		// A machine-wide option cannot exclude the unobserved account
		// just because some *other* account was observed on the tuple.
		if x.AllPrograms {
			return "all-program restriction"
		}
		if strict {
			return "possible application restriction"
		}
	}
	if strict {
		for _, l := range e.processLeases {
			if l.Direction == f.Direction && l.Action == "block" && now.Before(l.Until) {
				return "possible process restriction"
			}
		}
	}
	for _, p := range a.Owners {
		// An unsupported runtime and contradictory evidence stay closed.
		if p.Application.Key == "" || p.Application.Revision == "" || p.PID <= 0 || p.Start == "" || p.NetNS == "" {
			return "incomplete application evidence"
		}
		candidate := identity.Attribution{Owners: []identity.Process{p}, Application: &p.Application, Sockets: a.Sockets}
		var link *packetLinkObservation
		if nonLoopback != nil && *nonLoopback {
			link = &packetLinkObservation{known: true}
		}
		action, id, _, external := e.evaluateClassifiedLinkLocked(e.rules, f, candidate, now, link)
		if nonLoopback != nil && external {
			*nonLoopback = true
		}
		// A veto must also work with partial visibility. The ordinary
		// positive lease matcher requires an exclusive principal. Never
		// invent completeness to use it for an unresolved holder.
		for _, l := range e.processLeases {
			if l.Action == "block" && l.Direction == f.Direction && now.Before(l.Until) &&
				l.UID == p.UID && l.PID == p.PID && l.Start == p.Start && l.BootID == p.BootID {
				return "restricted holder " + l.ID
			}
		}
		if action == "block" || (action == "ask" && id != "default-ask") {
			return "restricted holder " + id
		}
	}
	// Preserve a current explicit denial on this flow when a later incomplete
	// observation lacks the old fingerprint.
	if phaseRefusal(e.events[f.Key()+"|udp"], now) {
		return "active refusal or outstanding request"
	}
	return ""
}

func phaseRefusal(x *Event, now time.Time) bool {
	if x == nil || !now.Before(x.Deadline) || x.scopedTemporary != nil && !x.scopedTemporary.live() {
		return false
	}
	return x.State == "blocked" && x.Rule != "unsafe-attribution" || x.State == "awaiting-decision"
}

func reviewVetoReason(why string) string {
	switch {
	case strings.HasPrefix(why, "possible "):
		return "positive_clearance_required"
	case why == "separate runtime consent":
		return "runtime_consent_required"
	case why == "active refusal or outstanding request":
		return "ordinary_refusal_or_pending"
	case why == "incomplete application evidence":
		return "inspection_failed"
	default:
		return "restriction"
	}
}

func reviewInspectionReason(a identity.Attribution) string {
	if a.ReportedWine != nil || a.Table != nil || a.Association != nil {
		return "runtime_consent_required"
	}
	return "inspection_failed"
}

// PreparePhaseA is a secondary, strictly scoped adjudication. It cannot
// publish a socket grant, settle a prompt, or turn a processing error into
// a missing-owner verdict. Observe/PrepareUDPBatch have already run.
func (e *Engine) PreparePhaseA(p *phasea.Item, v *Event, deadline time.Time) bool {
	gate := phasea.Live
	if p == nil || gate == nil {
		return false
	}
	if p.Ordinary() {
		e.prepareReceive(p, v, deadline)
		return false
	}
	if p.Flow.Direction == "outgoing" && !p.Candidate() && !p.Quarantined &&
		(v.State == "allowed" || v.State == "awaiting-decision") && v.Flow.Key() == p.Flow.Key() {
		// This is a candidate only. Submission and egress must agree later.
		f := p.Flow
		f.Direction = "incoming"
		if cookie, ok := receiveCookie(f, v.Attribution); ok && v.Attribution.FreshConnectionProof() {
			p.OriginCookie = cookie
			p.OriginIdentity = continuityIdentity(v.Attribution)
		}
	}
	if p.Reply && v.Token != phasea.Reply {
		// No endpoint shortcut, retention or application grant may spend a reply.
		v.State = "blocked"
		return false
	}
	if p.Reviewable() {
		e.offerUDP(p, v, deadline)
		return false
	}
	if !p.Candidate() {

		return false
	}
	if !p.Reply && (v.State != "blocked" || v.Rule != "unsafe-attribution" || !eligibleMissing(v.Attribution)) {
		// Ordinary identified grants or prompts remain ordinary; a transition
		// terminates this grant for this exact tuple, including earlier replies.
		switch {
		case v.capacity:
			p.Refusal("capacity")
		case v.State == "awaiting-decision":
			p.Refusal("ordinary_refusal_or_pending")
		case v.Rule == "unsafe-attribution":
			p.Refusal(reviewInspectionReason(v.Attribution))
		case v.State == "blocked":
			p.Refusal("restriction")
		default:
			p.Refusal("ordinary_decision")
		}
		gate.Restrict(p, "ordinary decision: "+v.Rule)
		return false
	}
	if p.Reply && !eligibleMissing(v.Attribution) && v.Attribution.Application == nil {
		p.Refusal(reviewInspectionReason(v.Attribution))
		return false
	}
	expired := !time.Now().Before(deadline)
	if !v.Attribution.UDPReviewObserved() || v.capacity || expired {
		p.Refusal("inspection_failed")
		if v.capacity {
			p.Refusal("capacity")
		} else if expired {
			p.Refusal("deadline")
		}
		return false
	}
	if !gate.Valid(p) {
		p.Refusal("inactive_binding")
		return false
	}
	// Separate observation at publication time. A late successful observation
	// needs a new ordinary decision. Never promote an earlier hint to a grant.

	latest := identity.Resolve(p.Flow)
	if !latest.UDPReviewObserved() {
		p.Refusal("inspection_failed")
		return false
	}
	if !p.Reply && !eligibleMissing(latest) {
		p.Refusal("identity_changed")
		gate.Restrict(p, "late ownership or processing failure: "+latest.ReasonCode)
		return false
	}
	if p.Reply && !eligibleMissing(latest) && latest.Application == nil {
		p.Refusal(reviewInspectionReason(latest))
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !p.InZone(e.Zones.ClassifyFlow(p.Flow)) {
		p.Refusal("zone_changed")
		return false
	}
	if v.queuePolicyEpoch != e.queuePolicyEpoch.Load() || v.capacity || !time.Now().Before(deadline) {
		p.Refusal("state_changed")
		return false
	}
	now := e.Now()
	f := p.Flow
	// Current observations remain mandatory. Historical holders of this
	// exact binding are considered only as possible restrictions.
	linked, ok := gate.RememberVetoEvidence(p, append(append([]identity.Process(nil), v.Attribution.Owners...), latest.Owners...))
	if !ok {
		p.Refusal("capacity")
		gate.Restrict(p, "unavailable bounded holder history")
		return false
	}
	observations := []identity.Attribution{v.Attribution, latest}
	if len(linked) > 0 {
		observations = append(observations, identity.Attribution{Owners: linked})
	}
	veto := func(reason string, incoming bool) {
		p.Refusal(reviewVetoReason(reason))
		if reason == "all-program restriction" || strings.HasPrefix(reason, "possible ") || strings.HasPrefix(reason, "restricted holder ") {
			gate.PolicyVeto(p, reason, incoming)
		} else {
			gate.Restrict(p, reason)
		}
	}
	var nonLoopback bool
	for _, a := range observations {
		if reason := e.phaseVetoForPacketLocked(f, a, now, p.PositiveClearance, &nonLoopback); reason != "" {
			veto(reason, p.Reply)
			return false
		}
		if p.Reply {
			// A return is scoped to an authorized original, never an unsolicited
			// inbound Allow. Apply also the visible sender's current restrictions.
			original := f
			original.Direction = "outgoing"
			if reason := e.phaseVetoForPacketLocked(original, a, now, p.PositiveClearance, &nonLoopback); reason != "" {
				veto(reason, false)
				return false
			}
		}
	}
	if _, err := gate.Issue(p, deadline); err != nil {
		p.Refusal("ticket_refused")
		return false
	}
	v.Rule = "phase-a-udp"
	v.Reason = "temporary unidentified UDP, final kernel checks still required"
	// Keep this disposition out of the ordinary event cache and the first-proof lane.
	v.State = "phase-release"
	return true
}
