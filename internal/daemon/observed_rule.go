package daemon

import (
	"encoding/json"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"fmt"
	"slices"
	"time"
)

const ObservedRuleCapability = "observed-rule-create-v1"
const ObservedAnyProtocolCapability = "observed-rule-any-protocol-v1"

// ApplicationPolicyCapability: an Activity application/process setter sets the
// ONE canonical whole-target rule (TCP+UDP, any address/ports, optional zone)
// for a direction, creating it or updating it in place. Scoped rules are never
// selected as its target (NetLimiter Blocker: Allow = all connections).
const ApplicationPolicyCapability = "application-policy-v1"

// StoredAskCapability: Ask is a persisted Blocker action (NetLimiter Ask) for
// application, process, scoped and zone rules; a winning Ask rule prompts and is
// recorded as the request's source rule. Equal weight: Deny, Allow, then Ask.
const StoredAskCapability = "stored-ask-v1"

// RuleVersionRef identifies the exact stored rule a preview will update.
type RuleVersionRef struct {
	ID      string `json:"id"`
	Version uint64 `json:"version"`
}

type ObservedTarget struct {
	RowID     string `json:"row_id"`
	ProcessID string `json:"process_id"`
}

// Pointers require explicit wildcard ports/expiry rather than omitted fields
// silently becoming an application-wide persistent permission.
type ObservedDraft struct {
	ShareWithRoot bool       `json:"share_with_root,omitempty"`
	NetworkZone   string     `json:"network_zone,omitempty"`
	ZoneRevision  string     `json:"zone_revision,omitempty"`
	TargetScope   string     `json:"target_scope,omitempty"`
	Direction     string     `json:"direction"`
	Protocol      string     `json:"protocol"`
	Action        string     `json:"action"`
	RemoteAddress string     `json:"remote_address"`
	LocalPort     *uint16    `json:"local_port"`
	RemotePort    *uint16    `json:"remote_port"`
	Disabled      bool       `json:"disabled"`
	Expires       *time.Time `json:"expires"`
	// ApplicationPolicy requests the canonical whole-application (or whole-
	// process) policy for this direction instead of a scoped rule.
	ApplicationPolicy bool `json:"application_policy,omitempty"`
}
type ObservedPreview struct {
	Token        string               `json:"token"`
	ExpiresAt    time.Time            `json:"expires_at"`
	Rule         policy.Rule          `json:"rule"`
	Application  identity.Application `json:"application"`
	ProcessID    string               `json:"process_id"`
	PID          int                  `json:"pid"`
	PrincipalUID uint32               `json:"principal_uid"`
	ScopePreview string               `json:"scope_preview"`
	Enforcement  PolicyCoverage       `json:"enforcement"`
	// Replaces is the exact canonical rule this application policy updates.
	Replaces *RuleVersionRef `json:"replaces"`
}
type creationPreview struct {
	View     ObservedPreview
	Target   ObservedTarget
	Process  identity.ActivityProcess
	Verified identity.Process
	creationBinding
}

type creationBinding struct {
	Draft string
	UID   uint32
	Admin bool
}

type creationReceipt struct {
	creationBinding
	Rule         policy.Rule
	ScopePreview string
	Until        time.Time
	Settled      []SettledRequest
}

const maxCreationReceiptsPerUID = 256
const maxCreationReceipts = 1024

func draftBytes(d ObservedDraft) (string, error) {
	if !validScope(d) {
		return "", mutationError("invalid_request", "target_scope must be application or process")
	}
	d.TargetScope = processScope(d)
	if d.LocalPort == nil || d.RemotePort == nil || d.Expires == nil || d.RemoteAddress == "" || len(d.RemoteAddress) > 128 || (d.Direction != "incoming" && d.Direction != "outgoing") || (d.Protocol != "tcp" && d.Protocol != "udp" && d.Protocol != "*") || (d.Action != "allow" && d.Action != "block" && d.Action != "ask") {
		return "", mutationError("invalid_request", "Explicit direction, protocol (tcp, udp, or * for TCP+UDP only), action, remote_address, local_port, remote_port and expires required; zero ports/zero expiry are deliberate wildcard/persistent choices")
	}
	if d.ApplicationPolicy && (d.Protocol != "*" || d.RemoteAddress != "*" || *d.LocalPort != 0 || *d.RemotePort != 0) {
		return "", mutationError("invalid_request", "application_policy requires the whole-target scope: protocol *, remote_address *, ports 0 (zone optional)")
	}
	b, _ := json.Marshal(d)
	return string(b), nil
}
func (e *Engine) checkCreationLocked(generation string) error {
	if generation == "" || generation != e.Generation {
		return mutationError("generation_conflict", "Backend generation changed or missing; reload before creation")
	}
	if e.SaveRules == nil {
		return mutationError("unavailable", "Durable rule storage unavailable")
	}
	return nil
}
func (e *Engine) verifyCreation(target ObservedTarget, p identity.ActivityProcess, uid uint32, admin bool) (identity.Process, error) {
	if !admin && p.UID != uid {
		return identity.Process{}, mutationError("forbidden", "Target outside authorized UID scope")
	}
	if p.Application.Kind == "wine" {
		return e.verifyRuntimeCreation(target, p)
	}
	verify := e.verifyObserved
	if verify == nil {
		verify = identity.VerifyObservedNative
	}
	current, err := verify(target.RowID, p)
	if err != nil {
		return identity.Process{}, mutationError("stale_target", err.Error())
	}
	// Check the verifier's principal/identity even in tests; no metadata provided by caller.
	if current.PID != p.PID || current.Start != p.Start || current.UID != p.UID || !identity.LiveRuleable(current.Application) || current.Application.Kind != p.Application.Kind || current.Application.Key == "" || current.Application.Key != p.Application.Key || current.Application.Revision == "" || current.Application.Revision != p.Application.Revision || current.NetNS == "" || current.MountNS == "" {
		return identity.Process{}, mutationError("stale_target", "Verified process generation/identity/namespace changed")
	}
	return current, nil
}
func (e *Engine) pruneCreationLocked(now time.Time) {
	for token, p := range e.creationPreviews {
		if !now.Before(p.View.ExpiresAt) {
			delete(e.creationPreviews, token)
		}
	}
	e.pruneCreationReceiptsLocked(now)
	e.pruneHandlesLocked()
}

func (e *Engine) pruneCreationReceiptsLocked(now time.Time) {
	for token, receipt := range e.creationReceipts {
		if !now.Before(receipt.Until) {
			delete(e.creationReceipts, token)
		}
	}
}

// ObservedEligibility describes the Activity gate before live verification.
type ObservedEligibility struct {
	Sequence  uint64    `json:"sequence"`
	Collected time.Time `json:"collected"`
	Reason    string    `json:"reason"`
}

func (e *Engine) PreviewObservedRule(generation string, target ObservedTarget, draft ObservedDraft, uid uint32, admin bool, h *EnforcementStatus) (ObservedPreview, *ObservedEligibility, error) {
	var eligibility *ObservedEligibility
	if draft.ShareWithRoot && !admin {
		return ObservedPreview{}, eligibility, mutationError("forbidden", "Only the configured administrator may share rules with root")
	}
	if err := e.zoneRevision(draft.NetworkZone, draft.ZoneRevision); err != nil {
		return ObservedPreview{}, eligibility, err
	}
	raw, err := draftBytes(draft)
	if err != nil {
		return ObservedPreview{}, eligibility, err
	}
	if target.RowID == "" || len(target.RowID) > 1024 || target.ProcessID == "" || len(target.ProcessID) > 64 {
		return ObservedPreview{}, eligibility, mutationError("invalid_request", "Observed row_id/process_id required")
	}
	e.creationMu.Lock()
	defer e.creationMu.Unlock()
	e.mu.Lock()
	err = e.checkCreationLocked(generation)
	now := e.Now()
	e.mu.Unlock()
	if err != nil {
		return ObservedPreview{}, eligibility, err
	}
	if e.Activity == nil {
		return ObservedPreview{}, eligibility, mutationError("unavailable", "Activity unavailable")
	}
	s := e.Activity()
	eligibility = &ObservedEligibility{Sequence: s.Sequence, Collected: s.Collected, Reason: "stale_snapshot"}
	if s.Error != "" || s.Collected.IsZero() || now.Sub(s.Collected) > 45*time.Second || s.Collected.After(now.Add(5*time.Second)) {
		return ObservedPreview{}, eligibility, mutationError("stale_target", "Activity unavailable/stale; refresh")
	}
	p, ok := s.Processes[target.ProcessID]
	// Do not disclose foreign process details in either success or errors.
	if ok && !admin && p.UID != uid {
		return ObservedPreview{}, nil, mutationError("forbidden", "Target outside authorized UID scope")
	}
	eligibility.Reason = "target_unavailable"
	found := false
	runtimeTarget := false
	for _, row := range s.Rows {
		if row.ID == target.RowID {
			// Only disclose row details to its named holder or an administrator.
			if ok && (admin || slices.Contains(row.Owners, target.ProcessID)) {
				switch {
				case row.RuntimeApplication != nil:
					eligibility.Reason = "runtime_witness_unverified"
				case len(row.Owners) != 1:
					eligibility.Reason = "holder_count"
				case row.Owners[0] != target.ProcessID:
					eligibility.Reason = "holder_mismatch"
				case row.OwnershipCategory != "visible-holder":
					eligibility.Reason = "holder_not_verified"
				}
			}
			if witness, valid := runtimeActivityOwner(s, row); valid && witness.ID == target.ProcessID {
				if processScope(draft) == "process" {
					eligibility.Reason = "runtime_process_unsupported"
					return ObservedPreview{}, eligibility, mutationError("unsupported_process", "Windows socket owner does not establish a Linux process rule target")
				}
				p, found, runtimeTarget = witness, true, true
				break
			}
		}
		if row.ID == target.RowID && len(row.Owners) == 1 && row.Owners[0] == target.ProcessID && row.OwnershipCategory == "visible-holder" {
			found = true
			if row.RuntimeApplication != nil {
				found = false
			}

			break
		}
	}
	if !ok || !found || p.ID != target.ProcessID || p.PID <= 0 || p.Start == "" || (!runtimeTarget && !identity.LiveRuleable(p.Application)) {
		if ok && found {
			eligibility.Reason = "process_identity_unverified"
		}
		if why := identity.RuntimeRuleBlocked(&p.Application); ok && found && why != "" {
			return ObservedPreview{}, eligibility, mutationError(identity.CodeIdentityUnverifiable, why)
		}
		return ObservedPreview{}, eligibility, mutationError("unsupported_target", "Supported single-holder native Activity context required; unknown/shared/runtime/display-only targets cannot create rules")
	}
	eligibility.Reason = "eligible"
	current, err := e.verifyCreation(target, p, uid, admin)
	if err != nil {
		return ObservedPreview{}, eligibility, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err = e.checkCreationLocked(generation); err != nil {
		return ObservedPreview{}, eligibility, err
	}
	now = e.Now()
	e.pruneCreationLocked(now)
	defer e.pruneHandlesLocked()
	if e.creationPreviews == nil {
		e.creationPreviews = map[string]*creationPreview{}
	}
	own := 0
	for _, v := range e.creationPreviews {
		if v.UID == uid {
			own++
		}
	}
	if len(e.creationPreviews) >= 256 || own >= 16 {
		return ObservedPreview{}, eligibility, mutationError("limit_exceeded", "Outstanding preview/receipt capacity reached; wait for expiry")
	}
	if len(e.rules) >= 256 {
		return ObservedPreview{}, eligibility, mutationError("limit_exceeded", "Rule capacity reached")
	}
	candidate := policy.Rule{ShareWithRoot: draft.ShareWithRoot, ID: "user:" + randomID(), Version: 1, Created: now, Executable: current.Application.KeyPath(), Invocation: ruleInvocation(current.Application, p.Provenance), Priority: 100, Action: draft.Action, Disabled: draft.Disabled, Expires: *draft.Expires, Filter: policy.Filter{NetworkZone: draft.NetworkZone, Application: current.Application.Key, Revision: current.Application.Revision, UID: current.UID, Direction: draft.Direction, Protocol: draft.Protocol, RemoteAddress: draft.RemoteAddress, LocalPort: *draft.LocalPort, RemotePort: *draft.RemotePort}}
	if processScope(draft) == "process" {
		if _, err = e.attachProcessTarget(current, &candidate); err != nil {
			return ObservedPreview{}, eligibility, err
		}
	}
	if !candidate.Expires.IsZero() && !now.Before(candidate.Expires) {
		return ObservedPreview{}, eligibility, mutationError("invalid_request", "Expiry must be in future, or explicit zero for persistent")
	}
	e.bindZoneModel(&candidate)
	var replaces *RuleVersionRef
	if draft.ApplicationPolicy {
		if old := e.canonicalPolicyRuleLocked(candidate, current.Application); old != nil {
			if old.Version == ^uint64(0) {
				return ObservedPreview{}, eligibility, mutationError("limit_exceeded", "Rule version exhausted")
			}
			candidate.ID, candidate.Created, candidate.Priority, candidate.Version = old.ID, old.Created, old.Priority, old.Version+1
			replaces = &RuleVersionRef{old.ID, old.Version}
		}
	}
	candidate, sentence, err := e.reviewRuleLocked(candidate, now, false)
	if err != nil {
		return ObservedPreview{}, eligibility, mutationError("invalid_rule", err.Error())
	}
	c, _ := coverage(e.Mode, draft.Direction, h)
	if replaces != nil {
		sentence = fmt.Sprintf("Updates the existing whole-%s rule %s (version %d). ", processScope(draft), replaces.ID, replaces.Version) + sentence
	}
	v := ObservedPreview{Token: randomID(), ExpiresAt: now.Add(30 * time.Second), Rule: candidate, Application: current.Application, ProcessID: p.ID, PID: p.PID, PrincipalUID: p.UID, ScopePreview: sentence + observedRuleEffect(candidate), Enforcement: c, Replaces: replaces}
	e.creationPreviews[v.Token] = &creationPreview{
		View: v, Target: target, Process: p, Verified: current,
		creationBinding: creationBinding{Draft: raw, UID: uid, Admin: admin},
	}
	return v, eligibility, nil
}

// ObservedSettled returns the requests settled by the save of this preview
// token (empty when unknown or not saved). Same answer for a replayed save.
func (e *Engine) ObservedSettled(token string) []SettledRequest {
	e.creationMu.Lock()
	defer e.creationMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.creationReceipts[token].Settled
}

func (b creationBinding) check(raw string, uid uint32, admin bool) error {
	if b.UID != uid || b.Admin != admin {
		return mutationError("preview_expired", "Preview unavailable/expired for this principal; inspect rules before creating again")
	}
	if b.Draft != raw {
		return mutationError("preview_mismatch", "Draft changed; obtain and review fresh preview")
	}
	return nil
}

func (e *Engine) SaveObservedRule(generation, token string, draft ObservedDraft, uid uint32, admin bool) (policy.Rule, string, bool, error) {
	if err := e.zoneRevision(draft.NetworkZone, draft.ZoneRevision); err != nil {
		return policy.Rule{}, "", false, err
	}
	raw, err := draftBytes(draft)
	if err != nil {
		return policy.Rule{}, "", false, err
	}
	e.creationMu.Lock()
	defer e.creationMu.Unlock()
	e.mu.Lock()
	if err = e.checkCreationLocked(generation); err != nil {
		e.mu.Unlock()
		return policy.Rule{}, "", false, err
	}
	now := e.Now()
	e.pruneCreationLocked(now)
	if receipt, ok := e.creationReceipts[token]; ok {
		defer e.mu.Unlock()
		if err := receipt.check(raw, uid, admin); err != nil {
			return policy.Rule{}, "", false, err
		}
		for _, r := range e.rules {
			if r.ID == receipt.Rule.ID && r.Version == receipt.Rule.Version {
				return receipt.Rule, receipt.ScopePreview, true, nil
			}
		}
		return policy.Rule{}, "", false, mutationError("replay_conflict", "Previously created rule changed/deleted; inspect authoritative list, do not recreate automatically")
	}
	p := e.creationPreviews[token]
	if p == nil {
		e.mu.Unlock()
		return policy.Rule{}, "", false, mutationError("preview_expired", "Preview unavailable/expired for this principal; inspect rules before creating again")
	}
	if err := p.check(raw, uid, admin); err != nil {
		e.mu.Unlock()
		return policy.Rule{}, "", false, err
	}
	e.mu.Unlock()
	if !p.View.Rule.Filter.Process.IsZero() {
		e.mu.Lock()
		h := e.processHandles[p.View.Rule.Filter.Process]
		e.mu.Unlock()
		if h == nil {
			return policy.Rule{}, "", false, mutationError("target_inactive", "Process preview lifetime ended")
		}
		if err := h.Check(); err != nil {
			return policy.Rule{}, "", false, mutationError("target_inactive", err.Error())
		}
	}
	current, err := e.verifyCreation(p.Target, p.Process, uid, admin)
	if err != nil {
		return policy.Rule{}, "", false, err
	}
	if current.NetNS != p.Verified.NetNS || current.MountNS != p.Verified.MountNS || current.ExecutableRevision != p.Verified.ExecutableRevision || current.Application.Executable != p.Verified.Application.Executable {
		return policy.Rule{}, "", false, mutationError("stale_target", "Namespace or executable changed since preview")
	}
	e.mu.Lock()
	defer e.unlockAndSettle()
	if err = e.checkCreationLocked(generation); err != nil {
		return policy.Rule{}, "", false, err
	}
	now = e.Now()
	if !now.Before(p.View.ExpiresAt) {
		return policy.Rule{}, "", false, mutationError("preview_expired", "Preview expired during verification; refresh")
	}
	candidate := p.View.Rule
	if b := candidate.Filter.Process; !b.IsZero() {
		h := e.processHandles[b]
		if h == nil {
			return policy.Rule{}, "", false, mutationError("target_inactive", "Pinned process handle unavailable during save validation")
		}
		if err := h.Check(); err != nil {
			return policy.Rule{}, "", false, mutationError("target_inactive", err.Error())
		}
		if !b.Matches(current) {
			return policy.Rule{}, "", false, mutationError("target_inactive", "Pinned process binding changed during save validation")
		}
	}
	at := -1
	if ref := p.View.Replaces; ref != nil {
		for i, r := range e.rules {
			if r.ID == ref.ID {
				at = i
				own := e.canonicalPolicyRuleLocked(candidate, p.View.Application)
				if r.Version != ref.Version || own == nil || own.ID != ref.ID {
					at = -2
				}
			}
		}
		if at < 0 {
			return policy.Rule{}, "", false, mutationError("policy_conflict", "The application rule changed or was removed since preview; refresh")
		}
	} else if len(e.rules) >= 256 {
		return policy.Rule{}, "", false, mutationError("limit_exceeded", "Rule capacity reached")
	}
	if p.View.Replaces == nil && candidate.Version == 1 && p.Draft != "" {
		var d ObservedDraft
		if json.Unmarshal([]byte(p.Draft), &d) == nil && d.ApplicationPolicy && e.canonicalPolicyRuleLocked(candidate, p.View.Application) != nil {
			return policy.Rule{}, "", false, mutationError("policy_conflict", "An application rule for this scope was created since preview; refresh")
		}
	}
	if !candidate.Expires.IsZero() && !now.Before(candidate.Expires) {
		return policy.Rule{}, "", false, mutationError("preview_expired", "Reviewed rule expiry elapsed")
	}
	_, sentence, err := e.reviewRuleLocked(candidate, now, false)
	if err != nil {
		return policy.Rule{}, "", false, mutationError("policy_conflict", err.Error())
	}
	// Overlap text is part of the reviewed scope. New conflicting policy requires review.
	if ref := p.View.Replaces; ref != nil {
		sentence = fmt.Sprintf("Updates the existing whole-%s rule %s (version %d). ", map[bool]string{true: "process", false: "application"}[!candidate.Filter.Process.IsZero()], ref.ID, ref.Version) + sentence
	}
	sentence += observedRuleEffect(candidate)
	if sentence != p.View.ScopePreview {
		return policy.Rule{}, "", false, mutationError("policy_conflict", "Overlapping policy changed since preview; review again")
	}
	// creationMu serializes saves across verification, commit and receipt
	// publication. This check reserves space without evicting any live receipt.
	e.pruneCreationReceiptsLocked(now)
	own := 0
	for _, receipt := range e.creationReceipts {
		if receipt.UID == uid {
			own++
		}
	}
	if len(e.creationReceipts) >= maxCreationReceipts || own >= maxCreationReceiptsPerUID {
		return policy.Rule{}, "", false, mutationError("limit_exceeded", "Observed-rule replay receipt capacity reached; no rule saved")
	}
	next := append(append([]policy.Rule{}, e.rules...), candidate)
	if at >= 0 {
		next = append([]policy.Rule{}, e.rules...)
		next[at] = candidate
	}
	if err = e.publishRulesLocked(next); err != nil {
		return policy.Rule{}, "", false, err
	}
	restore := e.collectSettledLocked()
	e.settlePendingLocked("rule " + candidate.ID + " saved")
	e.followUpSettleLocked()
	settled := e.settledLocked()
	restore()
	if e.creationReceipts == nil {
		e.creationReceipts = make(map[string]creationReceipt)
	}
	e.creationReceipts[token] = creationReceipt{
		creationBinding: p.creationBinding, Rule: candidate, ScopePreview: p.View.ScopePreview,
		Until: e.Now().Add(5 * time.Minute), Settled: settled,
	}
	delete(e.creationPreviews, token)
	return candidate, p.View.ScopePreview, false, nil
}

// canonicalPolicyRuleLocked returns the stored user rule with exactly the same
// whole-target scope (identity, direction, zone, process binding, TCP+UDP, any
// address/ports). Scoped, preset and zone-wide rules never qualify.
func (e *Engine) canonicalPolicyRuleLocked(c policy.Rule, current ...identity.Application) *policy.Rule {
	want := canonicalRuleFilter(c, current...)
	if want.Protocol != "*" || want.RemoteAddress != "*" || want.LocalPort != 0 || want.RemotePort != 0 || want.AllPrograms {
		return nil
	}
	now := e.Now()
	var expired *policy.Rule
	for _, rule := range policy.CurrentProgramRules(e.rules, now) {
		if rule.Preset != nil || canonicalRuleFilter(rule, current...) != want {
			continue
		}
		if rule.Expires.IsZero() || now.Before(rule.Expires) {
			return &rule
		}
		if expired == nil {
			expired = &rule
		}
	}
	return expired
}

// Runtime application creation never assigns the broker a Windows process identity.
// The returned Process retains the broker generation solely as a namespace/file
// witness; callers prohibit process scope before reaching this path.
func (e *Engine) verifyRuntimeCreation(target ObservedTarget, expected identity.ActivityProcess) (identity.Process, error) {
	fail := func() (identity.Process, error) {
		return identity.Process{}, mutationError("stale_target", "Windows socket owner or broker generation changed; refresh Activity")
	}
	if e.Activity == nil {
		return fail()
	}
	s := e.Activity()
	if s.Error != "" || s.Collected.IsZero() || e.Now().Sub(s.Collected) > 45*time.Second {
		return fail()
	}
	for _, r := range s.Rows {
		if r.ID != target.RowID || !containsOwner(r.Owners, target.ProcessID) {
			continue
		}
		a := e.Resolve(identity.Flow{Protocol: r.Socket.Protocol, Direction: "outgoing", NetNS: r.Socket.NetNS, Local: r.Socket.Local, Remote: r.Socket.Remote})
		if a.Status != "corroborated-runtime-table" || !a.VisibilityComplete || a.Application == nil || a.Table == nil || len(a.Sockets) != 1 || a.Sockets[0].Cookie != r.Socket.Cookie || a.Table.SocketCookie != r.Socket.Cookie || a.Table.UID != expected.UID || a.Application.Key != expected.Application.Key || a.Application.Revision != expected.Application.Revision {
			return fail()
		}
		for _, p := range a.Owners {
			if p.PID == expected.PID && p.Start == expected.Start && p.UID == expected.UID && p.PID == a.Table.BrokerPID && p.Start == a.Table.BrokerStart {
				p.Application = *a.Application
				return p, nil
			}
		}
	}
	return fail()
}

func containsOwner(owners []string, target string) bool {
	for _, id := range owners {
		if id == target {
			return true
		}
	}
	return false
}

func observedRuleEffect(r policy.Rule) string {
	if r.Action == "block" && !r.Disabled && policy.ProtocolMatches(r.Filter.Protocol, "tcp") {
		return " Matching pending requests are re-evaluated. Creating or enabling a winning Block can disconnect verified established TCP connections."
	}
	return " Matching pending requests are re-evaluated."
}
