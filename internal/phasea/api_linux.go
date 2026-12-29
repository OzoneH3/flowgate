//go:build socketprototype && linux && cgo

package phasea

import (
	"crypto/rand"
	udp "flowgate/internal/temporaryudp"
	"net/netip"
	"slices"
	"time"
)

const previewLife = udp.PreviewLifetimeMS * uint64(time.Millisecond)
const maxPreviews = 64
const maxReceipts = 128

type plan struct {
	subject  udp.Principal
	selected udp.Request
	preview  udp.Preview
	until    uint64
}

type decision struct {
	subject udp.Principal
	receipt udp.Receipt
	until   uint64
}

var _ udp.Controller = (*gate)(nil)

func (g *gate) readinessLocked(ready bool, at uint64) string {
	switch {
	case !g.temporary:
		return "disabled"
	case g.broken != nil:
		return "inspection_failed"
	case !ready || !g.attached || g.session == 0:
		return "protection_inactive"
	case g.paused || g.topology == "":
		return "network_unavailable"
	}
	h, ok := g.health.get(0)
	if !ok || h.Generation != g.session || h.Until <= at || h.Attachment != g.attachmentID {
		return "heartbeat_expired"
	}
	for _, name := range g.pair {
		if _, ok := g.attachmentLocked(name); ok {
			return ""
		}
	}
	return "attachment_unavailable"
}

func (g *gate) attachmentLocked(name string) (udp.Attachment, bool) {
	i := g.links[name]
	if i == 0 || !g.attached || g.attachments[i] == "" {
		return udp.Attachment{}, false
	}
	w, ok := g.wires.get(i)
	return network(name, w), ok && w != 0
}

func (g *gate) snapshotLocked(r *udp.Result, ready bool, at uint64) {
	r.Version = udp.Version
	r.Supported = true
	r.Authorized = true
	r.Session = dec(g.session)
	r.Revision = dec(g.review)
	r.AtNS = dec(at)
	r.Sequence = dec(g.ui.seq)
	r.State = "unavailable"
	r.Reason = g.readinessLocked(ready, at)
	r.Available = r.Reason == ""
	r.Permissions = []udp.Permission{}
	r.Actions = []string{"status", "outcomes", "permissions", "receipt", "wait"}
	if g.automatic != nil {
		view := g.automatic.config
		r.AutoReview = &view
		r.Actions = append(r.Actions, "stop-auto-review")
	} else if r.Available && g.window == nil {
		r.Actions = append(r.Actions, "auto-review")
	}
	if r.Available {
		r.State = "idle"
		for _, name := range g.pair {
			if a, ok := g.attachmentLocked(name); ok {
				r.Attachments = append(r.Attachments, a)
			}
		}
		if g.window == nil {
			r.Actions = append(r.Actions, "watch", "preview")
		}
	}
	for _, p := range g.ui.permissions {
		if p != nil {
			r.Permissions = append(r.Permissions, *p)
		}
	}
	if len(r.Permissions) > 0 {
		if r.Available {
			r.State = "active"
		}
		r.Actions = append(r.Actions, "end")
	}
	if w := g.window; w != nil {
		v := w.view(at)
		if !r.Available {
			v.Actions = []string{"decline"}
		} else {
			r.State = v.State
		}
		r.Actions = append(r.Actions, v.Actions...)
		r.Review = &v
	}
	if r.Preview != nil && r.Available {
		r.Actions = append(r.Actions, "confirm")
	}
}

func (g *gate) TemporaryUDP(op string, q udp.Request, token string, operator udp.Principal) udp.Result {
	g.Lock()
	defer g.Unlock()
	at := now()
	g.expireQuestionLocked()
	if g.attached && g.session != 0 {
		g.failLocked(g.expirePermissionsLocked(at))
	}
	g.pruneLocked(at)
	var result udp.Result
	code := g.readinessLocked(operator.Ready, at)
	switch op {
	case "status", "permissions":
	case "wait", "outcomes":
		g.historyLocked(op, q, &result)
	case "review":
		if g.window == nil || dec(g.window.ID) != q.ReviewID {
			result.ErrorCode = "review_not_found"
			for _, closed := range g.ui.closed {
				if closed.until > at && closed.view.ID == q.ReviewID {
					v := closed.view
					result.Inspection = &v
					result.ErrorCode = ""
					break
				}
			}
		}
	case "decline":
		if g.window == nil || dec(g.window.ID) != q.ReviewID {
			result.ErrorCode = "stale_review"
		} else {
			g.closeReviewLocked("declined", "operator_declined")
		}
	case "stop-auto-review":
		if g.automatic == nil || g.automatic.config.ID != q.AutoID {
			result.ErrorCode = "stale_auto_review"
		} else {
			g.stopAutoLocked("operator_stopped")
		}
	case "end":
		result.ErrorCode = g.endLocked(q)
	case "receipt", "confirm":
		g.resolveLocked(op, q, token, operator, code, &result)
	case "preview", "watch", "auto-review":
		if code != "" {
			result.ErrorCode = code
			break
		}
		if why := g.freshLocked(q, at); why != "" {
			result.ErrorCode = why
			break
		}
		if op == "auto-review" {
			result.ErrorCode = g.startAutoLocked(q)
			break
		}
		if op == "watch" {
			result.ErrorCode = g.startWatchLocked(q)
			break
		}
		result.ErrorCode = g.previewLocked(q, operator, &result)
	default:
		result.ErrorCode = "unsupported_operation"
	}
	g.snapshotLocked(&result, operator.Ready, now())
	if op == "review" && result.ErrorCode == "" && result.Inspection == nil {
		result.Inspection = result.Review
	}
	return result
}

func (g *gate) pruneLocked(at uint64) {
	for k, p := range g.ui.previews {
		if at >= p.until {
			delete(g.ui.previews, k)
		}
	}
	for k, p := range g.ui.receipts {
		if at >= p.until {
			delete(g.ui.receipts, k)
		}
	}
	for i, v := range g.ui.closed {
		if v.until != 0 && at >= v.until {
			g.ui.closed[i] = closedReview{}
		}
	}
}

func (g *gate) freshLocked(q udp.Request, at uint64) string {
	reviewed, ok := udp.Decimal(q.AtNS, false)
	if !ok || reviewed > at || at-reviewed >= previewLife {
		return "snapshot_expired"
	}
	if q.Session != dec(g.session) || q.Revision != dec(g.review) {
		return "stale_state"
	}
	a, ok := g.attachmentLocked(q.Interface)
	if !ok || q.Attachment != a.Attachment {
		return "attachment_changed"
	}
	return ""
}

func (g *gate) startWatchLocked(q udp.Request) string {
	if g.window != nil {
		return "review_busy"
	}
	ix := g.links[q.Interface]
	wire, ok := g.wires.get(ix)
	if !ok || ix == 0 || wire == 0 || q.Attachment != dec(uint64(wire)) {
		return "attachment_changed"
	}
	if zoneValue(q.Zone) == 0 || (q.Policy != Strict && q.Policy != Informed) ||
		(q.Mode != "retained" && q.Mode != "retry-only") || (q.Port != 0) == q.FirstObservedPort {
		return "invalid_watch"
	}
	started := now()
	g.window = &reviewWindow{Question: Question{ID: nonce(), Mode: q.Mode, Scope: q.Interface,
		Zone: q.Zone, Policy: q.Policy, Port: q.Port, End: started + udp.WatchDurationMS*uint64(time.Millisecond)},
		index: ix, wire: wire, generation: g.session, started: started}
	g.changedLocked(udp.Outcome{Code: "watch_started", ReviewID: dec(g.window.ID)})
	return ""
}

func (g *gate) endLocked(q udp.Request) string {
	if len(q.PermissionID) != 2 || q.PermissionID[0] != 's' || q.PermissionID[1] < '0' || q.PermissionID[1] > '7' {
		return "invalid_permission"
	}
	slot := uint32(q.PermissionID[1] - '0')
	p := g.ui.permissions[slot]
	if !g.attached || p == nil || p.Epoch != q.Epoch {
		return "stale_permission"
	}
	l, ok := g.active.get(slot)
	if !ok || dec(l.Epoch) != p.Epoch {
		return "stale_permission"
	}
	if err := g.active.remove(slot); err != nil {
		g.failLocked(err)
		return "inspection_failed"
	}
	g.forgetPermissionLocked(slot, "permission_ended", "operator_ended")
	return ""
}

// Only construct this private map insertion from a reviewed typed proposal.
// The caller chooses neither a map slot nor a socket, cookie or generation.
func (g *gate) proposalLocked(q udp.Request, at uint64) (lease, string) {
	var empty lease
	if q.Kind == "answer" {
		if g.window == nil || dec(g.window.ID) != q.ReviewID || len(g.window.Peers) == 0 {
			return empty, "stale_review"
		}
	} else if q.Kind != "advance" || g.window != nil {
		return empty, "review_busy"
	}
	l, why := proposal(q, at)
	if why != "" {
		return empty, why
	}
	if q.Target == "exact" {
		ip, _ := netip.ParseAddr(q.Peer)
		z := g.zones.Classify(ip)
		if z.State != "known" || z.Zone != q.Zone {
			return empty, "zone_mismatch"
		}
	}
	l.Iface = g.links[q.Interface]
	l.Wire, _ = g.wires.get(l.Iface)
	if l.Iface == 0 || l.Wire == 0 || q.Attachment != dec(uint64(l.Wire)) {
		return empty, "attachment_changed"
	}
	if !g.checkApprovalLocked(q, l) {
		return empty, "stale_review"
	}
	if g.window != nil && g.window.pendingHolds > 0 {
		return empty, "review_updating"
	}
	if g.window != nil && len(g.candidates)+len(g.window.history) > 8192 {
		return empty, "capacity"
	}
	// A narrower grant must never be shadowed by another grant that will
	// still apply to this destination after the operator chooses End.
	free := false
	for i := uint32(0); i < udp.MaxPermissions; i++ {
		p, ok := g.active.get(i)
		if !ok {
			if !free {
				l.Slot = i
				free = true
			}
			continue
		}
		if p.Zone == l.Zone && p.Iface == l.Iface && (p.Peer == 0 || l.Peer == 0 || p.Peer == l.Peer) && p.Hi >= l.Lo && l.Hi >= p.Lo {
			return empty, "overlap"
		}
	}
	if !free {
		return empty, "capacity"
	}
	return l, ""
}

// Review the effect on the first original only. In particular a multi-peer
// question has no per-peer timing evidence for an exact destination.
func (g *gate) describeLocked(q udp.Request, at uint64) udp.Preview {
	a, _ := g.attachmentLocked(q.Interface)
	v := udp.Preview{Kind: q.Kind, ReviewID: q.ReviewID, Scope: udp.Scope{Attachment: a, Policy: q.Policy, Zone: q.Zone, Protocol: "udp4", Target: q.Target, Peer: q.Peer, Port: q.Port, Reply: "same-socket", ReplyIdleMS: udp.ReplyIdleMS, DurationMS: q.DurationMS, MachineWide: true},
		Requires: []string{"machine_acknowledged"}, Notice: Notice,
		Warnings: []string{"machine_wide", "current_attachment_only", "same_socket_after_send", "no_resend", "delivery_unconfirmed"},
		Original: "no-live-question", FirstCutoffNS: "0", Future: "eligible_unidentified_sends_only"}
	if q.Policy == Informed {
		v.Requires = append(v.Requires, "hidden_risk_acknowledged")
		v.Warnings = append(v.Warnings, "hidden_restriction_possible")
	} else {
		v.Warnings = append(v.Warnings, "positive_clearance_required")
	}
	if q.Target == "one-port" {
		v.Requires = append(v.Requires, "changing_acknowledged")
		v.Warnings = append(v.Warnings, "changing_addresses")
	}
	if q.DurationMS != udp.DefaultDurationMS {
		v.Requires = append(v.Requires, "duration_chosen")
	}
	if w := g.window; w != nil {
		view := w.view(at)
		v.Original = view.Original
		v.Retained = view.Retained
		if q.Target == "exact" && len(w.Peers) > 1 && w.Mode == "retained" {
			v.Original = "peer-window-unknown"
		}
		if v.Original == "first-window-open" {
			v.FirstCutoffNS = view.FirstCutoffNS
		} else {
			v.RetryRequired = true
			v.Requires = append(v.Requires, "future_acknowledged")
			v.Warnings = append(v.Warnings, "original_not_assured")
		}
	}
	return v
}

func (g *gate) previewLocked(q udp.Request, operator udp.Principal, r *udp.Result) string {
	at := now()
	if q.DurationMS == 0 {
		q.DurationMS = udp.DefaultDurationMS
	}
	if q.Target == "" {
		q.Target = "exact"
	}
	if _, why := g.proposalLocked(q, at); why != "" {
		return why
	}
	if len(g.ui.previews) >= maxPreviews || len(g.ui.receipts)+len(g.ui.previews) >= maxReceipts {
		return "capacity"
	}
	if g.ui.previews == nil {
		g.ui.previews = make(map[string]plan)
	}
	v := g.describeLocked(q, at)
	// Opt-in reading time only. Admission still requires a recent snapshot.
	// Neither a live original nor a watch receives extra time.
	until := at + previewLife
	if q.Interactive {
		until = at + uint64(udp.InteractivePreviewMS)*uint64(time.Millisecond)
	}
	if w := g.window; w != nil {
		until = min(until, w.End)
		if v.Original == "first-window-open" {
			until = min(until, w.FirstCutoff)
		}
	}
	if until <= at {
		return "stale_state"
	}
	v.ExpiresNS = dec(until)
	token := rand.Text()
	g.ui.previews[token] = plan{operator, q, v, until}
	r.Preview = &v
	r.Token = token
	return ""
}

func acknowledged(q udp.Request, v udp.Preview) bool {
	return q.MachineAcknowledged && q.HiddenRiskAcknowledged == slices.Contains(v.Requires, "hidden_risk_acknowledged") &&
		q.ChangingAcknowledged == slices.Contains(v.Requires, "changing_acknowledged") && q.DurationChosen == slices.Contains(v.Requires, "duration_chosen") &&
		q.FutureAcknowledged == slices.Contains(v.Requires, "future_acknowledged")
}

func sameOperator(a, b udp.Principal) bool { return a.UID == b.UID && a.Generation == b.Generation }

func (g *gate) resolveLocked(op string, q udp.Request, token string, operator udp.Principal, unavailable string, r *udp.Result) {
	if d, ok := g.ui.receipts[token]; ok && sameOperator(d.subject, operator) {
		r.Receipt = &d.receipt
		r.Replayed = op == "confirm"
		if r.Replayed {
			r.ErrorCode = d.receipt.Reason
		}
		return
	}
	if op == "receipt" {
		r.ErrorCode = "receipt_unknown"
		return
	}
	p, ok := g.ui.previews[token]
	if !ok || !sameOperator(p.subject, operator) {
		r.ErrorCode = "preview_unavailable"
		return
	}
	delete(g.ui.previews, token)
	rc := udp.Receipt{ReviewID: p.selected.ReviewID, Code: "permission_refused"}
	switch {
	case unavailable != "":
		rc.Reason = unavailable
	case !acknowledged(q, p.preview):
		rc.Reason = "acknowledgement_required"
	default:
		rc.Permission, rc.Reason = g.activateLocked(p)
	}
	at := now()
	rc.AtNS = dec(at)
	if rc.Reason == "" {
		rc.Code = "permission_activated"
	} else {
		g.notifyLocked(udp.Outcome{Code: rc.Code, ReviewID: rc.ReviewID, Reason: rc.Reason})
	}
	if g.ui.receipts == nil {
		g.ui.receipts = make(map[string]decision)
	}
	g.ui.receipts[token] = decision{operator, rc, at + historyLife}
	r.Receipt = &rc
	r.ErrorCode = rc.Reason
}

func (g *gate) activateLocked(p plan) (*udp.Permission, string) {
	q := p.selected
	at := now()
	if at >= p.until {
		return nil, "preview_unavailable"
	}
	if q.Session != dec(g.session) || q.Revision != dec(g.review) {
		return nil, "stale_state"
	}
	l, why := g.proposalLocked(q, at)
	if why != "" {
		return nil, why
	}
	view := g.describeLocked(q, at)
	if view.Scope != p.preview.Scope || view.Original != p.preview.Original || view.Retained != p.preview.Retained || view.FirstCutoffNS != p.preview.FirstCutoffNS {
		return nil, "stale_state"
	}
	l.Epoch = nonce()
	start := now()
	if start >= p.until || q.Revision != dec(g.review) {
		return nil, "stale_state"
	}
	if code := g.readinessLocked(true, start); code != "" {
		return nil, code
	}
	l.End = start + uint64(q.DurationMS)*uint64(time.Millisecond)
	if err := g.active.put(l.Slot, l, 1); err != nil {
		return nil, "activation_failed"
	}
	perm := &udp.Permission{Scope: p.preview.Scope, ID: slotID(l.Slot), Epoch: dec(l.Epoch), ReviewID: q.ReviewID, StartNS: dec(start), EndNS: dec(l.End)}
	g.ui.permissions[l.Slot] = perm
	if w := g.window; w != nil {
		for f, known := range w.history {
			if len(known) > 0 && match(l, f, w.wire) {
				g.candidates[binding{f, l.Epoch, l.Wire, l.Slot}] = known
			}
		}
		w.approval = l
		g.closeReviewLocked("approved", "operator_approved")
	}
	g.changedLocked(udp.Outcome{Code: "permission_activated", ReviewID: q.ReviewID, PermissionID: perm.ID, Epoch: perm.Epoch})
	if p.preview.RetryRequired || q.Kind == "advance" {
		g.notifyLocked(udp.Outcome{Code: "future_send_required", Reason: p.preview.Original, ReviewID: q.ReviewID, PermissionID: perm.ID, Epoch: perm.Epoch})
	}
	return perm, ""
}

// TemporaryScopes returns immutable copies under the same lock as activation.
// With a token, consult the stored proposal, never the confirmation payload.
// The daemon serializes both permission installations with its policy mutex.
func (g *gate) TemporaryScopes(token string) []udp.Scope {
	g.Lock()
	defer g.Unlock()
	if token != "" {
		if p, ok := g.ui.previews[token]; ok {
			return []udp.Scope{p.preview.Scope}
		}
		return nil // an existing receipt is a replay, never a new installation
	}
	var scopes []udp.Scope
	for _, p := range g.ui.permissions {
		if p != nil {
			scopes = append(scopes, p.Scope)
		}
	}
	return scopes
}
