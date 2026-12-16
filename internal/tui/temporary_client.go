package tui

import (
	"context"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/daemon"
	udp "flowgate/internal/temporaryudp"
)

// The UI loop owns all state. Only the immutable operation crosses into the
// worker. A new link invalidates even a late reply from the same socket path.
type udpLink struct {
	ctx                     context.Context
	cancel                  context.CancelFunc
	api                     daemon.TemporaryUDPClient
	generation              string
	wake, auto, interactive bool
}

type udpCommand struct {
	link  *udpLink
	op    string
	q     udp.Request
	token string
}

// Reading status and issuing a command are serialized. A bounded long poll
// only wakes the reader. Its snapshot may predate a completed write.
func (a *udpCommand) call() (daemon.Response, error) {
	c, q := a.link.api, a.q
	switch a.op {
	case "wait":
		return c.WaitContext(a.link.ctx, q.After)
	case "review":
		return c.Review(q.ReviewID)
	case "watch":
		return c.Watch(q)
	case "auto-review":
		return c.AutoReview(q)
	case "stop-auto-review":
		return c.StopAutoReview(q.AutoID)
	case "preview":
		return c.Preview(q)
	case "confirm":
		return c.Confirm(a.token, q.Consent)
	case "receipt":
		return c.Receipt(a.token)
	case "decline":
		return c.Decline(q.ReviewID)
	case "end":
		return c.End(q.PermissionID, q.Epoch)
	case "outcomes":
		return c.Outcomes(q.After)
	case "permissions":
		return c.Permissions()
	case "status":
		return c.Status()
	}
	return daemon.Response{}, daemon.ErrTemporaryUDPUnsupported
}

type temporaryPanel struct {
	link                              *udpLink
	problem, message                  string
	state                             *udp.Response
	at, next, poll                    time.Time
	wake                              bool
	reading                           *udpCommand
	action                            *udpCommand
	inspect                           string
	open                              bool
	page, focus                       string
	offset, last, height, seen, width int
	fields                            []string
	follow                            bool
	input                             udpInput
	preview                           *udp.Preview
	token                             string
	previewAt                         time.Time
	previewNS                         string
	consent                           udp.Consent
	history                           []udp.Outcome
	after                             string
	more, gap                         bool
}
type udpInput struct {
	link                       udp.Attachment
	zone, policy, mode, target string
	port, peer, duration       string
}

func (u *temporaryPanel) stop() {
	if u.link != nil {
		u.link.cancel()
	}
}
func (u *temporaryPanel) bind(path string, r daemon.Response, readOnly bool) {
	api, err := daemon.NewTemporaryUDPClient(path, r)
	p := r.Permissions
	problem := ""
	switch {
	case err != nil:
		problem = "This daemon does not offer temporary UDP."
	case readOnly || r.ReadOnly || p == nil || p.Role != "administrator" || !p.CanManageMachineRules || !p.CanControlProtection:
		problem = "Requires the writable administrator connection and permission to control protection."
	}
	if problem != "" {
		if u.problem != problem {
			u.stop()
			*u = temporaryPanel{open: u.open, problem: problem}
		}
		return
	}
	wake := slices.Contains(r.Capabilities, udp.WakeCapability)
	auto := slices.Contains(r.Capabilities, udp.AutoCapability)
	interactive := slices.Contains(r.Capabilities, udp.InteractiveCapability)
	if u.link == nil || u.link.generation != r.Generation || u.link.wake != wake || u.link.auto != auto || u.link.interactive != interactive {
		u.stop()
		ctx, cancel := context.WithCancel(context.Background())
		*u = temporaryPanel{open: u.open, link: &udpLink{ctx: ctx, cancel: cancel, api: api, generation: r.Generation, wake: wake, auto: auto, interactive: interactive}}
	}
}

func (u *temporaryPanel) sync(c *client, now time.Time) {
	if u.link == nil {
		return
	}
	send := func(a *udpCommand) {
		go func() {
			r, err := a.call()
			select {
			case c.results <- result{temporary: a, started: now, reply: r, err: err}:
			case <-a.link.ctx.Done():
			}
		}()
	}
	// A background status read must not hold up an exact revocation or
	// decline. A superseded response is ignored by the identity check below.
	if u.action != nil && (u.action.op == "end" || u.action.op == "decline") && u.reading != nil && (u.reading.op == "status" || u.reading.op == "review") {
		u.reading = nil
	}
	if u.reading == nil {
		switch {
		case u.action != nil:
			u.reading = u.action
		case u.inspect != "":
			u.reading = &udpCommand{link: u.link, op: "review", q: udp.Request{ReviewID: u.inspect}}
			u.inspect = ""
		case !now.Before(u.next):
			u.reading = &udpCommand{link: u.link, op: "status"}
		}
		if u.reading != nil {
			send(u.reading)
		}
	}
	if s := u.state; s != nil && u.link.wake && !u.wake && !now.Before(u.poll) && slices.Contains(s.Actions, "wait") && s.Sequence != "" {
		u.wake = true
		send(&udpCommand{link: u.link, op: "wait", q: udp.Request{After: s.Sequence}})
	}
}

func (u *temporaryPanel) queue(op string, q udp.Request, token string) {
	if u.action == nil && u.link != nil {
		u.message = ""
		u.action = &udpCommand{link: u.link, op: op, q: q, token: token}
	}
}

// Boot times are decimal nanoseconds, never local wall-clock timestamps.
// Use the earlier estimate after suspend or a wall-clock adjustment.
func udpAge(now, started time.Time) time.Duration {
	return max(0, now.Sub(started), now.Round(0).Sub(started.Round(0)))
}
func udpLeft(end, at string, started, now time.Time) time.Duration {
	e, err := strconv.ParseInt(end, 10, 64)
	n, bad := strconv.ParseInt(at, 10, 64)
	if err != nil || bad != nil || n < 0 || e <= n {
		return 0
	}
	return max(0, time.Duration(e-n)-udpAge(now, started))
}
func (u *temporaryPanel) fresh(now time.Time) bool {
	return u.state != nil && u.state.Authorized && u.state.Session != "" && u.state.Revision != "" && u.state.AtNS != "" && udpAge(now, u.at) < 3*time.Second
}
func (u *temporaryPanel) pending(now time.Time) bool {
	return u.fresh(now) && u.state.Review != nil && u.state.Review.State == "pending" && u.left(u.state.Review.EndNS, now) > 0
}
func (u *temporaryPanel) left(end string, now time.Time) time.Duration {
	if !u.fresh(now) {
		return 0
	}
	return udpLeft(end, u.state.AtNS, u.at, now)
}
func (u *temporaryPanel) clearPreview() {
	u.preview = nil
	u.token = ""
	u.consent = udp.Consent{}
	u.seen = 0
}
func (u *temporaryPanel) receive(v result, now time.Time) {
	a := v.temporary
	if u.link != a.link {
		return
	}
	r := v.reply
	s := r.TemporaryUDP
	if a.op == "wait" {
		u.wake = false
		u.poll = now.Add(200 * time.Millisecond)
		if v.err != nil || s == nil {
			u.poll = now.Add(5 * time.Second)
			return
		}
		if s.Sequence != a.q.After {
			u.next = time.Time{}
			if s.Review != nil && s.Notification != nil && s.Notification.Code == "review_created" {
				u.inspect = s.Review.ID
			}
		}
		return
	}
	if a != u.reading {
		return
	}
	u.reading = nil
	if a == u.action {
		u.action = nil
	}
	u.next = now.Add(time.Second)
	if r.Generation != u.link.generation || s == nil || s.Version != udp.Version {
		u.next = now.Add(2 * time.Second)
		u.token = ""
		if a.op == "confirm" && r.Version == 0 {
			u.queue("receipt", udp.Request{}, a.token)
			u.message = "Checking receipt…"
		} else if a.op == "receipt" || a.op == "confirm" {
			u.unknown()
		} else {
			u.message = "UDP status unavailable · refreshing"
			if r.ErrorCode != "" {
				u.message = udpReason(r.ErrorCode)
			}
		}
		return
	}
	// Only status includes the compiled capability bounds. Retain them
	// within this binding, never the action list or attachment authority.
	if a.op != "status" && s.Features == nil && u.state != nil && u.state.Session == s.Session {
		copy := *s
		copy.Features = u.state.Features
		s = &copy
	}
	u.update(s, v.started)
	if v.err != nil || r.ErrorCode != "" || r.Error != "" {
		if a.op == "receipt" {
			u.unknown()
			return
		}
		if a.op == "confirm" {
			u.token = ""
		}
		u.message = udpReason(r.ErrorCode)
		return
	}
	switch a.op {
	case "preview":
		if u.open && (u.page == "review" || u.page == "advance") {
			u.acceptPreview(a, s, r.PreviewToken, v.started)
		}
	case "confirm", "receipt":
		if s.Receipt == nil {
			u.unknown()
			return
		}
		u.show("active")
		u.message = udpReason(s.Receipt.Code)
		if s.Receipt.Reason != "" {
			u.message += " · " + udpReason(s.Receipt.Reason)
		}
	case "watch":
		u.show("review")
	case "auto-review", "stop-auto-review":
		u.show("home")
		u.message = "Review setting updated · no permission added"
	case "end":
		u.focus = "home"
		u.message = "Ended · released packets may still arrive"
		for _, p := range s.Permissions {
			if p.ID == a.q.PermissionID && p.Epoch == a.q.Epoch {
				u.message = "End unconfirmed · check inventory"
				u.next = time.Time{}
			}
		}
	case "decline":
		u.show("home")
		u.message = "Review closed · no permission added"
	case "outcomes":
		if a.q.After == "0" {
			u.history = nil
			u.gap = false
		}
		u.history = append(u.history, s.Outcomes...)
		if len(u.history) > udp.MaxOutcomes {
			u.history = u.history[len(u.history)-udp.MaxOutcomes:]
			u.gap = true
		}
		u.gap = u.gap || s.Gap
		u.after, u.more = s.Next, s.More && s.Next != "" && s.Next != a.q.After
		u.offset = 0
	}
}
func (u *temporaryPanel) unknown() {
	u.show("active")
	u.message = "Outcome unknown · check active permissions and history. No retry."
	u.next = time.Time{}
}

func (u *temporaryPanel) update(s *udp.Response, started time.Time) {
	old := u.state
	u.state, u.at = s, started
	if old != nil && u.page == "active" && !reflect.DeepEqual(old.Permissions, s.Permissions) {
		u.message = "Active permissions updated"
	}
	if old != nil && u.action != nil && (old.Revision != s.Revision || old.Session != s.Session || !s.Available) {
		switch u.action.op {
		case "preview", "confirm", "watch", "auto-review":
			u.action = nil
			u.message = "State changed · review again"
		}
	}
	if old == nil || old.Session != s.Session || old.Authorized != s.Authorized {
		u.history, u.after, u.more, u.gap = nil, "", false, false
		u.show("home")
		if u.open && s.Review != nil {
			u.show("review")
		}
		return
	}
	if old.Revision != s.Revision || !reflect.DeepEqual(old.Review, s.Review) || !reflect.DeepEqual(old.Attachments, s.Attachments) || old.Available != s.Available {
		u.clearPreview()
		// Never reuse a permission selection across questions, attachment changes
		// or replacement listeners. New questions never open the pane themselves.
		before, after := old.Review, s.Review
		switch {
		case u.page == "review" && after == nil:
			u.show("home")
			u.message = "The review ended · see History"
		case u.page == "review" && (before == nil || before.ID != after.ID || before.State != after.State || before.Attachment != after.Attachment || before.Policy != after.Policy || before.Zone != after.Zone || before.Port != after.Port):
			u.show("review")
		case u.page == "review":
			u.focus = "block"
			if !slices.Contains(after.Peers, u.input.peer) {
				u.input.peer = ""
			}
		case (u.page == "watch" || u.page == "auto" || u.page == "advance") && (after != nil || !slices.Contains(s.Attachments, u.input.link)):
			u.show("home")
			u.message = "Network or review changed · select again"
		}
	}
}
func (u *temporaryPanel) acceptPreview(a *udpCommand, s *udp.Response, token string, started time.Time) {
	p, q := s.Preview, a.q
	if p == nil || !s.Authorized || !s.Available || !slices.Contains(s.Actions, "confirm") || token == "" || q.Session != s.Session || q.Revision != s.Revision ||
		p.ReviewID != q.ReviewID || p.Kind != q.Kind || p.Future != "eligible_unidentified_sends_only" ||
		p.Scope.Attachment != u.input.link || p.Scope.Protocol != "udp4" || p.Scope.Reply != "same-socket" || !p.Scope.MachineWide ||
		p.Scope.Policy != q.Policy || p.Scope.Zone != q.Zone || p.Scope.Port != q.Port || p.Scope.Target != q.Target || p.Scope.Peer != q.Peer ||
		p.Scope.DurationMS != q.DurationMS || p.Notice == "" || !slices.Contains(p.Requires, "machine_acknowledged") ||
		(q.Policy == "informed" && !slices.Contains(p.Requires, "hidden_risk_acknowledged")) ||
		(q.Target == "one-port" && !slices.Contains(p.Requires, "changing_acknowledged")) ||
		(s.Features != nil && int(q.DurationMS) != s.Features.DefaultDurationMS && !slices.Contains(p.Requires, "duration_chosen")) ||
		(p.RetryRequired && !slices.Contains(p.Requires, "future_acknowledged")) {
		u.clearPreview()
		u.message = "Scope changed or unavailable · review again"
		return
	}
	for _, key := range p.Requires {
		if u.flag(key) == nil {
			u.clearPreview()
			u.message = "Unsupported acknowledgement · cannot allow"
			return
		}
	}
	// Preserve deliberate checkbox choices only on a lifetime-only refresh.
	// A new token is always a new, explicit confirmation step.
	if u.preview != nil {
		previous := *u.preview
		previous.ExpiresNS = p.ExpiresNS
		if !reflect.DeepEqual(previous, *p) {
			u.clearPreview()
			u.message = "Effects changed · check the new preview"
		}
	}
	if u.preview == nil {
		u.focus = "block"
		if q.Kind == "advance" {
			u.focus = "cancel"
		}
		u.offset = 0
	} else {
		u.focus = "confirm"
		u.message = "Preview refreshed · confirm separately"
	}
	u.preview, u.token, u.previewNS, u.previewAt = p, token, s.AtNS, started
}
func (u *temporaryPanel) flag(key string) *bool {
	switch key {
	case "machine_acknowledged":
		return &u.consent.MachineAcknowledged
	case "hidden_risk_acknowledged":
		return &u.consent.HiddenRiskAcknowledged
	case "changing_acknowledged":
		return &u.consent.ChangingAcknowledged
	case "future_acknowledged":
		return &u.consent.FutureAcknowledged
	case "duration_chosen":
		return &u.consent.DurationChosen
	}
	return nil
}
func (u *temporaryPanel) validPreview(now time.Time) time.Duration {
	if u.token == "" || u.preview == nil || !u.fresh(now) {
		return 0
	}
	return min(udpLeft(u.preview.ExpiresNS, u.previewNS, u.previewAt, now), u.left(u.preview.ExpiresNS, now))
}
func udpReason(code string) string {
	switch code {
	case "permission_activated":
		return "Approved · see live permissions"
	case "permission_refused":
		return "Permission refused"
	case "forbidden":
		return "Machine administrator access required"
	case "protection_inactive":
		return "Requires protection in both directions"
	case "disabled":
		return "Temporary UDP is disabled on this daemon"
	case "network_unavailable":
		return "Current network configuration unavailable"
	case "attachment_unavailable", "attachment_changed":
		return "No matching enrolled interface. Check the current network."
	case "heartbeat_expired", "inspection_failed":
		return "Network checks unavailable · access paused"
	case "capacity":
		return "Temporary UDP limit reached · check Active"
	case "overlap", "scope_overlap":
		return "This overlaps an active permission"
	case "snapshot_expired":
		return "Status expired · refresh and review again"
	case "stale_review", "review_not_found":
		return "The review changed or closed"
	case "stale_permission":
		return "Permission ended or changed · check Active"
	case "unsupported_network", "unsupported_topology":
		return "This network configuration is unsupported"
	case "stale_state", "stale_snapshot", "stale_revision":
		return "State changed · review again"
	case "preview_expired", "expired_preview":
		return "Preview expired · refresh and confirm"
	case "acknowledgement_required":
		return "Required acknowledgement missing"
	case "multiple_candidates":
		return "Multiple possible owners"
	case "delivery_unconfirmed":
		return "Delivery unconfirmed"
	case "positive_clearance_required":
		return "Access needs positive clearance"
	case "zone_mismatch":
		return "Address is outside the chosen network zone"
	case "review_busy":
		return "Another review is open · use Review"
	case "review_updating":
		return "Review is changing · check the current details"
	case "":
		return "Refused by daemon"
	}
	return strings.ReplaceAll(code, "_", " ")
}
