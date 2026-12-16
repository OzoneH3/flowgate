// Package tui provides an optional terminal client for the existing FlowGate API.
package tui

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

type model struct {
	temporary temporaryPanel
	navigation
	pages
	access
	editor                    *editor
	demo, readOnly            bool
	live                      bool
	generation, mode, offline string
	canDecide                 bool
	updated                   time.Time
	meter                     meter
	links                     linkView
	activity                  *identity.ActivitySnapshot
	apps                      []appRow
	tree                      activityTree
	rules                     ruleBook
	limits                    limitView
	selected                  string
	details, help             bool
	hidePane, paneFocus       bool
	paneScroll, panePage      int
	paneLast                  int
	scroll                    int
	pending                   []daemon.Event
	card                      *daemon.Event
	choice                    int
	review                    requestReview
	zoneRevision              string
	demoResolveAt             time.Time
	sending                   *submission
	sent                      map[string]bool
	refused                   map[string]string
	note                      string
}

type submission struct {
	event   daemon.Event
	request daemon.Request
	rule    *policy.Rule
}

func protection(r daemon.Response) string {
	switch {
	case r.Protection != nil:
		if r.Protection.State == "active" {
			return "Protected / " + r.Protection.Profile
		}
		if r.Protection.State == "stopped" {
			return "Monitoring"
		}
		return "Protection " + r.Protection.State
	case r.Enforcement != nil:
		return r.Enforcement.State + " / " + r.Enforcement.Profile
	case r.Mode == "host-monitor" || r.Mode == "daemon-monitor":
		return "Monitoring"
	}
	return r.Mode
}

func (m *model) disconnect(msg string) {
	m.temporary.stop()
	m.temporary = temporaryPanel{}
	m.resetSession()
	m.live = false
	m.offline = msg
	m.pending = nil
	m.apps = nil
	m.tree.rows = nil
	m.rules = ruleBook{}
	m.limits = limitView{}
	m.activity = nil
	m.meter = meter{}
	m.closeCard()
	m.details = false
	m.paneFocus, m.paneScroll = false, 0
	m.canDecide = false
}

func (m *model) update(r daemon.Response, now time.Time) {
	if m.generation != r.Generation {
		if m.generation != "" {
			m.note = "Daemon restarted · review the new queue"
		}
		m.resetSession()
		m.closeCard()
		m.meter = meter{}
		m.limits = limitView{}
		m.details = false
		m.selected = ""
		m.paneFocus, m.paneScroll = false, 0
		m.sent = make(map[string]bool)
		m.refused = nil
	}
	m.generation = r.Generation
	m.mode = protection(r)
	m.live = true
	m.updated = now
	before := m.decisionAccess()
	m.canDecide = !m.readOnly && !r.ReadOnly && r.Mode != "host-monitor" && r.Permissions != nil && r.Permissions.CanDecide
	m.readAccess(r, now)
	m.zoneRevision = ""
	if r.NetworkZones != nil {
		m.zoneRevision = r.NetworkZones.Revision
	}
	if m.card != nil && before != m.decisionAccess() {
		m.resetDecision()
		m.note = "Permissions or network changed · review again"
	}
	m.pending = nil
	for _, e := range r.Events {
		if e.State == "awaiting-decision" && e.ID != "" && now.Before(e.Deadline) {
			m.pending = append(m.pending, e)
		}
	}
	slices.SortFunc(m.pending, requestOrder)
	m.reconcileReview("Request changed or ended")
	for id := range m.sent {
		if !slices.ContainsFunc(m.pending, func(e daemon.Event) bool { return e.ID == id }) {
			delete(m.sent, id)
		}
	}
	for id := range m.refused {
		if !slices.ContainsFunc(m.pending, func(e daemon.Event) bool { return e.ID == id }) {
			delete(m.refused, id)
		}
	}
	if !slices.Contains(r.Capabilities, accounting.Capability) {
		m.meter = meter{label: "Traffic unavailable"}
	} else if m.meter.label == "" {
		m.meter.label = "Sampling traffic"
	}
	m.activity = r.Activity
	m.rules = savedRules(r)
	m.limits.configure(r, now)
	m.updateApps()
}

func (m *model) updateApps() {
	m.sourceApps = m.meter.apps(m.activity)
	var open map[string]bool
	for i := range m.sourceApps {
		row := &m.sourceApps[i]
		m.rules.describe(row)
		if m.tree.openApps[row.id] {
			if open == nil {
				open = make(map[string]bool)
			}
			open[row.id] = true
		}
	}
	m.tree.openApps = open
	m.filterApps()
}

func (m *model) checkSelection() {
	if m.selected != "" && m.rowIndex() < 0 {
		m.selected = ""
		m.column = 0
		m.paneScroll = 0
		if m.details || m.paneFocus {
			m.note = "Application left the activity list"
			m.details = false
			m.paneFocus = false
		}
	}
}

func (m *model) expire(now time.Time) {
	if m.live && now.Sub(m.updated) > 4*time.Second {
		m.disconnect("Daemon is slow to respond · retrying")
	}
	n := len(m.pending)
	m.pending = slices.DeleteFunc(m.pending, func(e daemon.Event) bool { return !now.Before(e.Deadline) })
	if len(m.pending) != n {
		m.filterApps()
	}
	m.reconcileReview("Request expired")
	if p := m.review.preview; p != nil && !now.Before(p.ExpiresAt) {
		m.review.invalidate()
		m.choice = 0
		m.note = "Preview expired · select an action and preview again"
	}
	m.validateEdit(now)
}

func subject(e daemon.Event) (identity.Application, uint32, bool) {
	if w := e.Attribution.ReportedWine; w != nil {
		return w.Application, w.UID, true
	}
	if e.Attribution.Status == "unidentified" || e.Attribution.Status == "multiple-candidates" {
		return identity.Application{}, 0, false
	}
	if p := e.Attribution.Principal(); p != nil {
		return *e.Attribution.Application, p.UID, true
	}
	return identity.Application{}, 0, false
}

func sameSubject(a, b daemon.Event) bool {
	x, u, ok := subject(a)
	y, v, known := subject(b)
	return ok == known && u == v && sameApplication(x, y) && x.Name == y.Name && x.Runtime == y.Runtime &&
		a.Attribution.Fingerprint == b.Attribution.Fingerprint &&
		(a.Attribution.ReportedWine == nil) == (b.Attribution.ReportedWine == nil)
}

// The row index is never an action target. Keep the reviewed ID, tuple, identity,
// expiry and scope fixed through reorders, replacement and the final keypress.
func (m *model) stillPending(card daemon.Event) bool {
	found := false
	for _, e := range m.pending {
		if e.ID != card.ID {
			continue
		}
		if found || card.Flow != e.Flow || !card.Deadline.Equal(e.Deadline) || !card.FirstSeen.Equal(e.FirstSeen) || !sameSubject(card, e) ||
			card.Reason != e.Reason || card.Rule != e.Rule || !reflect.DeepEqual(card.AskRule, e.AskRule) ||
			!slices.Equal(card.Conflicts, e.Conflicts) || !reflect.DeepEqual(card.RememberedFilter, e.RememberedFilter) ||
			!reflect.DeepEqual(card.Revalidation, e.Revalidation) || !reflect.DeepEqual(card.DecisionEffects, e.DecisionEffects) ||
			card.Attribution.Status != e.Attribution.Status || card.Attribution.Reason != e.Attribution.Reason ||
			card.Attribution.ReasonCode != e.Attribution.ReasonCode || !sameOwners(card, e) ||
			card.Permission != e.Permission || (card.LocalPeer == nil) != (e.LocalPeer == nil) ||
			!maps.Equal(card.ScopePreviews, e.ScopePreviews) || !reflect.DeepEqual(card.Attribution.ReportedWine, e.Attribution.ReportedWine) {
			return false
		}
		found = true
	}
	return found
}

func allowOnce(e daemon.Event) bool {
	return e.Attribution.ReportedWine == nil || !e.Attribution.ReportedWine.ExistingConsentOnly
}

func sameOwners(a, b daemon.Event) bool {
	return a.Attribution.VisibilityComplete == b.Attribution.VisibilityComplete &&
		slices.EqualFunc(a.Attribution.Owners, b.Attribution.Owners, func(x, y identity.Process) bool {
			return x.PID == y.PID && x.Start == y.Start && x.UID == y.UID && x.BootID == y.BootID &&
				x.NetNS == y.NetNS && x.PIDNS == y.PIDNS && x.MountNS == y.MountNS && x.ExecutableRevision == y.ExecutableRevision
		})
}

func (m *model) closeCard() {
	m.card = nil
	m.resetDecision()
}

func requestOrder(a, b daemon.Event) int {
	if n := a.Deadline.Compare(b.Deadline); n != 0 {
		return n
	}
	return strings.Compare(a.ID, b.ID)
}

// Several earlier items may have expired or settled in the same snapshot.
func (m *model) openSuccessor(after daemon.Event) {
	i := slices.IndexFunc(m.pending, func(e daemon.Event) bool { return requestOrder(e, after) > 0 })
	m.openCard(max(0, i))
}

// Keep a live request pinned by identity, not by its queue position. Never
// carry a choice, a scroll acknowledgement or a preview token to a successor.
func (m *model) reconcileReview(reason string) {
	if m.card == nil {
		return
	}
	if m.stillPending(*m.card) {
		m.checkReviewQueue()
		return
	}
	replaced := m.cardIndex() >= 0
	previous := *m.card
	m.closeCard()
	if !replaced && len(m.pending) != 0 {
		m.openSuccessor(previous)
	}
	if m.sending == nil {
		m.note = reason + " · no decision sent"
	}
}

func (m *model) openCard(i int) {
	if len(m.pending) == 0 {
		m.note = "No pending requests"
		return
	}
	v := m.pending[(i+len(m.pending))%len(m.pending)]
	v.ScopePreviews = maps.Clone(v.ScopePreviews)
	if v.DecisionEffects != nil {
		effects := *v.DecisionEffects
		v.DecisionEffects = &effects
	}
	v.Conflicts = slices.Clone(v.Conflicts)
	if v.RememberedFilter != nil {
		f := *v.RememberedFilter
		v.RememberedFilter = &f
	}
	v.Attribution.Owners = slices.Clone(v.Attribution.Owners)
	if a := v.Attribution.Application; a != nil {
		app := *a
		v.Attribution.Application = &app
	}
	if r := v.Attribution.ReportedWine; r != nil {
		report := *r
		v.Attribution.ReportedWine = &report
	}
	if r := v.AskRule; r != nil {
		ref := *r
		v.AskRule = &ref
	}
	if m.card == nil && m.tab == activityTab && m.selected == "" {
		if row := m.currentRow(); row != nil {
			m.selected = row.id
		}
	}
	m.card = &v
	m.resetDecision()
	m.details = false
	m.note = ""
}

func (m *model) cardIndex() int {
	if m.card == nil {
		return -1
	}
	return slices.IndexFunc(m.pending, func(e daemon.Event) bool { return e.ID == m.card.ID })
}

func (m *model) restriction() string {
	return m.restrictionFor(m.choice)
}

func (m *model) restrictionFor(choice int) string {
	if m.readOnly || !m.canDecide {
		return "Read-only · decisions unavailable"
	}
	e := *m.card
	if m.sent[e.ID] {
		return "Already submitted · no retry sent"
	}
	if failure := m.reviewFailure(e); failure != "" {
		return failure
	}
	app, _, ok := subject(e)
	if !ok || app.Key == "" {
		return "Unidentified · no application decision available"
	}
	if app.Executable == "" || (app.Kind == "wine" && app.Prefix == "") ||
		(e.Attribution.ReportedWine != nil && e.Permission == "") ||
		e.ScopePreviews["once"] == "" || !e.Flow.Local.IsValid() || !e.Flow.Remote.IsValid() ||
		(e.Flow.Direction != "incoming" && e.Flow.Direction != "outgoing") ||
		(e.Flow.Protocol != "tcp" && e.Flow.Protocol != "udp") || !m.stillPending(e) {
		return "Incomplete request · review in the desktop"
	}
	if !allowOnce(e) && choice == 1 {
		return "Wine needs a wider permission · use the desktop"
	}
	if m.review.remember && !m.rememberAvailable() {
		return "Remember unavailable · no decision sent"
	}
	return ""
}

func (m *model) submit(now time.Time) *submission {
	card := m.card
	m.expire(now)
	if m.card == nil || m.card != card || m.choice == 0 || m.sending != nil || !m.live || m.generation == "" || m.restriction() != "" {
		return nil
	}
	q := m.decisionRequest()
	tx := &submission{event: *m.card, request: q}
	if m.review.remember {
		if m.review.waiting != nil {
			return nil
		}
		if m.review.preview == nil {
			tx.request.Operation = "decision-preview"
			tx.request.ReviewImpact = m.has(daemon.DecisionImpactCapability)
			m.review.waiting = tx
			m.review.related = m.relatedRequests()
			m.note = "Requesting scope preview…"
			return tx
		}
		if !m.validPreview(q, m.review.preview, now) {
			m.review.invalidate()
			m.note = "Scope changed · preview again"
			return nil
		}
		tx.request.PreviewToken = m.review.preview.Token
		tx.rule = &m.review.preview.Rule
	}
	m.sending = tx
	m.sent[q.ID] = true
	m.resetDecision()
	m.note = "Sending decision…"
	return m.sending
}

// A successful submission is a policy acknowledgement only. Never replay a
// write after a disconnect, ambiguous response or daemon generation change.
func (m *model) finish(r daemon.Response, err error) {
	s := m.sending
	if s == nil {
		return
	}
	m.sending = nil
	m.note = "Result unknown · no retry sent"
	follow := m.card != nil && m.card.ID == s.request.ID && m.generation == s.request.Generation
	// This specific refusal happens before any write. Only a fresh preview
	// and another explicit confirmation can submit the saved scope again.
	if r.Version == 1 && r.Generation == s.request.Generation && m.generation == r.Generation &&
		!r.Stopping && !r.ReadOnly && !r.Replayed && r.ErrorCode == "impact_changed" && r.Error != "" &&
		r.Decision == nil && r.SavedRule == nil && s.rule != nil && m.stillPending(s.event) {
		delete(m.sent, s.request.ID)
		if follow {
			m.resetDecision()
			if q := s.request; m.rememberAvailable() && q.Remember != nil && q.ZoneRevision == m.zoneRevision &&
				m.has(daemon.DecisionRememberFieldsCapability) && slices.Contains(m.durations(), q.DurationSeconds) &&
				(!q.Remember.Process || m.processOption()) {
				m.review = requestReview{remember: true, fields: *q.Remember, duration: q.DurationSeconds, zone: q.NetworkZone}
			}
		}
		m.note = "Matching requests changed · no rule saved · preview again"
		return
	}
	if follow {
		m.closeCard()
	}
	// A snapshot publication error can follow a committed decision. It does
	// not prove refusal, even if the request has disappeared from the list.
	if r.Version != 1 || r.Generation != s.request.Generation || m.generation != s.request.Generation || r.Stopping ||
		r.ErrorCode == "snapshot_unavailable" || r.ErrorCode == "receipt_pending" {
		return
	}
	if r.Error != "" {
		if r.Decision == nil {
			m.note = "Not decided · " + r.Error
		}
		return
	}
	if err != nil || r.ErrorCode != "" || r.Decision == nil || r.ReadOnly {
		return
	}
	e := r.Decision
	want, label := "blocked", "Blocked once"
	if s.request.Action == "allow" {
		want, label = "allowed", "Allowed once"
	}
	ruleID := "once:" + s.request.ID
	if s.rule != nil {
		if r.SavedRule == nil || !sameRule(*s.rule, *r.SavedRule) {
			return
		}
		ruleID = s.rule.ID
		label = strings.TrimSuffix(label, " once") + " · remembered"
	}
	if e.ID != s.request.ID || e.State != want || e.Rule != ruleID || e.Flow != s.event.Flow || !sameSubject(*e, s.event) {
		return
	}
	app, _, _ := subject(s.event)
	settled := map[string]bool{s.request.ID: true}
	for _, v := range r.Settled {
		if v.State == "allowed" || v.State == "blocked" || v.State == "expired" {
			settled[v.ID] = true
		}
	}
	m.pending = slices.DeleteFunc(m.pending, func(v daemon.Event) bool { return settled[v.ID] })
	m.filterApps()
	m.checkReviewQueue()
	if m.card != nil && settled[m.card.ID] {
		follow = true
		m.closeCard()
	}
	if follow && len(m.pending) > 0 && m.live {
		m.openSuccessor(s.event)
	}
	m.note = fmt.Sprintf("Last #%s · %s · %s · %s", clip(e.ID, 9), label, app.Name, s.event.Flow.Remote)
	if len(settled) > 1 {
		m.note += fmt.Sprintf(" · %d other requests settled", len(settled)-1)
	}
}
