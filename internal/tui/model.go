// Package tui provides an optional terminal client for the existing FlowGate API.
package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
)

type model struct {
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
	sending                   *submission
	sent                      map[string]bool
	note                      string
}

type submission struct {
	event   daemon.Event
	request daemon.Request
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
	}
	m.generation = r.Generation
	m.mode = protection(r)
	m.live = true
	m.updated = now
	canDecide := !m.readOnly && !r.ReadOnly && r.Permissions != nil && r.Permissions.CanDecide
	if canDecide != m.canDecide {
		m.choice = 0
	}
	m.canDecide = canDecide
	m.pending = nil
	for _, e := range r.Events {
		if e.State == "awaiting-decision" && e.ID != "" && now.Before(e.Deadline) {
			m.pending = append(m.pending, e)
		}
	}
	slices.SortFunc(m.pending, func(a, b daemon.Event) int {
		if n := a.Deadline.Compare(b.Deadline); n != 0 {
			return n
		}
		return strings.Compare(a.ID, b.ID)
	})
	if m.card != nil && !m.stillPending(*m.card) {
		m.closeCard()
		m.note = "Request changed or ended · no decision sent"
	}
	for id := range m.sent {
		if !slices.ContainsFunc(m.pending, func(e daemon.Event) bool { return e.ID == id }) {
			delete(m.sent, id)
		}
	}
	if !slices.Contains(r.Capabilities, accounting.Capability) {
		m.meter = meter{label: "Traffic unavailable"}
	} else if m.meter.label == "" {
		m.meter.label = "Sampling traffic"
	}
	m.activity = r.Activity
	m.readAccess(r, now)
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
	m.pending = slices.DeleteFunc(m.pending, func(e daemon.Event) bool { return !now.Before(e.Deadline) })
	if m.card != nil && !now.Before(m.card.Deadline) {
		m.closeCard()
		m.note = "Request expired · no decision sent"
	}
	m.validateEdit(now)
}

func subject(e daemon.Event) (identity.Application, uint32, bool) {
	if w := e.Attribution.ReportedWine; w != nil {
		return w.Application, w.UID, true
	}
	if p := e.Attribution.Principal(); p != nil {
		return *e.Attribution.Application, p.UID, true
	}
	return identity.Application{}, 0, false
}

func sameSubject(a, b daemon.Event) bool {
	x, u, ok := subject(a)
	y, v, known := subject(b)
	return ok == known && u == v && x.Key == y.Key && x.Revision == y.Revision && x.Kind == y.Kind &&
		x.Prefix == y.Prefix && x.Executable == y.Executable && x.Name == y.Name &&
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
		if found || card.Flow != e.Flow || !card.Deadline.Equal(e.Deadline) || !sameSubject(card, e) ||
			card.Permission != e.Permission || (card.LocalPeer == nil) != (e.LocalPeer == nil) ||
			card.ScopePreviews["once"] != e.ScopePreviews["once"] || allowOnce(card) != allowOnce(e) {
			return false
		}
		found = true
	}
	return found
}

func allowOnce(e daemon.Event) bool {
	return e.Attribution.ReportedWine == nil || !e.Attribution.ReportedWine.ExistingConsentOnly
}

func (m *model) closeCard() { m.card = nil; m.choice = 0 }

func (m *model) openCard(i int) {
	if len(m.pending) == 0 {
		m.note = "No pending requests"
		return
	}
	v := m.pending[(i+len(m.pending))%len(m.pending)]
	m.card = &v
	m.choice = 0
	m.details = false
}

func (m *model) cardIndex() int {
	return slices.IndexFunc(m.pending, func(e daemon.Event) bool { return e.ID == m.card.ID })
}

func (m *model) restriction() string {
	if !m.canDecide {
		return "Read-only · decisions unavailable"
	}
	e := *m.card
	if m.sent[e.ID] {
		return "Already submitted · no retry sent"
	}
	app, _, ok := subject(e)
	if !ok || app.Key == "" || app.Executable == "" || (app.Kind == "wine" && app.Prefix == "") ||
		(e.Attribution.ReportedWine != nil && e.Permission == "") ||
		e.ScopePreviews["once"] == "" || !e.Flow.Local.IsValid() || !e.Flow.Remote.IsValid() ||
		(e.Flow.Direction != "incoming" && e.Flow.Direction != "outgoing") ||
		(e.Flow.Protocol != "tcp" && e.Flow.Protocol != "udp") || !m.stillPending(e) {
		return "Incomplete request · review in the desktop"
	}
	if !allowOnce(e) && m.choice == 1 {
		return "Wine needs a wider permission · use the desktop"
	}
	return ""
}

func (m *model) submit(now time.Time) *submission {
	m.expire(now)
	if m.card == nil || m.choice == 0 || m.sending != nil || !m.live || m.generation == "" || m.restriction() != "" {
		return nil
	}
	action := "block"
	if m.choice == 1 {
		action = "allow"
	}
	q := daemon.Request{Version: 1, Operation: "decide", ID: m.card.ID, Generation: m.generation, Scope: "once", Action: action}
	m.sending = &submission{event: *m.card, request: q}
	m.sent[q.ID] = true
	m.closeCard()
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
	// A snapshot publication error can follow a committed decision. It does
	// not prove refusal, even if the request has disappeared from the list.
	if r.Version != 1 || r.Generation != s.request.Generation || m.generation != s.request.Generation ||
		r.ErrorCode == "snapshot_unavailable" {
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
	want, label := "blocked", "Denied once"
	if s.request.Action == "allow" {
		want, label = "allowed", "Allowed once"
	}
	if e.ID != s.request.ID || e.State != want || e.Rule != "once:"+s.request.ID || e.Flow != s.event.Flow || !sameSubject(*e, s.event) {
		return
	}
	app, _, _ := subject(s.event)
	m.note = fmt.Sprintf("Last #%s · %s · %s · %s", clip(e.ID, 9), label, app.Name, s.event.Flow.Remote)
	if m.generation == s.request.Generation {
		m.pending = slices.DeleteFunc(m.pending, func(v daemon.Event) bool { return v.ID == s.request.ID })
	}
}
