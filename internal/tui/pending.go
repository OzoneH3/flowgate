package tui

import (
	"maps"
	"slices"
	"strings"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

// One draft belongs to one open card. It never uses the application editor,
// the highlighted Activity row or a group of similar requests as authority.
type requestReview struct {
	remember                 bool
	duration                 int64 // seconds, zero for persistent
	zone                     string
	fields                   daemon.RememberFields
	waiting                  *submission
	preview                  *daemon.DecisionPreview
	related                  map[string]reviewMember
	offset, page, last, seen int
	width                    int
}

func (r *requestReview) invalidate() {
	r.waiting, r.preview, r.related = nil, nil, nil
	r.offset, r.seen = 0, 0
}

func (m *model) resetDecision() {
	m.choice = 0
	m.review = requestReview{}
}

type decisionAccess struct {
	role, revision                                 string
	decide, manage, zones, fields, process, impact bool
}

func (m *model) decisionAccess() decisionAccess {
	return decisionAccess{m.role, m.zoneRevision, m.canDecide, m.canRules,
		m.has(daemon.DecisionZoneCapability), m.has(daemon.DecisionRememberFieldsCapability), m.has(daemon.ProcessRuleCapability), m.has(daemon.DecisionImpactCapability)}
}

// This is an invalidation guard, never a local estimate of the daemon's
// matching count. Include new revisions of the same application, as saved
// rules may follow verified updates. Ordering is immaterial.
type reviewMember struct {
	flow                  identity.Flow
	first, deadline       time.Time
	fingerprint, revision string
}

func (m *model) relatedRequests() map[string]reviewMember {
	current, owner, _ := subject(*m.card)
	target, keep := m.card.Flow, m.review.fields
	out := make(map[string]reviewMember)
	for _, e := range m.pending {
		a, uid, ok := subject(e)
		f := e.Flow
		if !ok || uid != owner || f.Direction != target.Direction {
			continue
		}
		// A process Block can also affect an indeterminate reported owner.
		if a.Key != current.Key && !(keep.Process && m.choice == 2 && e.Attribution.ReportedWine != nil) {
			continue
		}
		if keep.Protocol && f.Protocol != target.Protocol || keep.Address && f.Remote.Addr() != target.Remote.Addr() {
			continue
		}
		if keep.Port && (f.Direction == "incoming" && f.Local.Port() != target.Local.Port() ||
			f.Direction == "outgoing" && f.Remote.Port() != target.Remote.Port()) {
			continue
		}
		out[e.ID] = reviewMember{f, e.FirstSeen, e.Deadline, e.Attribution.Fingerprint, a.Revision}
	}
	return out
}

func (m *model) checkReviewQueue() {
	if m.review.related != nil && !maps.Equal(m.review.related, m.relatedRequests()) {
		m.selectDecision(0)
		m.note = "Pending requests changed · choose an action and preview again"
	}
}

// Return the earliest matching request for presentation only. In particular
// never join applications by a display name, parent process or runtime.
func (m *model) pendingFor(row *appRow) int {
	first, _ := m.pendingCount(row)
	return first
}

// The same ordered, live queue supplies the badge, its click target and the
// global counter. Socket totals and activity samples are independent of it.
func (m *model) pendingCount(row *appRow) (first, count int) {
	first = -1
	if row == nil || row.kind == computerGroup && m.expanded(computerGroup) {
		return
	}
	for i := range m.pending {
		if pendingMatches(row, m.pending[i]) {
			if first < 0 {
				first = i
			}
			count++
		}
	}
	return
}

func pendingApplication(e daemon.Event) (identity.Application, uint32, bool) {
	app, uid, ok := subject(e)
	return app, uid, ok && e.Attribution.ReportedWine == nil && app.Key != "" && app.Revision != "" &&
		app.Executable != "" && (app.Kind != "wine" || app.Prefix != "")
}

func pendingMatches(row *appRow, e daemon.Event) bool {
	app, uid, known := pendingApplication(e)
	switch row.kind {
	case unidentifiedGroup:
		return !known
	case computerGroup:
		return known
	case applicationRow, protocolRow, pendingRow:
		return known && uid == row.uid && sameApplication(row.app, app) &&
			(row.kind != protocolRow || strings.EqualFold(row.proto, e.Flow.Protocol))
	}
	return false
}

func (m *model) processOption() bool {
	a := m.card.Attribution
	if !m.has(daemon.DecisionRememberFieldsCapability) || !m.has(daemon.ProcessRuleCapability) ||
		a.Table != nil || !a.VisibilityComplete || len(a.Owners) != 1 {
		return false
	}
	_, err := identity.BindInstance(m.generation, a.Owners[0])
	return err == nil
}

func (m *model) rememberAvailable() bool {
	e := m.card
	if e == nil || m.readOnly || !m.canDecide || m.sent[e.ID] || m.reviewFailure(*e) != "" ||
		(!m.has(daemon.DecisionZoneCapability) && !m.has(daemon.DecisionRememberFieldsCapability)) ||
		m.zoneRevision == "" || e.RememberedFilter == nil ||
		e.Attribution.ReportedWine != nil || e.Attribution.Principal() == nil ||
		e.Attribution.Application.Revision == "" || e.ScopePreviews["once"] == "" ||
		e.ScopePreviews["process-remember"] != "" && !m.processOption() {
		return false
	}
	if app, _, ok := subject(*e); !ok || app.Key == "" || app.Executable == "" {
		return false
	}
	if *e.RememberedFilter != policy.Remembered(e.Flow, e.Attribution) || slices.ContainsFunc(e.Attribution.Owners, func(p identity.Process) bool { return p.UID != e.RememberedFilter.UID }) {
		return false
	}
	return e.ScopePreviews["application"] != "" || e.ScopePreviews["persistent"] != "" && m.canRules
}

// A persistent rule is a separate choice. Never change a failed temporary
// decision into a persistent one, an application permission or a one-off.
func (m *model) durations() []int64 {
	var options []int64
	if m.card.ScopePreviews["application"] != "" {
		options = []int64{3600}
		if m.has(daemon.DecisionRememberFieldsCapability) {
			options = append(options, 21600, 43200, 60, 300, 600, 1800)
		}
	}
	if m.canRules && m.card.ScopePreviews["persistent"] != "" {
		options = append(options, 0)
	}
	return options
}

func (m *model) currentZone() string {
	n := m.card.Flow.NetworkScope
	if m.has(daemon.DecisionZoneCapability) && n.State == "known" && n.Revision == m.zoneRevision && (n.Zone == "local" || n.Zone == "internet") {
		return n.Zone
	}
	return "any"
}

func (m *model) changeScope(key string) {
	r := &m.review
	if !m.rememberAvailable() {
		m.resetDecision()
		m.note = "Remember unavailable for this request"
		return
	}
	if key == "m" {
		r.remember = !r.remember
		if r.remember {
			r.duration, r.zone = m.durations()[0], m.currentZone()
			r.fields = daemon.RememberFields{Address: true, Port: true, Protocol: true}
			if m.card.ScopePreviews["process-remember"] != "" {
				r.fields.Process, r.zone = true, "any"
			}
		}
	} else if r.remember {
		if key != "z" && key != "d" && !m.has(daemon.DecisionRememberFieldsCapability) {
			m.selectDecision(0)
			m.note = "This daemon supports fixed peer, port and protocol only"
			return
		}
		switch key {
		case "d":
			opts := m.durations()
			r.duration = opts[(slices.Index(opts, r.duration)+1)%len(opts)]
		case "z":
			if r.fields.Process || m.currentZone() == "any" {
				return
			}
			if r.zone == "any" {
				r.zone = m.currentZone()
			} else {
				r.zone = "any"
			}
		case "a":
			r.fields.Address = !r.fields.Address
		case "o":
			r.fields.Port = !r.fields.Port
		case "t":
			r.fields.Protocol = !r.fields.Protocol
		case "i":
			if !m.processOption() || m.card.ScopePreviews["process-remember"] != "" {
				return
			}
			if r.zone != "any" {
				m.selectDecision(0)
				m.note = "Process scope requires all networks · use z to choose explicitly"
				return
			}
			r.fields.Process = !r.fields.Process
		default:
			return
		}
	} else {
		return
	}
	m.note = ""
	r.invalidate()
}

func (m *model) decisionRequest() daemon.Request {
	q := daemon.Request{Version: 1, Operation: "decide", ID: m.card.ID, Generation: m.generation, Action: "block", Scope: "once"}
	if m.choice == 1 {
		q.Action = "allow"
	}
	if r := &m.review; r.remember {
		q.Scope = "application"
		if r.duration == 0 {
			q.Scope = "persistent"
		}
		if m.has(daemon.DecisionRememberFieldsCapability) {
			fields := r.fields
			q.Remember, q.DurationSeconds = &fields, r.duration
		}
		q.ZoneRevision, q.NetworkZone = m.zoneRevision, r.zone
	}
	return q
}

// Check the rule that would actually be saved as well as the echoed choices.
// The daemon remains responsible for authorization and final revalidation.
func (m *model) validPreview(q daemon.Request, p *daemon.DecisionPreview, now time.Time) bool {
	e := m.card
	if !m.rememberAvailable() || !m.stillPending(*e) || p == nil || p.Token == "" ||
		!now.Before(p.ExpiresAt) || p.ExpiresAt.After(e.Deadline) || p.Generation != m.generation ||
		p.EventID != e.ID || p.Action != q.Action || p.Scope != q.Scope || p.NetworkZone != q.NetworkZone ||
		p.ZoneRevision != m.zoneRevision || p.ConnectionNetwork != e.Flow.NetworkScope ||
		strings.TrimSpace(p.ScopePreview) == "" || p.MatchingPending < 0 || p.MatchingPending > len(m.pending) ||
		m.has(daemon.DecisionImpactCapability) && p.MatchingPending == 0 {
		return false
	}
	// Legacy scoped previews omit the editable options. They must still
	// describe the exact peer, service and protocol, with a one-hour timer.
	keep := daemon.RememberFields{Address: true, Port: true, Protocol: true}
	if q.Remember != nil {
		if p.DurationSeconds != q.DurationSeconds || p.Remember != *q.Remember || strings.TrimSpace(p.Summary) == "" {
			return false
		}
		keep = *q.Remember
	} else if p.DurationSeconds != 0 && p.DurationSeconds != m.review.duration {
		return false
	}
	r := p.Rule
	if r.ID == "" || r.Version == 0 || r.Disabled || r.Action != q.Action || r.NetworkEndpoint ||
		r.ShareWithRoot || r.RootApplication != "" || r.Preset != nil || r.Executable != e.Attribution.Application.KeyPath() ||
		(q.Scope == "persistent") != r.Expires.IsZero() || !r.Expires.IsZero() && !now.Before(r.Expires) {
		return false
	}
	if q.Scope == "application" {
		lifetime := time.Duration(m.review.duration) * time.Second
		if r.Expires.After(now.Add(lifetime+5*time.Second)) || p.Replaces == nil && !r.Expires.Equal(r.Created.Add(lifetime)) {
			return false
		}
	}
	if ref := p.Replaces; ref == nil && r.Version != 1 || ref != nil && (ref.ID != r.ID || ref.Version+1 != r.Version) {
		return false
	}
	f := *e.RememberedFilter
	if !keep.Address {
		f.RemoteAddress = "*"
	}
	if !keep.Port {
		f.RemotePort, f.LocalPort = 0, 0
	}
	if !keep.Protocol {
		f.Protocol = "*"
	}
	if keep.Process {
		inst := r.Filter.Process
		if !m.processOption() || inst.Session != m.generation || inst.ID == "" ||
			!inst.Matches(e.Attribution.Owners[0]) || q.NetworkZone != "any" {
			return false
		}
		f.Process = inst
	}
	if q.NetworkZone != "any" {
		if q.NetworkZone != m.currentZone() {
			return false
		}
		f.NetworkZone = q.NetworkZone
		if r.Filter.ZoneModel == identity.AutomaticZoneModel {
			f.ZoneModel = r.Filter.ZoneModel
		}
	}
	return r.Filter == f
}

func (m *model) acceptDecisionPreview(v result, now time.Time) {
	m.expire(now)
	q, r := v.query, v.reply
	if m.live && r.Version == 1 && q.Generation == m.generation && r.Generation == m.generation && terminalRefusal(r.ErrorCode) &&
		slices.ContainsFunc(m.pending, func(e daemon.Event) bool { return e.ID == q.ID }) {
		if m.refused == nil {
			m.refused = make(map[string]string)
		}
		m.refused[q.ID] = "Request no longer actionable · " + r.ErrorCode
		if m.card != nil && m.card.ID == q.ID {
			m.resetDecision()
			m.note = m.refused[q.ID]
		}
		return
	}
	// The draft pointer is local to this one API call. An old answer cannot
	// arm a later, even identically configured, review of the same event.
	if v.draft == nil || m.review.waiting != v.draft || m.card == nil {
		return
	}
	m.review.invalidate()
	m.note = "Could not verify the preview · no decision sent"
	if !m.live || r.ReadOnly || r.Stopping || r.Version != 1 || r.Generation != m.generation ||
		q.Generation != m.generation || q.ID != m.card.ID || r.Replayed {
		return
	}
	if r.Error != "" {
		m.note = "Preview refused · " + r.Error
		return
	}
	if v.err == nil && r.ErrorCode == "" && m.validPreview(m.decisionRequest(), r.DecisionPreview, now) {
		m.review.preview = r.DecisionPreview
		m.review.related = m.relatedRequests()
		m.note = ""
	}
}

func terminalRefusal(code string) bool {
	switch code {
	case "identity_changed", "stale_decision", "connection_ended", "process_exited", "request_ended":
		return true
	}
	return false
}

func (m *model) reviewFailure(e daemon.Event) string {
	if r := e.Revalidation; r != nil && terminalRefusal(r.Code) {
		return "Request no longer actionable · " + r.Code
	}
	return m.refused[e.ID]
}

func (m *model) reviewKey(key string, now time.Time, canConfirm bool) *submission {
	r := &m.review
	if key == "t" && !r.remember || key == "g" || key == "[" || key == "]" {
		if m.tab == activityTab {
			m.navKey(key, now)
		}
		return nil
	}
	switch key {
	case "esc":
		m.closeCard()
	case "p":
		m.openCard(0)
	case "3":
		m.cursor[pendingTab] = m.card.ID
		m.closeCard()
		m.switchTo(pendingTab)
	case "tab", "backtab":
		delta := 1
		if key == "backtab" {
			delta = -1
		}
		m.openCard(m.cardIndex() + delta)
	case "left", "up", "right", "down":
		delta := 1
		if key == "left" || key == "up" {
			delta = 2
		}
		m.selectDecision((m.choice + delta) % 3)
	case "m", "d", "z", "a", "o", "t", "i":
		m.changeScope(key)
	case "pgup", "pgdn", "home", "end":
		switch key {
		case "home":
			r.offset = 0
		case "end":
			r.offset = min(r.last, r.seen)
		case "pgup":
			r.offset = max(0, r.offset-r.page)
		case "pgdn":
			r.offset = min(r.last, r.offset+r.page)
		}
	case "enter":
		if m.choice == 0 {
			if i := m.cardIndex(); i >= 0 && len(m.pending) > 1 {
				m.openCard(i + 1)
			} else {
				m.closeCard()
			}
		} else if canConfirm {
			return m.submit(now)
		}
	}
	return nil
}

func (m *model) selectDecision(choice int) {
	if m.choice != choice {
		m.choice = choice
		m.review.invalidate()
		m.note = ""
	}
}
