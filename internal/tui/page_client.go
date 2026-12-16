package tui

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/decisionlog"
	"flowgate/internal/policy"
)

// Material from the most recent list. Authority stays with the daemon.
type access struct {
	inventory          []policy.Rule
	caps               []string
	role               string
	canRules, canShape bool
	canViewLinks       bool
}

func (m *model) has(cap string) bool { return slices.Contains(m.caps, cap) }

func (m *model) readAccess(r daemon.Response, now time.Time) {
	a := access{inventory: r.Rules, caps: r.Capabilities}
	if p := r.Permissions; p != nil {
		a.role = p.Role
		a.canViewLinks = p.CanViewMeasurements && p.ObservationScope == "machine" && p.Role == "administrator"
		writable := !r.ReadOnly && !m.readOnly && r.Mode != "host-monitor"
		a.canRules = writable && p.CanManageRules
		a.canShape = writable && p.Role == "administrator"
	}
	if a.role != m.role || m.has(daemon.DecisionLogCapability) != slices.Contains(a.caps, daemon.DecisionLogCapability) ||
		m.has(accounting.HistoryCapability) != slices.Contains(a.caps, accounting.HistoryCapability) {
		m.pages = pages{since: now}
	}
	m.access = a
}

type pages struct {
	since               time.Time
	log                 *decisionlog.Page
	before              []string
	logID               string
	window              int
	udp                 bool
	history             *accounting.HistorySnapshot
	pageStatus, pageErr string
	nextPage            time.Time
}

var ranges = [...]string{"Live", "1h", "24h", "7d", "30d"}

func (m *model) resetSession() {
	if m.sending != nil {
		m.note = "Result unknown · no retry sent"
		m.sending = nil
	}
	m.pages = pages{}
	m.links = linkView{}
	m.access = access{}
	m.sourceApps = nil
	m.tree.openApps = nil
	m.cursor = [tabCount]string{}
	m.column = 0
	m.searching = false
	if m.editor != nil {
		if m.editor.stage == writing {
			m.note = unknownEdit
		} else {
			m.note = "Session changed · edit cancelled"
		}
		m.editor = nil
	}
}

func (m *model) pageRequest() daemon.Request {
	q := daemon.Request{Version: 1, Generation: m.generation}
	switch {
	case m.tab == logTab && m.has(daemon.DecisionLogCapability):
		q.Operation = "decision-log"
		if n := len(m.before); n > 0 {
			q.DecisionQuery, _ = json.Marshal(map[string]string{"before": m.before[n-1], "log_id": m.logID})
		}
	case m.tab == statsTab && m.window > 0 && m.has(accounting.HistoryCapability):
		src := accounting.TCP
		if m.udp {
			src = accounting.UDP
		}
		q.Operation = "usage-history"
		q.HistoryQuery = &accounting.HistoryQuery{Source: src, Range: ranges[m.window]}
	}
	return q
}

// Supplementary reads never hold up list updates or a permission. Responses
// for a different tab, page, time range or daemon generation are discarded.
func (c *client) syncPage(m *model, now time.Time) {
	if !m.live || c.readingPage || m.tab != logTab && m.tab != statsTab || now.Before(m.nextPage) {
		return
	}
	q := m.pageRequest()
	if q.Operation == "" {
		return
	}
	c.readingPage = true
	m.nextPage = now.Add(4 * time.Second)
	c.send(q)
}

func (m *model) acceptPage(v result) {
	q := m.pageRequest()
	if !m.live || v.started.Before(m.pages.since) || v.query.Generation != m.generation || q.Operation != v.query.Operation ||
		!bytes.Equal(q.DecisionQuery, v.query.DecisionQuery) || q.HistoryQuery != nil && (v.query.HistoryQuery == nil || *q.HistoryQuery != *v.query.HistoryQuery) {
		m.nextPage = time.Time{}
		return
	}
	r := v.reply
	m.pageErr = ""
	if v.err == nil && r.Generation == m.generation && r.Version == 1 && !r.Stopping && r.ErrorCode == "" && r.Error == "" {
		if q.Operation == "decision-log" && r.DecisionLog != nil && (len(m.before) == 0 || r.DecisionLog.Health.LogID == m.logID) {
			m.log = r.DecisionLog
			m.logID = m.log.Health.LogID
			return
		}
		if q.HistoryQuery != nil && r.UsageHistory != nil && r.UsageHistory.Source == q.HistoryQuery.Source && r.UsageHistory.Version == 1 {
			m.history = r.UsageHistory
			return
		}
	}
	if q.Operation == "decision-log" {
		m.log = nil
	} else {
		m.history = nil
	}
	m.pageErr = "Data unavailable · r refresh"
	if r.Generation == m.generation && r.Error != "" {
		m.pageErr = r.Error
	}
}
