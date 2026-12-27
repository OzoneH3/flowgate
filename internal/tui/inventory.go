package tui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/decisionlog"
	"flowgate/internal/policy"
)

func inventoryName(r policy.Rule) string {
	switch {
	case r.NetworkEndpoint:
		return "Network endpoint"
	case r.Filter.AllPrograms:
		return "All programs"
	case r.Executable != "":
		return filepath.Base(r.Executable)
	case r.Filter.Application != "":
		return r.Filter.Application
	default:
		return r.ID
	}
}

func statusRef(r policy.Rule, now time.Time) daemon.PolicyRuleRef {
	return daemon.PolicyRuleRef{ID: r.ID, Scope: r.Filter, Action: r.Action, Expires: r.Expires, Disabled: r.Disabled,
		Expired: !r.Expires.IsZero() && !now.Before(r.Expires), FollowsUpdates: r.FollowsUpdates()}
}

func (m *model) rulePage() page {
	p := page{title: "Rules", empty: "No saved rules", headings: [3]string{"TARGET", "DIRECTION", "SAVED ACTION"},
		hint: "↑ ↓ select   Enter edit   Tab details   / find   Esc back", status: "Saved policy · Enter edits an application rule"}
	if m.rules.byKey == nil {
		p.empty = "Rule inventory unavailable"
		p.status = "No current snapshot"
		return p
	}
	if !m.canRules {
		p.status = "Read-only · Tab inspects the full scope"
	}
	for _, r := range m.inventory {
		ref := statusRef(r, m.rules.at)
		action, ink := ruleWord(&ref)
		if ref.Disabled || ref.Expired {
			action += " · " + r.Action
		}
		who := fmt.Sprintf("User %d", r.Filter.UID)
		if r.Filter.AllUIDs {
			who = "All users"
		}
		if r.ShareWithRoot {
			who += " + root"
		}
		if !r.Filter.Process.IsZero() {
			who += " · process"
		}
		if r.Preset != nil {
			who += " · preset"
		}
		p.items = append(p.items, item{r.ID, inventoryName(r), r.Filter.Direction, action, ink,
			[]string{who, r.Executable, r.Filter.WineReportedPrefix, r.Filter.Direction + " · " + action, ruleScope(ref),
				fmt.Sprintf("Rule priority %d · version %d", r.Priority, r.Version), "ID " + r.ID, r.Filter.Application, r.Filter.Revision}})
	}
	slices.SortFunc(p.items, func(a, b item) int {
		if d := strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)); d != 0 {
			return d
		}
		if d := strings.Compare(a.middle, b.middle); d != 0 {
			return d
		}
		return strings.Compare(a.id, b.id)
	})
	return p
}

func logItem(r decisionlog.Record) item {
	it := item{id: r.ID, name: "Unidentified", middle: r.Time.Local().Format("15:04:05"), value: r.Kind, ink: muted}
	it.lines = []string{r.Time.Local().Format("2006-01-02 15:04:05 MST"), r.Kind + " · #" + r.Sequence}
	if a := r.Application; a != nil {
		it.name = a.Name
		if it.name == "" {
			it.name = filepath.Base(a.Executable)
		}
	}
	if r.Gap != nil {
		it.name = "Recording gap"
		it.ink = amber
		it.lines = append(it.lines, r.Gap.Reason)
	}
	if d := r.Decision; d != nil {
		it.value = d.Action
		it.lines = append(it.lines, "Decision "+d.Action+" · "+d.Source, d.Reason, d.Scope)
		if d.Rule != nil {
			it.lines = append(it.lines, "Rule "+d.Rule.ID+" v"+d.Rule.Version)
		}
	}
	if v := r.Verdict; v != nil {
		it.lines = append(it.lines, "Verdict "+v.State, v.Detail)
		switch v.State {
		case "accept_submitted":
			it.value += " / accept"
			it.ink = lime
		case "drop_submitted":
			it.value += " / drop"
			it.ink = red
		case "submission_failed":
			it.value += " / failed"
			it.ink = amber
		case "held", "deferred":
			it.value += " / " + v.State
			it.ink = amber
		case "none":
			it.value += " / none"
		}
	}
	if f := r.Flow; f != nil {
		it.lines = append(it.lines, f.Direction+" · "+strings.ToUpper(f.Protocol), "Local "+f.Local, "Remote "+f.Remote)
	}
	if r.PrincipalUID != nil {
		it.lines = append(it.lines, fmt.Sprintf("User %d", *r.PrincipalUID))
	}
	if a := r.Application; a != nil {
		it.lines = append(it.lines, a.Executable, a.Prefix, a.Key, a.Revision)
	}
	if a := r.Attribution; a != nil {
		it.lines = append(it.lines, a.Status, a.Reason)
	}
	if r.RequestID != "" {
		it.lines = append(it.lines, "Request "+r.RequestID)
	}
	if r.RelatedRequestID != "" {
		it.lines = append(it.lines, "Related "+r.RelatedRequestID)
	}
	it.lines = append(it.lines, "Record "+r.ID, "Daemon "+r.Generation)
	return it
}

func (m *model) logPage() page {
	p := page{title: fmt.Sprintf("Decision Log · page %d", len(m.before)+1), empty: "Reading decision log…",
		headings: [3]string{"APPLICATION", "LOCAL TIME", "ACTION / VERDICT"},
		hint:     "← newer  → older   Tab details   / find on page   Esc back", status: "A submitted verdict does not prove delivery"}
	if m.log == nil {
		if !m.has(daemon.DecisionLogCapability) {
			p.empty = "Decision log unavailable on this daemon"
		}
		return p
	}
	p.empty = "No recorded decisions"
	p.status = m.log.Scope + " · " + m.log.Health.State + " · delivery unobserved"
	if m.log.HasMore {
		p.status += " · → older"
	}
	for _, r := range m.log.Records {
		p.items = append(p.items, logItem(r))
	}
	return p
}

func (m *model) statsPage() page {
	p := page{title: "Statistics · " + ranges[m.window], empty: "No samples yet", headings: [3]string{"APPLICATION / FLOW", "DOWNLOADED", "UPLOADED"},
		hint: "← → range   u TCP/UDP history   Tab details   / find   Esc", status: "Observed bytes · live counters"}
	var entries []accounting.Entry
	if m.window == 0 {
		if s := m.meter.previous; s != nil {
			for _, e := range counters(s) {
				entries = append(entries, e)
			}
			p.status = s.Scope + " · since " + s.StartedAt.Local().Format("02 Jan 15:04")
			if s.Partial || s.CapacityLimited || s.Saturated {
				p.status += " · partial"
			}
		} else if m.demo {
			for i := range m.sourceApps {
				a := &m.sourceApps[i]
				parts := a.protocols
				if len(parts) == 0 {
					parts = []*appRow{a}
				}
				for _, part := range parts {
					if part.usage == nil {
						continue
					}
					source := accounting.TCP
					if part.proto == "UDP" {
						source = accounting.UDP
					}
					entries = append(entries, accounting.Entry{ID: part.id,
						Application: accounting.Application{Name: a.name, Kind: a.app.Kind, Key: a.app.Key}, UID: a.uid, Source: source, Uploaded: part.usage.Uploaded, Downloaded: part.usage.Downloaded})
				}
			}
		} else {
			p.empty = m.meter.label
		}
	} else {
		source := "TCP"
		if m.udp {
			source = "UDP"
		}
		p.title += " · " + source
		p.status = "Recorded history · " + source
		if m.demo {
			p.empty = "Live demo only · no recorded history"
		} else if !m.has(accounting.HistoryCapability) {
			p.empty = "History unavailable on this daemon"
		} else {
			p.empty = "Loading recorded traffic…"
		}
		if h := m.history; h != nil {
			entries = h.Entries
			p.status = h.Scope + " · " + h.State + " · " + h.From.Local().Format("02 Jan 15:04") + " – " + h.Until.Local().Format("02 Jan 15:04")
			if h.Partial {
				p.status += " · partial"
			}
			p.empty = "No recorded data · " + h.State
		}
	}
	total := func(e accounting.Entry) float64 {
		d, _ := strconv.ParseFloat(e.Downloaded, 64)
		u, _ := strconv.ParseFloat(e.Uploaded, 64)
		return d + u
	}
	slices.SortFunc(entries, func(a, b accounting.Entry) int {
		if total(a) > total(b) {
			return -1
		}
		if total(a) < total(b) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	var down, up float64
	for _, e := range entries {
		name := e.Application.Name
		uid := fmt.Sprintf("User %d", e.UID)
		if name == "" {
			name = "Unattributed"
			uid = ""
		}
		d, de := strconv.ParseUint(e.Downloaded, 10, 64)
		u, ue := strconv.ParseUint(e.Uploaded, 10, 64)
		if de == nil && ue == nil {
			down += float64(d)
			up += float64(u)
		}
		lines := []string{uid, protocol(e.Source), "Downloaded " + e.Downloaded + " B", "Uploaded " + e.Uploaded + " B", e.Application.Kind, e.Application.Key, e.Application.Revision}
		if e.Partial {
			lines = append(lines, "Partial observation")
		}
		if !e.LastObservedAt.IsZero() {
			lines = append(lines, "Last observed "+e.LastObservedAt.Local().Format("02 Jan 15:04:05"))
		}
		p.items = append(p.items, item{e.ID, name + " · " + protocol(e.Source), bytesLabel(e.Downloaded), bytesLabel(e.Uploaded), lime, lines})
	}
	if len(entries) > 0 {
		p.title += " · ↓ " + speed(down, true) + " ↑ " + speed(up, true)
	}
	return p
}

func (m *model) settingsPage() page {
	status := []string{"Read-only status", m.mode}
	if m.detail != "" {
		status = append(status, m.detail)
	}
	yes := func(on bool) string {
		if on {
			return "On"
		}
		return "Off"
	}
	status = append(status, "Role "+m.role, "Generation "+m.generation, "Rule changes "+yes(m.canRules), "One-time decisions "+yes(m.canDecide))
	theme := themes[m.theme].name
	if m.noColor {
		theme = "Plain"
	}
	return page{title: "Settings", headings: [3]string{"SETTING", "SCOPE", "VALUE"},
		hint:   "↑ ↓ select    ← → change    Tab details    Esc back",
		status: "Terminal preferences last until you quit", items: []item{
			{"theme", "Color theme", "Session", theme, cyan, []string{"Press t on any tab to cycle the palette.", "--theme selects the startup palette. NO_COLOR keeps the terminal plain."}},
			{"active", "Active only", "Activity", yes(m.active), lime, []string{"Show applications with an open socket and a positive sampled rate. Press a on Activity to toggle."}},
			{"order", "Sort by", "Activity", sortNames[m.order], cyan, []string{"Press s on Activity to cycle columns. Limits and priority sort on the all-networks setting."}},
			{"reverse", "Reverse order", "Activity", yes(m.reverse), lime, []string{"Press S on Activity to reverse the sort."}},
			{"details", "Show app details", "Activity", yes(!m.hidePane), lime, []string{"Press v for full-width graphs and applications. Press v again for split view at 80 columns or wider. Tab focuses details at any width."}},
			{"scale", "Graph scale", "Activity", m.scaleLabel(), cyan, []string{"Press g on Activity to switch scales.", "Auto fits each direction to its own peak. Sync uses one scale for both. Very small values can fall below one dot."}},
			{"mouse", "Mouse input", "Startup", yes(!m.noMouse), muted, []string{"Use --no-mouse to leave mouse events to the terminal. Click to select, wheel to scroll."}},
			{"daemon", "Protection", "Daemon", m.mode, muted, status},
			{"limits", "Traffic controller", "Daemon", m.limits.status, muted, []string{m.limits.budget, "Edit P, UL or DL on the Activity tab. Priority requires a configured budget."}},
		}}
}

func (m *model) changeSetting(id string, d int) {
	switch id {
	case "theme":
		m.cycleTheme(d)
	case "active":
		m.active = !m.active
		m.filterApps()
	case "order":
		m.changeSort((m.order + sortKey(len(sortNames)+d)) % sortKey(len(sortNames)))
	case "reverse":
		m.changeSort(m.order)
	case "details":
		m.hidePane = !m.hidePane
	case "scale":
		m.syncScale = !m.syncScale
	default:
		m.paneFocus = !m.paneFocus
	}
}
