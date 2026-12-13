package tui

import (
	"fmt"
	"strings"
	"time"
)

const splitWidth = 80

func (s *screen) graphs(w, h int, m *meter) {
	half := (w - 1) / 2
	s.graph(0, 1, half, h, m, true)
	s.graph(w-half, 1, half, h, m, false)
}

func (s *screen) dashboard(m *model, chartH int, now time.Time) {
	w, h := s.w, s.h-3
	if len(m.pending) > 0 {
		s.pendingBanner(m, s.h-3)
		h--
	}
	m.panePage = max(1, h-4)
	if i := m.appIndex(); i >= 0 && !m.hidePane {
		if w >= splitWidth {
			right := min(60, max(30, w*36/100))
			s.appInfo(m, &m.apps[i], w-right, right, h, now)
			w -= right + 1
		} else if m.paneFocus {
			s.appInfo(m, &m.apps[i], 0, w, h, now)
			w = 0
		}
	}
	if w > 0 {
		s.graphs(w, chartH, &m.meter)
		s.applicationList(m, w, chartH+1, h-chartH)
	}
	hint := "↑ ↓ select   Tab details   Enter sockets   p pending   ? help   q quit"
	if s.w < 74 {
		hint = "↑ ↓ select  Tab info  Enter sockets  p pending  ? help  q"
	}
	if m.paneFocus {
		hint = "↑ ↓ scroll   PgUp/Dn page   Esc back   p pending   q quit"
	}
	s.center(s.h-1, hint, text)
}

func (s *screen) pendingBanner(m *model, y int) {
	e := m.pending[0]
	a, _, ok := subject(e)
	name := a.Name
	if !ok || name == "" {
		name = "Unidentified"
	}
	prefix := "p  Review  /  " + clip(name, max(10, s.w/4)) + "  /  " + strings.ToUpper(e.Flow.Direction) + " " + strings.ToUpper(e.Flow.Protocol) + "  "
	arrow := " → "
	if e.Flow.Direction == "incoming" {
		arrow = " ← "
	}
	pair := e.Flow.Local.String() + arrow + e.Flow.Remote.String()
	if width(prefix+pair) > s.w-4 {
		pair = e.Flow.Remote.String()
	}
	s.put(2, y, clip(prefix+pair, s.w-4), amber, bg, true)
}

func stateInk(state string) color {
	switch state {
	case "Active", "Allowed":
		return lime
	case "Pending":
		return amber
	case "Blocked":
		return red
	}
	return muted
}

// Narrow splits retain both directional statuses. The inspector always
// spells out the state and shows the scope of each saved rule.
func (s *screen) applicationList(m *model, w, y, h int) {
	title := "Applications"
	idx := m.appIndex()
	if idx >= 0 {
		title += fmt.Sprintf("  %d/%d", idx+1, len(m.apps))
	}
	s.frame(0, y, w, h, title, border, bg)
	ruleW, rateW := 8, 8
	if w >= 76 {
		ruleW, rateW = 10, 9
	}
	if w < 56 {
		rateW = 6
	}
	up := w - 2
	down := up - rateW - 1
	out := down - rateW - ruleW - 1
	in := out - ruleW - 1
	flow := in - 5
	showState := flow >= 26
	if showState {
		flow -= 11
	}
	nameLabel := "APPLICATION"
	if flow-4 < len(nameLabel) {
		nameLabel = "APP"
	}
	s.put(3, y+1, nameLabel, muted, bg, false)
	s.put(flow, y+1, "FLOW", muted, bg, false)
	if showState {
		s.put(flow+5, y+1, "STATE", muted, bg, false)
	}
	s.put(in, y+1, "IN RULE", muted, bg, false)
	s.put(out, y+1, "OUT RULE", muted, bg, false)
	s.right(down, y+1, "DOWN/s", cyan, bg, false)
	s.right(up, y+1, "UP/s", lime, bg, false)
	if idx < 0 {
		s.put(3, y+2, "Waiting for application activity…", muted, bg, false)
		return
	}
	space := h - 3
	start := min(max(0, len(m.apps)-space), max(0, idx-space/2))
	for j, row := range m.apps[start:min(len(m.apps), start+space)] {
		yy := y + 2 + j
		back := bg
		focused := start+j == idx
		if focused {
			back = panel
			s.put(1, yy, "›"+strings.Repeat(" ", w-3), cyan, back, true)
		}
		s.put(3, yy, clip(row.name, flow-4), text, back, focused)
		s.put(flow, yy, row.proto, muted, back, false)
		if showState {
			s.put(flow+5, yy, row.state, stateInk(row.state), back, false)
		}
		for _, x := range []int{in, out} {
			value, ink := row.saved.label(x == in, true)
			if width(value) > ruleW {
				value = strings.Replace(value, "Disabled", "Off", 1)
				value = strings.Replace(value, "Expired", "Exp", 1)
			}
			s.put(x, yy, clip(value, ruleW), ink, back, focused)
		}
		s.right(down, yy, rateLabel(row.rate.down, row.rate.known, rateW), cyan, back, false)
		s.right(up, yy, rateLabel(row.rate.up, row.rate.known, rateW), lime, back, false)
	}
}

func rateLabel(v float64, known bool, w int) string {
	val := speed(v, known)
	if known && w < 8 {
		val = strings.Replace(val, "iB", "", 1)
	}
	if len(val) > w {
		val = strings.ReplaceAll(val, " ", "")
	}
	if len(val) > w {
		val = strings.Replace(val, "iB", "", 1)
	}
	return clip(val, w)
}
