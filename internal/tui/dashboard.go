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
			right := min(60, max(30, w/3))
			s.appInfo(m, &m.apps[i], w-right, right, h, now)
			w -= right + 1
		} else if m.paneFocus {
			s.appInfo(m, &m.apps[i], 0, w, h, now)
			w = 0
		}
	}
	if w > 0 {
		s.graphs(w, chartH, &m.meter)
		s.applicationList(m, w, chartH+1, h-chartH, now)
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

// Reserve space for the five settings and both live rates first. Flow
// and state remain in the inspector when they cannot fit on the left.
func (s *screen) applicationList(m *model, w, y, h int, now time.Time) {
	title := "Applications"
	idx := m.appIndex()
	if idx >= 0 {
		title += fmt.Sprintf("  %d/%d", idx+1, len(m.apps))
	}
	s.frame(0, y, w, h, title, border, bg)
	name, up := 3, w-2
	ruleW, limitW, rateW := 6, 6, 8
	switch {
	case w < 56:
		name, up, ruleW, rateW = 2, w-1, 3, 6
	case w < 68:
		rateW = 6
	case w >= 90:
		ruleW, limitW, rateW = 9, 8, 9
	case w >= 80:
		ruleW = 7
	}
	down := up - rateW - 1
	out := down - rateW - ruleW - 1
	in := out - ruleW - 1
	dl := in - 1
	ul := dl - limitW - 1
	priority := ul - limitW - 3
	flow := priority
	if flow-name >= 13 {
		flow -= 5
		if flow-name >= 18 {
			flow -= 10
			s.put(flow+5, y+1, "STATE", muted, bg, false)
		}
		s.put(flow, y+1, "FLOW", muted, bg, false)
	}
	nameLabel := "APPLICATION"
	if flow-name-1 < len(nameLabel) {
		nameLabel = "APP"
	}
	s.put(name, y+1, nameLabel, muted, bg, false)
	s.put(priority, y+1, "P", muted, bg, false)
	s.right(ul, y+1, "UL", lime, bg, false)
	s.right(dl, y+1, "DL", cyan, bg, false)
	s.put(in, y+1, "IR", muted, bg, false)
	s.put(out, y+1, "OR", muted, bg, false)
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
		s.put(name, yy, clip(row.name, flow-name-1), text, back, focused)
		if flow != priority {
			s.put(flow, yy, row.proto, muted, back, false)
		}
		if flow+5 < priority {
			s.put(flow+5, yy, row.state, stateInk(row.state), back, false)
		}
		l, _ := m.limits.lookup(&row, now)
		p, u, d, ink := l.labels(m.limits.support, limitW)
		s.put(priority, yy, p, ink, back, focused)
		s.right(ul, yy, u, limitInk(u, lime), back, focused)
		s.right(dl, yy, d, limitInk(d, cyan), back, focused)
		for _, x := range []int{in, out} {
			value, ink := row.saved.cell(x == in, ruleW)
			s.put(x, yy, value, ink, back, focused)
		}
		s.right(down, yy, rateLabel(row.rate.down, row.rate.known, rateW), cyan, back, false)
		s.right(up, yy, rateLabel(row.rate.up, row.rate.known, rateW), lime, back, false)
	}
}
