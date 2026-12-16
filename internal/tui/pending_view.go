package tui

import (
	"fmt"
	"strings"
	"time"
)

// Keep the border and the controls on one line even at the 30-column split.
// Brackets identify the active view independently of terminal color support.
func (s *screen) inspectorTabs(m *model, x, y, w int, edge color, now time.Time) int {
	name := fmt.Sprintf("Pending (%d)", m.totalPending(now))
	gap := 1
	if w < 32 {
		gap = 0
	}
	left := x + 1 + gap
	tab := func(label string, active bool, ink color, kind, id string) {
		if active {
			s.put(left, y, "["+label+"]", ink, panel, true)
		} else {
			s.caption(left, y, label, edge, ink, false)
		}
		s.target(left, y, width(label)+2, 1, kind, 0, id)
		left += width(label) + 2 + gap
	}
	tab("App details", m.card == nil && !m.temporary.open, text, "app-details", "")
	id, ink := "", muted
	if len(m.pending) > 0 {
		id, ink = m.pending[0].ID, amber
	}
	if left+width(name)+2 >= x+w {
		name = fmt.Sprintf("Pending %d", m.totalPending(now))
	}
	if m.udpFirst(now) {
		tab(name, m.temporary.open, amber, "udp-open", "review")
	} else {
		tab(name, m.card != nil || m.temporary.open, ink, "review", id)
	}
	return left
}

func (s *screen) reviewDashboard(m *model, chartH int, now time.Time) bool {
	inline := m.tab == activityTab && s.w >= splitWidth && s.h >= 24
	w, y, h := s.w, 1, s.h-3
	var p infoPanel
	if inline {
		w, y, h = inspectorWidth(s.w), 2, s.h-4
		p = m.reviewInfo(w, h-7, now)
		// If key facts cannot fit alongside the minimum graph and table,
		// use the same wide review as the dedicated Pending queue.
		if w < 40 && len(p.lines) > h-7 {
			inline = false
		}
	}
	if inline {
		s.tabs(m)
		left := s.w - w - 1
		body := screen{cells: s.cells[s.w:], w: s.w, h: s.h - 1}
		body.graphs(left, chartH, m)
		body.applicationList(m, left, chartH+1, h-chartH, now)
		for _, hit := range body.hits {
			if hit.kind == "review" || hit.kind == "key" {
				hit.y++
				s.hits = append(s.hits, hit)
			}
		}
	} else {
		w, y, h = s.w, 1, s.h-3
		p = m.reviewInfo(w, h-7, now)
	}
	x := s.w - w
	if inline {
		s.frame(x, y, w, h, "", cyan, bg)
		s.inspectorTabs(m, x, y, w, cyan, now)
	} else {
		s.frame(x, y, w, h, "Connection permission", cyan, bg)
		s.caption(x+w-12, y, "Esc back", cyan, text, false)
		s.target(x+w-12, y, 10, 1, "review-key", 0, "esc")
	}
	s.reviewHeader(m, x+2, y+1, w-4, now)
	r := &m.review
	if r.width != w || r.page != h-7 {
		r.offset, r.seen = 0, 0
	}
	r.width, r.page = w, h-7
	r.last = max(0, len(p.lines)-r.page)
	// Only a contiguous set of displayed lines counts. End or rapid wheel
	// events cannot skip an undisplayed part of a long rule or permission.
	r.offset = min(r.offset, r.last, r.seen)
	s.infoLines(x, y+3, p, r.offset, r.page)
	r.seen = max(r.seen, r.offset+r.page)
	seen := r.seen >= len(p.lines)
	s.reviewControls(m, x, y+h-4, w, len(p.lines))
	return s.reviewStatus(m, seen, now)
}

func (s *screen) reviewHeader(m *model, x, y, w int, now time.Time) {
	secs := remainingSeconds(m.card.Deadline, now)
	timer := fmt.Sprintf("Due %d:%02d", secs/60, secs%60)
	pos := fmt.Sprintf("%d/%d", m.cardIndex()+1, len(m.pending))
	prev, next := "‹ Prev", "Next ›"
	if w >= 40 {
		pos = "Request " + pos
		timer = fmt.Sprintf("Decision %d:%02d left", secs/60, secs%60)
	}
	if width(prev+pos+next+timer)+3 > w {
		pos = strings.TrimPrefix(pos, "Request ")
	}
	if width(prev+pos+next+timer)+3 > w {
		prev, next = "‹", "›"
	}
	s.right(x+w, y, timer, amber, panel, true)
	s.put(x, y, prev, cyan, bg, true)
	s.target(x, y, width(prev), 1, "review-key", 0, "backtab")
	at := x + width(prev) + 1
	s.put(at, y, pos, text, bg, true)
	at += width(pos) + 1
	s.put(at, y, next, cyan, bg, true)
	s.target(at, y, width(next), 1, "review-key", 0, "tab")
	flow := m.card.Flow
	detail := strings.ToUpper(flow.Direction + " " + flow.Protocol)
	name := permissionName(*m.card)
	ink := lime
	if name == "Unidentified" || m.card.Attribution.ReportedWine != nil {
		ink = amber
	}
	s.put(x, y+1, clip(name, w-width(detail)-1), ink, bg, true)
	s.right(x+w, y+1, detail, cyan, bg, true)
}

func (s *screen) reviewControls(m *model, x, y, w, total int) {
	r := &m.review
	s.put(x+2, y, strings.Repeat("─", w-4), grid, bg, false)
	if v := r.preview; v != nil {
		impact := "Match count unavailable"
		if n := v.MatchingPending; n > 0 {
			impact = fmt.Sprintf("%d pending requests match", n)
			if n == 1 {
				impact = "1 pending request matches"
			}
			if width(impact) > w-4 {
				impact = fmt.Sprintf("Matches %d pending", n)
			}
		}
		if width(impact)+2 <= w-4 {
			impact = " " + impact + " "
		}
		s.put(x+(w-width(impact))/2, y, impact, amber, panel, true)
	}
	if r.last > 0 {
		label := fmt.Sprintf(" PgDn %d–%d / %d ", r.offset+1, r.offset+r.page, total)
		key := "pgdn"
		if r.offset == r.last {
			label = strings.Replace(label, "PgDn", "PgUp", 1)
			key = "pgup"
		}
		line := y
		if r.preview != nil {
			line += 3 // bottom border leaves the reviewed impact pinned
		}
		s.right(x+w-2, line, label, cyan, bg, true)
		s.target(x+w-2-width(label), line, width(label), 1, "review-key", 0, key)
	}
	if m.rememberAvailable() {
		label, ink := "m [ ] Remember", text
		if r.remember {
			label, ink = "m [x] Remember", cyan
		}
		if w <= 30 {
			label = strings.Replace(label, "m ", "m", 1)
		}
		s.put(x+2, y+1, label, ink, bg, true)
		s.put(x+2, y+1, "m", cyan, bg, true)
		s.target(x+2, y+1, width(label), 1, "review-key", 0, "m")
		if r.remember {
			label = durationLabel(r.duration)
			if len(m.durations()) > 1 {
				label = "d " + label
				s.target(x+w-2-width(label), y+1, width(label), 1, "review-key", 0, "d")
			}
			s.right(x+w-2, y+1, label, amber, bg, true)
		} else {
			s.right(x+w-2, y+1, m.singleScope(), muted, bg, true)
		}
	} else {
		s.put(x+2, y+1, "Remember unavailable", muted, bg, false)
	}
	gap := max(1, min(6, (w-23)/2))
	at := x + (w-21-2*gap)/2
	for _, item := range []struct {
		id   int
		name string
		ink  color
	}{{1, "Allow", lime}, {2, "Block", red}, {0, "Later", amber}} {
		label, ink, back := " "+item.name+" ", item.ink, inset
		enabled := item.id == 0 || m.restrictionFor(item.id) == ""
		if !enabled {
			ink = muted
		}
		if item.id == m.choice {
			label, ink, back = "["+item.name+"]", inset, ink
		}
		s.put(at, y+2, label, ink, back, true)
		if enabled {
			s.target(at, y+2, width(label), 1, "action", item.id, "")
		}
		at += width(label) + gap
	}
}

func (s *screen) reviewStatus(m *model, seen bool, now time.Time) bool {
	restriction := m.restriction()
	ready := seen && restriction == "" && m.sending == nil && m.review.waiting == nil
	note, ink := "", muted
	switch {
	case m.sending != nil:
		note, ink = m.note, amber
	case m.review.waiting != nil:
		note, ink = "Requesting preview · no decision sent", amber
	case restriction != "":
		note, ink = restriction, amber
	case !seen:
		note, ink = "PgDn to read the full scope before confirming", amber
	case m.note != "":
		note, ink = m.note, amber
	case m.review.preview != nil:
		note, ink = "Confirm decision and save rule · preview valid for "+timeLeft(m.review.preview.ExpiresAt, now), amber
	case m.review.remember && m.choice != 0:
		note = "Enter previews the selected scope · no rule saved yet"
	case m.choice == 0:
		note = "Later leaves this pending · Esc returns without deciding"
	default:
		note = m.onceFooter(s.w)
	}
	enter := ""
	switch {
	case m.choice == 0:
		enter = "Enter later  "
	case ready && m.review.remember && m.review.preview == nil:
		enter = "Enter preview  "
	case ready:
		enter = "Enter confirm  "
	}
	s.center(s.h-2, note, ink)
	hint := "←→ choose  " + enter + "Tab next  Esc back  ? help"
	if s.w >= 80 {
		hint = "←→ choose  " + enter + "Tab next  Shift+Tab prev  PgUp/Dn read  Esc back"
	}
	if s.w >= 104 {
		hint += "  m remember  ? help  q quit"
	}
	s.shortcuts(hint)
	return ready
}
