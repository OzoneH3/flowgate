package tui

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/daemon"
)

// Mouse targets belong to the rendered frame. Row indices alone would move
// under the pointer whenever the daemon publishes a new activity snapshot.
type target struct {
	x, y, w, h int
	kind       string
	value      int
	id         string
}

func (s *screen) target(x, y, w, h int, kind string, value int, id string) {
	s.hits = append(s.hits, target{x, y, w, h, kind, value, id})
}

func (s *screen) at(x, y int) target {
	for i := len(s.hits) - 1; i >= 0; i-- {
		h := s.hits[i]
		if x >= h.x && x < h.x+h.w && y >= h.y && y < h.y+h.h {
			return h
		}
	}
	return target{}
}

func (m *model) mouse(s *screen, seq string, now time.Time) {
	m.expire(now)
	if s == nil || m.noMouse || m.searching || !m.live || m.sending != nil || s.generation != m.generation || s.reviewed != m.card {
		return
	}
	parts := strings.Split(seq, ";")
	if len(parts) != 3 {
		return
	}
	x, ex := strconv.Atoi(parts[1])
	y, ey := strconv.Atoi(parts[2])
	if ex != nil || ey != nil || x < 1 || y < 1 || x > s.w || y > s.h {
		return
	}
	hit := s.at(x-1, y-1)
	if e := m.editor; e != nil {
		if e.stage == drafting && parts[0] == "0" && hit.kind == "choice" && hit.value < len(e.choices) {
			e.index = hit.value
			e.status = ""
		} else if parts[0] == "64" {
			e.offset = max(0, e.offset-1)
		} else if parts[0] == "65" {
			e.offset = min(e.last, e.offset+1)
		}
		return
	}
	if !m.help && parts[0] == "0" && hit.kind == "udp-open" {
		m.openUDP(hit.id)
		return
	}
	if !m.help && m.temporary.open {
		u := &m.temporary
		switch parts[0] {
		case "64":
			u.offset = max(0, u.offset-1)
		case "65":
			u.offset = min(u.last, u.offset+1)
		case "0":
			switch hit.kind {
			case "udp-field":
				if slices.Contains(u.fields, hit.id) {
					u.focus = hit.id
					u.key("click", now, false)
				}
			case "udp-back", "app-details":
				u.key("esc", now, false)
			case "udp-tab":
				u.navigate(hit.id)
			case "tab":
				u.key("esc", now, false)
				if t := tab(hit.value); t != m.tab {
					m.switchTo(t)
				}
			case "review":
				if i := slices.IndexFunc(m.pending, func(e daemon.Event) bool { return e.ID == hit.id }); i >= 0 {
					u.key("esc", now, false)
					m.openCard(i)
				}
			}
		}
		return
	}
	if !m.help && parts[0] == "0" && hit.kind == "review" {
		if len(m.pending) == 0 {
			m.note = "No pending requests"
		}
		if i := slices.IndexFunc(m.pending, func(e daemon.Event) bool { return e.ID == hit.id }); i >= 0 {
			m.openCard(i)
		}
		return
	}
	if m.card != nil && !m.help {
		// Never pass a mouse event through to a rule editor, or commit a
		// permission here. Enter must follow a freshly drawn selection.
		switch parts[0] {
		case "64":
			m.review.offset = max(0, m.review.offset-1)
		case "65":
			m.review.offset = min(m.review.last, m.review.offset+1)
		case "0":
			switch hit.kind {
			case "action":
				m.selectDecision(hit.value)
			case "review-key":
				m.reviewKey(hit.id, now, false)
			case "key":
				m.key(hit.id, now, false)
			case "app-details":
				m.closeCard()
			case "tab":
				if tab(hit.value) == pendingTab {
					m.cursor[pendingTab] = m.card.ID
				}
				m.closeCard()
				if tab(hit.value) != m.tab {
					m.switchTo(tab(hit.value))
				}
			}
		}
		return
	}
	switch parts[0] {
	case "64", "65":
		key := "up"
		if parts[0] == "65" {
			key = "down"
		}
		if m.tab == activityTab && !m.details && !m.help {
			m.paneFocus = hit.kind == "pane"
			if m.paneFocus {
				m.selected = hit.id
			}
		} else if hit.kind == "info" || hit.kind == "list" {
			m.paneFocus = hit.kind == "info"
		}
		m.key(key, now, false)
		return
	case "0":
		if m.help && hit.kind == "key" && hit.id == "?" {
			m.key("?", now, false)
			return
		}
		if m.help || m.details {
			return
		}
	default:
		return
	}
	double := m.lastClick == hit && now.Sub(m.clickedAt) < 400*time.Millisecond
	m.lastClick, m.clickedAt = hit, now
	switch hit.kind {
	case "key":
		m.key(hit.id, now, false)
	case "tab":
		m.switchTo(tab(hit.value))
	case "sort":
		if m.tab == activityTab {
			m.changeSort(sortKey(hit.value))
		}
	case "app-details":
		if m.tab == activityTab {
			m.paneFocus = true
		}
	case "app", "pane", "branch":
		if m.tab != activityTab || !slices.ContainsFunc(m.tree.rows, func(a *appRow) bool { return a.id == hit.id }) {
			return
		}
		if m.selected != hit.id {
			m.paneScroll = 0
		}
		m.selected, m.paneFocus = hit.id, hit.kind == "pane"
		if !m.paneFocus {
			m.column = field(hit.value)
		}
		if hit.kind == "branch" || double && hit.kind == "app" {
			m.key("enter", now, false)
		}
	case "list":
		if m.tab == tab(hit.value) {
			m.cursor[m.tab] = hit.id
			m.pageOffset = 0
			m.paneFocus = false
			if double && slices.ContainsFunc(m.buildPage(now).items, func(i item) bool { return i.id == hit.id }) {
				m.key("enter", now, false)
			}
		}
	case "info":
		m.paneFocus = true
	}
}
