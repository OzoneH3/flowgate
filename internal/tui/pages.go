package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/policy"
)

// One table implementation keeps selection and detail scrolling consistent
// on wide and compact terminals. The ID survives a sort or a live update.
type item struct {
	id, name, middle, value string
	ink                     color
	lines                   []string
}

type page struct {
	title, empty, hint, status string
	headings                   [3]string
	items                      []item
}

func (m *model) buildPage(now time.Time) page {
	var p page
	switch m.tab {
	case rulesTab:
		p = m.rulePage()
	case pendingTab:
		p = m.pendingPage(now)
	case logTab:
		p = m.logPage()
	case statsTab:
		p = m.statsPage()
	case settingsTab:
		p = m.settingsPage()
	}
	if (m.tab == logTab || m.tab == statsTab && m.window > 0) && m.pageErr != "" {
		p.empty = m.pageErr
	}
	if find := strings.ToLower(m.search[m.tab]); find != "" {
		p.items = slices.DeleteFunc(p.items, func(i item) bool {
			return !matches(find, i.name, i.middle, i.value, i.id) && !matches(find, i.lines...)
		})
		if len(p.items) == 0 {
			p.empty = "No matches on this page · Esc clears the filter"
		}
	}
	return p
}

func (m *model) pageIndex(p page) int {
	if len(p.items) == 0 {
		return -1
	}
	id := m.cursor[m.tab]
	return max(0, slices.IndexFunc(p.items, func(i item) bool { return i.id == id }))
}

func (m *model) pageKey(key string, now time.Time) {
	if key == "esc" {
		if m.paneFocus {
			m.paneFocus = false
			m.pageOffset = 0
		} else {
			m.switchTo(activityTab)
		}
		return
	}
	p := m.buildPage(now)
	i := m.pageIndex(p)
	d := 1
	if key == "up" || key == "pgup" || key == "left" {
		d = -1
	}
	if key == "pgup" || key == "pgdn" {
		d *= max(1, m.pageSize)
	}
	switch key {
	case "up", "down", "pgup", "pgdn":
		if m.paneFocus {
			m.pageOffset = max(0, m.pageOffset+d)
		} else if i >= 0 {
			m.cursor[m.tab] = p.items[max(0, min(i+d, len(p.items)-1))].id
			m.pageOffset = 0
		}
	case "home":
		m.pageOffset = 0
		m.cursor[m.tab] = ""
	case "tab", "i":
		if i >= 0 {
			m.paneFocus = !m.paneFocus
			m.cursor[m.tab] = p.items[i].id
		}
	case "enter":
		if i < 0 {
			return
		}
		id := p.items[i].id
		m.cursor[m.tab] = id
		switch m.tab {
		case pendingTab:
			if m.temporary.pending(now) && id == udpRowID(m.temporary.state.Review.ID) {
				m.openUDP("review")
				return
			}
			if j := slices.IndexFunc(m.pending, func(e daemon.Event) bool { return e.ID == id }); j >= 0 {
				m.openCard(j)
			}
		case settingsTab:
			m.changeSetting(id, 1)
		case rulesTab:
			m.editSaved(id, now)
		default:
			m.paneFocus = !m.paneFocus
		}
	case "left", "right", "u":
		switch m.tab {
		case settingsTab:
			if i >= 0 && key != "u" {
				m.changeSetting(p.items[i].id, d)
			}
			return
		case logTab:
			if key == "left" && len(m.before) > 0 {
				m.before = m.before[:len(m.before)-1]
			} else if key == "right" && m.log != nil && m.log.HasMore && m.log.NextBefore != "" && m.logID != "" {
				m.before = append(m.before, m.log.NextBefore)
			} else {
				return
			}
			m.log = nil
		case statsTab:
			if key == "u" {
				m.udp = !m.udp
				if m.window == 0 {
					m.window = 1
				}
			} else {
				m.window = (m.window + len(ranges) + d) % len(ranges)
			}
			m.history = nil
		default:
			return
		}
		m.pageOffset = 0
		m.cursor[m.tab] = ""
		m.pageErr = ""
		m.nextPage = time.Time{}
	}
}

func (s *screen) page(m *model, now time.Time) {
	p := m.buildPage(now)
	idx := m.pageIndex(p)
	w, h := s.w, s.h-4
	m.pageStatus = p.status
	title := p.title
	if idx >= 0 {
		title += fmt.Sprintf("  %d/%d", idx+1, len(p.items))
	}
	showInfo := idx >= 0 && (w >= 96 || m.paneFocus)
	if showInfo {
		info := min(66, max(37, w/3))
		if w < 96 {
			info = w
		}
		x := w - info
		edge := paneBorder(m.paneFocus)
		s.frame(x, 2, info, h, "Details", edge, bg)
		s.target(x, 2, info, h, "info", 0, "")
		it := p.items[idx]
		s.put(x+2, 3, clip(it.name, info-4), lime, bg, true)
		lines := []string{}
		for _, l := range it.lines {
			if l != "" {
				lines = append(lines, wrap(l, info-4)...)
			}
		}
		n := h - 4
		m.pageOffset = min(m.pageOffset, max(0, len(lines)-n))
		for j, l := range lines[m.pageOffset:min(len(lines), m.pageOffset+n)] {
			s.put(x+2, 4+j, l, text, bg, false)
		}
		if len(lines) > n {
			s.footer(s.w-2, h+1, fmt.Sprintf("%d–%d / %d", m.pageOffset+1, m.pageOffset+n, len(lines)), edge)
		}
		w = x - 1
	}
	m.pageSize = h - 3
	if w > 0 {
		edge := paneBorder(!m.paneFocus)
		s.frame(0, 2, w, h, title, edge, bg)
		if m.tab != settingsTab {
			s.borderKey(5+width(title), w-2, 2, "/", "filter", edge, m.search[m.tab] != "")
		}
		mid, end := w-35, w-20
		if m.tab == settingsTab {
			mid, end = w-32, w-23
		}
		line := func(y int, parts [3]string, ink color, focus bool) {
			back, c := bg, text
			if focus {
				back = panel
				s.put(1, y, "›"+strings.Repeat(" ", w-3), cyan, back, true)
			}
			if y == 3 {
				c = muted
			}
			s.put(3, y, clip(parts[0], mid-4), c, back, focus)
			s.put(mid, y, clip(parts[1], end-mid-1), muted, back, false)
			s.put(end, y, clip(parts[2], w-end-2), ink, back, focus)
		}
		line(3, p.headings, cyan, false)
		if idx < 0 {
			s.put(3, 5, clip(p.empty, w-6), amber, bg, false)
		} else {
			first := min(max(0, len(p.items)-m.pageSize), max(0, idx-m.pageSize/2))
			for j, it := range p.items[first:min(len(p.items), first+m.pageSize)] {
				line(4+j, [3]string{it.name, it.middle, it.value}, it.ink, j+first == idx)
				s.target(1, 4+j, w-2, 1, "list", int(m.tab), it.id)
			}
		}
	}
	if m.paneFocus {
		p.hint = "↑ ↓ scroll    Tab list    Esc back    ? help    q quit"
	}
	s.shortcuts(p.hint)
}

func (m *model) pendingPage(now time.Time) page {
	p := page{title: "Pending", empty: "No pending requests", headings: [3]string{"APPLICATION / REMOTE", "DIRECTION", "REMAINING"},
		hint: "↑ ↓ select   Enter review   Tab details   / find   Esc back", status: "Enter reviews one request · Remember requires a scope preview"}
	if m.temporary.pending(now) {
		r := m.temporary.state.Review
		p.items = append(p.items, item{udpRowID(r.ID), "Unidentified · temporary UDP", "outgoing", "UDP · " + udpTime(m.temporary.left(r.EndNS, now)), amber,
			[]string{"Temporary · machine-wide", r.Interface + " · " + r.Zone, fmt.Sprintf("Port %d · %s", r.Port, r.Mode), "No application permission. Block by default."}})
	}
	if m.temporary.link != nil {
		p.status = "U temporary UDP · watch, advance, active permissions and history"
	}
	for _, e := range m.pending {
		app, uid, ok := subject(e)
		name, who := "Unidentified", "No verified application"
		if ok {
			name = app.Name
			who = fmt.Sprintf("User %d · %s", uid, app.Kind)
		}
		p.items = append(p.items, item{e.ID, name + " · " + e.Flow.Remote.String(), e.Flow.Direction,
			strings.ToUpper(e.Flow.Protocol) + " · " + timeLeft(e.Deadline, now), amber,
			[]string{who, app.Executable, app.Prefix, "Local " + e.Flow.Local.String(), "Remote " + e.Flow.Remote.String(), e.ScopePreviews["once"], "Request " + e.ID}})
	}
	return p
}

func (m *model) ruleByID(id string) (policy.Rule, bool) {
	var found policy.Rule
	for _, r := range m.inventory {
		if r.ID == id {
			if found.ID != "" {
				return policy.Rule{}, false
			}
			found = r
		}
	}
	return found, found.ID != ""
}
