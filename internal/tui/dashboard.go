package tui

import (
	"fmt"
	"strings"
	"time"
)

const splitWidth = 80

func inspectorWidth(w int) int { return min(60, max(30, w/3)) }

func paneBorder(focused bool) color {
	if focused {
		return cyan
	}
	return border
}

func (s *screen) dashboard(m *model, chartH int, now time.Time) {
	w, h := s.w, s.h-3
	if m.udpFirst(now) && !(w < splitWidth && m.paneFocus) {
		y := s.h - 3
		r := m.temporary.state.Review
		s.put(1, y, " p Review ", inset, amber, true)
		s.put(12, y, clip(fmt.Sprintf("Unidentified · OUT UDP · %s · %d", r.Interface, r.Port), s.w-24), amber, bg, true)
		s.right(s.w-2, y, udpTime(m.temporary.left(r.EndNS, now)), amber, bg, true)
		s.target(1, y, s.w-2, 1, "udp-open", 0, "review")
		h--
	} else if len(m.pending) > 0 && !(w < splitWidth && m.paneFocus) {
		s.pendingBanner(m, s.h-3, now)
		s.target(1, s.h-3, s.w-2, 1, "review", 0, m.pending[0].ID)
		h--
	}
	// The details pane reserves the two borders and the pinned app name.
	m.panePage = max(1, h-3)
	row := m.currentRow()
	if row != nil && !m.hidePane {
		if w >= splitWidth {
			right := inspectorWidth(w)
			s.appInfo(m, row, w-right, right, h, now)
			w -= right + 1
		} else if m.paneFocus {
			s.appInfo(m, row, 0, w, h, now)
			w = 0
		}
	}
	if w > 0 {
		s.graphs(w, chartH, m)
		s.applicationList(m, w, chartH+1, h-chartH, now)
	}
	hint := "↑↓ select  ←→ column  Enter sockets  Tab details  v pane  / search  s sort  a active  p review  ? help  q quit"
	if s.w < 114 {
		hint = "↑↓ row  ←→ column  Enter sockets  Tab details  v pane  / find  s sort  a  ?  q"
	}
	if s.w < 81 {
		hint = "↑↓ row  ←→ col  Enter open  Tab details  / find  s  a  ?  q"
	}
	if row != nil && row.kind.group() {
		hint = "↑↓ row  Space/Enter expand or collapse  Tab details  / find"
	} else if row != nil && row.kind == inactiveRow {
		hint = "↑↓ row  Enter saved details  2 Rules  / find  Esc back"
	} else if row != nil && (row.app.Key == "" || row.kind == protocolRow || row.kind == pendingRow) {
		hint = "↑↓ row  Enter sockets  Tab details  / find  Esc back"
	} else if m.column != 0 {
		hint = "←→ column  Enter edit " + fieldNames[m.column] + "  Tab details  Esc back"
	} else if row != nil && len(row.protocols) > 0 {
		hint = "↑↓ row  Space/Enter TCP + UDP  ←→ column  Tab details"
	}
	if m.pendingFor(row) >= 0 {
		hint = "o review app  Enter sockets  Tab details  p earliest  ? help"
	}
	if m.paneFocus {
		hint = "↑↓ scroll  PgUp/Dn page  Tab list  Esc back  p pending  q"
	}
	s.shortcuts(hint)
}

func (s *screen) pendingBanner(m *model, y int, now time.Time) {
	e := m.pending[0]
	a, _, ok := subject(e)
	name := a.Name
	if !ok || name == "" {
		name = "Unidentified"
	}
	timer := timeLeft(e.Deadline, now)
	available := s.w - 17 - width(timer)
	detail := strings.ToUpper(e.Flow.Direction) + " " + strings.ToUpper(e.Flow.Protocol)
	remote := e.Flow.Remote.String()
	nameWidth := min(s.w/4, max(5, available-width(detail)-width(remote)-5))
	prefix := clip(name, nameWidth) + " · " + detail + "  "
	arrow := " → "
	if e.Flow.Direction == "incoming" {
		arrow = " ← "
	}
	pair := e.Flow.Local.String() + arrow + remote
	if width(prefix+pair) > available {
		pair = remote
	}
	s.put(1, y, " p Review ", inset, amber, true)
	s.put(13, y, clip(prefix+pair, available), amber, bg, true)
	s.right(s.w-2, y, timer, amber, bg, true)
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
	idx := m.rowIndex()
	if m.card == nil && idx >= 0 && m.tree.rows[idx].appNumber > 0 {
		title += fmt.Sprintf("  %d/%d", m.tree.rows[idx].appNumber, m.tree.appCount)
	}
	edge := paneBorder(!m.paneFocus && m.card == nil && !m.temporary.open)
	s.frame(0, y, w, h, title, edge, bg)
	left := width(title) + 5
	filter := "All"
	if m.active {
		filter = "Active"
	}
	if m.card != nil {
		s.caption(w-4-width(sortNames[m.order])-2, y, m.sortArrow()+" "+sortNames[m.order], edge, muted, false)
	} else {
		right := s.borderKey(left, w-2, y, "s", m.sortArrow()+" "+sortNames[m.order], edge, false)
		right = s.borderKey(left, right, y, "a", filter, edge, m.active)
		right = s.borderKey(left, right, y, "/", "filter", edge, m.search[activityTab] != "")
		if m.hidePane && w >= splitWidth {
			s.borderKey(left, right, y, "v", "split", edge, false)
		}
	}
	name, up := 3, w-2
	ruleW, limitW, rateW := 6, 6, 8
	switch {
	case w < 56:
		name, up, ruleW, limitW, rateW = 2, w-1, 3, 5, 6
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
			flow -= 12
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
	s.target(name, y+1, flow-name, 1, "sort", int(sortName), "")
	if flow != priority {
		s.target(flow, y+1, 5, 1, "sort", int(sortProto), "")
	}
	if flow+5 < priority {
		s.target(flow+5, y+1, priority-flow-5, 1, "sort", int(sortState), "")
	}
	columns := [...]int{priority, ul - limitW, dl - limitW, in, out, down - rateW, up - rateW, up}
	for i, x := range columns[:len(columns)-1] {
		s.target(x, y+1, columns[i+1]-x, 1, "sort", int(sortPriority)+i, "")
	}
	if idx < 0 {
		empty := "Waiting for application activity…"
		if m.active || m.search[activityTab] != "" {
			empty = "No matches · a active only · Esc clear search"
		}
		s.put(3, y+2, clip(empty, w-6), muted, bg, false)
		return
	}
	space := h - 3
	start := min(max(0, len(m.tree.rows)-space), max(0, idx-space/2))
	// A short terminal can show as few as three rows. Keep the app and
	// its visible protocols together while moving through that branch.
	if number := m.tree.rows[idx].appNumber; number > 0 {
		first, last := idx, idx
		for first > 0 && m.tree.rows[first-1].appNumber == number {
			first--
		}
		for last+1 < len(m.tree.rows) && m.tree.rows[last+1].appNumber == number {
			last++
		}
		if last-first < space {
			start = min(first, max(start, last+1-space))
		}
	}
	end := min(len(m.tree.rows), start+space)
	if len(m.tree.rows) > space {
		s.footer(w-2, y+h-1, fmt.Sprintf("%d–%d / %d", start+1, end, len(m.tree.rows)), edge)
	}
	for j, row := range m.tree.rows[start:end] {
		yy := y + 2 + j
		s.target(1, yy, w-2, 1, "app", 0, row.id)
		back := bg
		focused := start+j == idx && m.card == nil && !m.temporary.open
		pending, count := m.pendingCount(row)
		temporary := row.kind == unidentifiedGroup && m.temporary.pending(now)
		if temporary {
			count++
		}
		matchesCard := m.card != nil && pending >= 0 && pendingMatches(row, *m.card)
		ink := text
		if matchesCard || temporary && m.temporary.open && m.temporary.page == "review" {
			ink, back = amber, panel
			s.put(1, yy, "›"+strings.Repeat(" ", w-3), amber, back, true)
		} else if focused {
			back = panel
			s.put(1, yy, "›"+strings.Repeat(" ", w-3), cyan, back, true)
		}
		badge, badgeX := "", flow+5
		if count > 0 {
			badge = fmt.Sprintf("Pending (%d)", count)
			if badgeX+width(badge) >= priority {
				badge = fmt.Sprintf("!%d", count)
				if badgeX >= priority {
					badgeX = flow - width(badge) - 1
				}
			}
			if !row.kind.group() {
				s.target(1, yy, w-2, 1, "review", 0, m.pending[pending].ID)
			}
			if row.kind.group() || row.kind == protocolRow {
				// Group rows use otherwise empty limit and rule columns.
				if badgeX < 20 {
					badgeX = down - rateW - width(badge) - 1
				}
			}
			if temporary {
				s.target(badgeX, yy, width(badge), 1, "udp-open", 0, "review")
			} else {
				s.target(badgeX, yy, width(badge), 1, "review", 0, m.pending[pending].ID)
			}
			s.put(badgeX, yy, badge, amber, back, true)
		}
		s.right(down, yy, row.rateText(row.rate.down, rateW), cyan, back, false)
		s.right(up, yy, row.rateText(row.rate.up, rateW), lime, back, false)
		if row.kind == protocolRow {
			branch := "╰─ "
			if i := start + j + 1; i < len(m.tree.rows) && m.tree.rows[i].kind == protocolRow {
				branch = "├─ "
			}
			s.put(6, yy, branch+row.proto, cyan, back, focused)
			if count == 0 {
				s.put(13, yy, row.state, stateInk(row.state), back, focused)
				s.put(23, yy, clip(countLabel(row.sockets, "socket"), down-rateW-24), muted, back, false)
			} else {
				s.put(13, yy, clip(countLabel(row.sockets, "socket"), badgeX-14), muted, back, false)
			}
			continue
		}
		if row.kind.group() {
			marker := "[+]"
			if m.expanded(row.kind) {
				marker = "[-]"
			}
			label := row.state
			if label == "" {
				label = countLabel(row.sockets, "socket")
			}
			s.put(2, yy, marker, lime, back, true)
			if count > 0 && badgeX < 6+width(row.name+" · "+label)+1 {
				s.put(6, yy, clip(row.name, badgeX-7), cyan, back, true)
				at := badgeX + width(badge) + 2
				s.put(at, yy, clip(label, down-rateW-1-at), muted, back, false)
			} else {
				s.put(6, yy, clip(row.name+" · "+label, down-rateW-7), cyan, back, true)
			}
			s.target(2, yy, 3, 1, "branch", 0, row.id)
			continue
		}
		if row.kind == networkRow || row.kind == closingRow || row.app.Key == "" && row.kind == applicationRow {
			label := row.name
			if row.kind == applicationRow {
				label = row.proto
			}
			s.put(5, yy, clip(label+" · "+countLabel(row.sockets, "socket"), down-rateW-6), text, back, focused)
			continue
		}
		for _, x := range []int{in, out} {
			value, ink := row.saved.cell(x == in, ruleW)
			s.put(x, yy, value, ink, back, focused)
		}
		if row.kind == inactiveRow {
			s.put(5, yy, clip(fmt.Sprintf("%s · UID %d", row.name, row.uid), in-6), muted, back, focused)
			continue
		}
		if row.kind == applicationRow {
			for i, x := range columns[:5] {
				s.target(x, yy, columns[i+1]-x, 1, "app", i+1, row.id)
			}
		}
		indent := min(5, max(name, flow-9))
		if count > 0 && badgeX < flow {
			indent = name
		}
		if len(row.protocols) > 0 {
			marker := "[+]"
			if m.appExpanded(row) {
				marker = "[-]"
			}
			indent = min(5, max(2, flow-12))
			if flow < 13 {
				marker = marker[1:2]
			}
			s.put(indent, yy, marker, lime, back, true)
			s.target(indent, yy, len(marker), 1, "branch", 0, row.id)
			indent += len(marker) + 1
		}
		endName := flow - 1
		if count > 0 && badgeX < flow {
			endName = badgeX
			if endName-indent > width(row.name) {
				endName--
			}
		}
		s.put(indent, yy, clip(row.name, endName-indent), ink, back, focused || matchesCard)
		if flow != priority {
			s.put(flow, yy, row.proto, muted, back, false)
		}
		if flow+5 < priority && count == 0 {
			s.put(flow+5, yy, row.state, stateInk(row.state), back, false)
		}
		if row.kind == pendingRow {
			continue
		}
		l, _ := m.limits.lookup(row, now)
		p, u, d, ink := l.labels(m.limits.support, limitW)
		s.put(priority, yy, p, ink, back, focused)
		s.right(ul, yy, u, limitInk(u, lime), back, focused)
		s.right(dl, yy, d, limitInk(d, cyan), back, focused)
		if focused && !m.paneFocus && m.column != rowField {
			left, right := columns[m.column-1], columns[m.column]
			for i := left; i < right-1; i++ {
				c := &s.cells[yy*s.w+i]
				c.fg, c.back, c.bold = inset, cyan, true
			}
			s.put(left-1, yy, "›", cyan, back, true)
		}
	}
}
