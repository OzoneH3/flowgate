package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const minWidth, minHeight = 60, 15

func timeLeft(deadline, now time.Time) string {
	left := max(0, deadline.Sub(now))
	seconds := left / time.Second
	if left%time.Second > 0 {
		seconds++
	}
	return strconv.FormatInt(int64(seconds), 10) + "s"
}

func (m *model) render(w, h int, now time.Time) (*screen, bool) {
	s := newScreen(w, h)
	s.theme = m.theme
	w, h = s.w, s.h
	if w < minWidth || h < minHeight {
		s.center(max(h/2-1, 0), "FLOWGATE", lime)
		s.center(h/2, "Resize to 60 × 15 or larger · q quit", muted)
		return s, false
	}
	s.put(0, 0, strings.Repeat("─", w), muted, bg, false)
	s.caption(2, 0, "FLOWGATE", muted, lime, false)
	mode := m.mode
	switch {
	case m.demo:
		mode = "OFFLINE DEMO"
	case !m.live:
		mode = "DISCONNECTED"
	}
	queue := fmt.Sprintf("PENDING %d", len(m.pending))
	queueX := w - width(queue) - 4
	suffix := ""
	if m.live && !m.canDecide && !m.canRules && !m.canShape {
		suffix = " · read-only"
	}
	mode = clip(mode, queueX-16-width(suffix)) + suffix
	s.caption(13, 0, mode, muted, text, false)
	if x := (w - 10) / 2; x >= 16+width(mode) && x+10 < queueX {
		s.caption(x, 0, now.Format("15:04:05"), muted, text, false)
	}
	ink := muted
	if len(m.pending) > 0 {
		ink = amber
	}
	s.caption(queueX, 0, queue, muted, ink, false)
	s.fill(h-1, inset)
	s.fill(h-2, inset)
	if m.help {
		s.help(m)
		return s, false
	}
	if !m.live {
		s.frame(0, 2, w, h-5, "Daemon connection", border, bg)
		s.center(h/2-1, clip(m.offline, w-5), amber)
		s.center(h/2+1, "Reconnecting · no decisions available", muted)
		s.shortcuts("r retry    ? help    q quit")
		if m.note != "" {
			s.center(h-2, m.note, amber)
		}
		return s, false
	}
	// Close the picker on Enter. Keep the pending request for receipt checks
	// and to prevent a repeated key from starting another write.
	if e := m.editor; e != nil && e.stage != writing {
		return s, s.editView(m)
	}
	chartH := max(4, min(9, h/4))
	var lines []string
	if m.card != nil {
		lines = m.reviewLines(w - 4)
		chartH = min(chartH, h-len(lines)-8)
		if chartH < 4 {
			chartH = 0
		}
	}
	if m.card != nil || m.details && m.currentRow() != nil {
		y := 1
		if chartH > 0 {
			s.graphs(w, chartH, m)
			y += chartH
		}
		if m.card != nil {
			return s, s.card(m, y, h-y-2, lines, now)
		}
		s.socketList(m, y, h-y-2)
		s.shortcuts("↑ ↓ scroll    p pending    Esc back    q quit")
	} else {
		s.tabs(m)
		s.target(queueX, 0, width(queue)+2, 1, "tab", int(pendingTab), "")
		if m.tab == activityTab {
			// Give the plots, table and inspector the same origin as before
			// while reserving one terminal line for the navigation bar.
			body := screen{cells: s.cells[w:], w: w, h: h - 1}
			body.dashboard(m, chartH, now)
			for _, hit := range body.hits {
				hit.y++
				s.hits = append(s.hits, hit)
			}
		} else {
			s.page(m, now)
		}
	}
	note, ink := m.meter.label, muted
	if m.demo {
		note = "Simulated traffic only · r reset"
	}
	if m.links.current() != nil {
		note = m.meter.label + " · apps on all interfaces"
		if m.demo {
			note = "Simulated link bytes · app rates cover all interfaces"
		}
	}
	if m.tab != activityTab {
		note = m.pageStatus
	}
	if m.search[m.tab] != "" {
		note = "Filter /" + m.search[m.tab] + " · Esc clears"
	}
	if m.note != "" {
		note, ink = m.note, amber
	}
	if m.editor != nil {
		s.fill(h-1, inset)
		s.center(h-1, "Waiting for the daemon · no automatic retry", text)
	}
	if m.searching {
		note, ink = "/ "+m.search[m.tab]+"_", cyan
		if width(note) > w-2 {
			note = "…" + string([]rune(note)[width(note)-w+3:])
		}
		s.fill(h-1, inset)
		s.shortcuts("Enter keep    Ctrl+U clear    Esc cancel")
	}
	s.put(1, h-2, clip(note, w-2), ink, inset, false)
	return s, false
}

func (s *screen) socketList(m *model, y, h int) {
	row := m.currentRow()
	s.frame(0, y, s.w, h, row.name+" · "+countLabel(row.sockets, "socket"), cyan, bg)
	id := "Unattributed · no verified application"
	if row.kind == networkRow || row.kind == closingRow {
		id = row.summary
	} else if row.app.Key != "" {
		id = fmt.Sprintf("%s · user %d · %s", row.app.Kind, row.uid, row.app.Executable)
		if row.app.Executable == "" {
			id += row.app.Key
		}
		if row.app.Prefix != "" {
			id += " · prefix " + row.app.Prefix
		}
	}
	// Local comes first for both incoming and outgoing connections. Allow
	// long executable paths and Wine prefixes to scroll with the endpoints.
	lines := wrap(row.proto+"  /  "+id, s.w-4)
	header := len(lines)
	if len(row.endpoints) > 0 {
		lines = append(lines, "Local endpoint  /  Remote endpoint  /  State")
	}
	for _, ep := range row.endpoints {
		lines = append(lines, wrap(ep, s.w-4)...)
	}
	if len(row.endpoints) == 0 {
		lines = append(lines, "No open sockets in the latest sample.")
	}
	n := h - 2
	m.scroll = min(m.scroll, max(0, len(lines)-n))
	for i, line := range lines[m.scroll:min(len(lines), m.scroll+n)] {
		c := muted
		if m.scroll+i == header {
			c = cyan
		}
		if m.scroll+i < header {
			c = text
		}
		s.put(2, y+1+i, line, c, bg, m.scroll+i < header)
	}
}

func wrap(v string, w int) []string {
	var out []string
	line := []rune(clean(v))
	for len(line) > w {
		n := w
		for i := w; i >= w/2; i-- {
			if line[i] == ' ' {
				n = i
				break
			}
		}
		out = append(out, string(line[:n]))
		line = line[n:]
		if len(line) > 0 && line[0] == ' ' {
			line = line[1:]
		}
	}
	return append(out, string(line))
}

func (s *screen) help(m *model) {
	s.frame(0, 2, s.w, s.h-5, "Keyboard", cyan, bg)
	if m.live && m.card == nil && m.editor == nil {
		s.borderKey(13, s.w-2, 2, "?", "back", cyan, false)
	}
	lines := []string{
		"1–6   Activity, Rules, Pending, Log, Statistics, Settings",
		"/     Search the current list · Esc clears the filter",
		"s S   Sort next / reverse · a toggles active only",
		"↑ ↓   Select application or scroll through sockets",
		"Space Expand or collapse a group or app · Enter also toggles",
		"Enter Open sockets on a TCP or UDP row",
		"Home  First row · End jumps to the last row",
		"Tab   Focus app details · ↑ ↓ or PgUp/PgDn to scroll",
		"v     Full-width Activity or split with app details",
		"g     Auto scales each graph · Sync shares one peak",
		"[ ]   Previous / next interface for the graph only",
		"← →   Select setting · Enter edits or opens sockets",
		"Enter Save a setting and close · Esc cancels",
		"Click a row or border shortcut · double-click opens",
		"Click a column to sort · wheel scrolls",
		"t     Cycle color theme for this session",
		"p     Review pending requests · Tab switches request",
		"← →   Choose Later, Allow once or Deny once",
		"Enter Confirm the highlighted choice",
		"Esc   Go back without a decision",
		"r     Refresh live data or reset the offline demo",
		"q     Quit · the desktop remains available",
		"",
		"P     Traffic priority · H high, N normal, L low",
		"UL DL Upload / download limits · M = Mbit/s",
		"Zone  Network only · + adds zones · ~ rounded",
		"IR OR Incoming / outgoing rules · +N scoped rules",
		"Alw / Blk / Scp mean Allow / Block / Scoped.",
		"? means unavailable. Unset means no app-wide rule.",
		"Rates use sampled TCP payload and UDP API bytes.",
		"Graph peaks and averages use visible samples.",
		"App shares use the latest sampled total per direction.",
		"Partial counts can miss traffic. A dash means no rate.",
		"An approved request does not confirm delivery.",
	}
	m.helpOffset = min(m.helpOffset, max(0, len(lines)-(s.h-7)))
	for j, v := range lines[m.helpOffset:] {
		if j >= s.h-7 {
			break
		}
		s.put(2, 3+j, clip(v, s.w-4), text, bg, false)
	}
	s.shortcuts("↑ ↓ scroll    ? or Esc back    q quit")
}

func (m *model) reviewLines(w int) []string {
	e := *m.card
	a, uid, ok := subject(e)
	lines := []string{}
	add := func(v string) { lines = append(lines, wrap(v, w)...) }
	if ok {
		add(fmt.Sprintf("%s  /  %s  /  user %d", a.Name, a.Kind, uid))
		add("Program   " + strconv.QuoteToASCII(a.Executable))
		if a.Prefix != "" {
			add("Prefix    " + strconv.QuoteToASCII(a.Prefix))
		}
	} else {
		add("Unidentified application")
	}
	add("Local     " + e.Flow.Local.String())
	add("Remote    " + e.Flow.Remote.String())
	if e.LocalPeer != nil {
		add("Local connection · decide this direction only.")
	}
	if e.Attribution.ReportedWine != nil {
		add("Wine report · " + e.Permission)
	} else {
		add(e.ScopePreviews["once"])
	}
	return lines
}

func (s *screen) card(m *model, y, h int, lines []string, now time.Time) bool {
	e := m.card
	w := s.w
	title := fmt.Sprintf("Connection permission  %d/%d", m.cardIndex()+1, len(m.pending))
	s.frame(0, y, w, h, title, cyan, panel)
	timer := timeLeft(e.Deadline, now)
	s.caption(w-width(timer)-4, y, timer, cyan, amber, false)
	s.put(2, y+1, clip("#"+e.ID, min(25, w-25)), muted, panel, false)
	s.right(w-2, y+1, strings.ToUpper(e.Flow.Direction)+"  /  "+strings.ToUpper(e.Flow.Protocol), cyan, panel, true)
	fits := len(lines) <= h-5
	for i, line := range lines {
		if i >= h-5 {
			break
		}
		c := text
		if i > 0 {
			c = muted
		}
		s.put(2, y+2+i, line, c, panel, i == 0)
	}
	why := m.restriction()
	if !fits {
		why = "Enlarge the terminal to see the full request"
	}
	items := []string{" Later ", " Allow once ", " Deny once "}
	x := (w - 39) / 2
	for i, label := range items {
		c, b := text, inset
		if i != 0 && (!fits || !m.canDecide || m.sent[e.ID] || i == 1 && !allowOnce(*e)) {
			c = muted
		}
		if i == m.choice {
			if i == 0 {
				b = cyan
			} else if why != "" {
				b = muted
			} else if i == 1 {
				b = lime
			} else {
				b = red
			}
			c = inset
			label = "[" + label[1:len(label)-1] + "]"
		}
		s.put(x, y+h-2, label, c, b, i == m.choice)
		x += len(label) + 4
	}
	note, ink := "Only this request · no saved rule", muted
	if m.demo {
		note = "Simulation only · no firewall changes"
	}
	if why != "" {
		note, ink = why, amber
	}
	s.center(s.h-2, note, ink)
	s.shortcuts("← → choose   Enter confirm   Tab next   Esc back   q quit")
	return fits
}
