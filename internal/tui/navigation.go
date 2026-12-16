package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type tab int

const (
	activityTab tab = iota
	rulesTab
	pendingTab
	logTab
	statsTab
	settingsTab
	tabCount
)

var tabTitles = [...]string{"Activity", "Rules", "Pending", "Decision Log", "Statistics", "Settings"}

var shortTitles = [...]string{"Act", "Rules", "Pending", "Log", "Stats", "Settings"}

type field int

const (
	rowField field = iota
	priorityField
	uploadField
	downloadField
	incomingField
	outgoingField
)

var fieldNames = [...]string{"Application", "Priority", "Upload limit", "Download limit", "Incoming rule", "Outgoing rule"}

type sortKey int

const (
	sortTraffic sortKey = iota
	sortName
	sortProto
	sortState
	sortPriority
	sortUpload
	sortDownload
	sortIn
	sortOut
	sortDown
	sortUp
)

var sortNames = [...]string{"Traffic", "Name", "Flow", "State", "Priority", "UL", "DL", "IR", "OR", "Down", "Up"}

type navigation struct {
	lastClick                        target
	clickedAt                        time.Time
	tab                              tab
	theme                            int
	noMouse, noColor                 bool
	sourceApps                       []appRow
	column                           field
	order                            sortKey
	reverse, active                  bool
	syncScale                        bool
	searching                        bool
	search                           [tabCount]string
	original                         string
	cursor                           [tabCount]string
	pageOffset, pageSize, helpOffset int
}

func (m *model) switchTo(t tab) {
	if m.tab != t {
		m.nextPage = time.Time{}
		m.pageErr = ""
	}
	m.tab = t
	m.paneFocus, m.details = false, false
	m.column, m.pageOffset = 0, 0
	m.note = ""
}

func (m *model) searchKey(key string) {
	v := &m.search[m.tab]
	switch key {
	case "enter":
		m.searching = false
	case "esc":
		*v = m.original
		m.searching = false
	case "backspace":
		_, n := utf8.DecodeLastRuneInString(*v)
		*v = (*v)[:len(*v)-n]
	case "clear":
		*v = ""
	default:
		if utf8.RuneCountInString(key) == 1 && len(*v) < 120 {
			*v += key
		} else {
			return
		}
	}
	m.pageOffset = 0
	if m.tab == activityTab {
		m.filterApps()
	}
}

func matches(find string, values ...string) bool {
	if find == "" {
		return true
	}
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), find) {
			return true
		}
	}
	return false
}

func (m *model) appMatches(a *appRow, find string) bool {
	if m.active && a.state != "Active" {
		return false
	}
	if find == "" {
		return true
	}
	if len(a.protocols) > 0 {
		return slices.ContainsFunc(a.protocols, func(part *appRow) bool { return m.appMatches(part, find) })
	}
	if a.app.Key == "" && matches(find, "Unidentified") {
		return true
	}
	if matches(find, a.name, a.proto, a.state, a.app.Key, a.app.Executable, a.app.Kind, a.app.Prefix) || matches(find, a.pids...) || matches(find, a.endpoints...) {
		return true
	}
	in, _ := a.saved.label(true, false)
	out, _ := a.saved.label(false, false)
	return matches(find, in, out, strconv.FormatUint(uint64(a.uid), 10))
}

func (m *model) sortArrow() string {
	if m.reverse != (m.order == sortName || m.order == sortState || m.order == sortProto || m.order == sortIn || m.order == sortOut) {
		return "↑"
	}
	return "↓"
}

func (m *model) filterApps() {
	find := strings.ToLower(m.search[activityTab])
	var parent string
	if row := m.currentRow(); row != nil && row.kind == protocolRow {
		parent = strings.TrimSuffix(row.id, "/"+row.proto)
	}
	m.apps = m.apps[:0]
	for i := range m.sourceApps {
		if m.appMatches(&m.sourceApps[i], find) {
			m.apps = append(m.apps, m.sourceApps[i])
		}
	}
	m.pendingRows(find)
	if m.order != sortTraffic || m.reverse {
		slices.SortStableFunc(m.apps, func(a, b appRow) int {
			n := m.compareApps(a, b)
			if m.reverse {
				return -n
			}
			return n
		})
	}
	m.buildTree(find)
	if parent != "" && m.rowIndex() < 0 {
		m.selected, m.details, m.paneScroll = parent, false, 0
	}
	m.checkSelection()
}

func (m *model) compareApps(a, b appRow) int {
	switch m.order {
	case sortName:
		return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
	case sortProto:
		return strings.Compare(a.proto, b.proto)
	case sortState:
		return strings.Compare(a.state, b.state)
	case sortIn, sortOut:
		x, _ := a.saved.label(m.order == sortIn, false)
		y, _ := b.saved.label(m.order == sortIn, false)
		return strings.Compare(x, y)
	case sortPriority, sortUpload, sortDownload:
		value := func(row appRow) int64 {
			l, _ := m.limits.lookup(&row, m.updated)
			if l == nil {
				return -1
			}
			switch m.order {
			case sortUpload:
				return int64(l.all.BitsPerSecond)
			case sortDownload:
				return int64(l.all.DownloadBitsPerSecond)
			default:
				if l.all.TrafficPriority == "low" {
					return 1
				}
				if l.all.TrafficPriority == "high" {
					return 3
				}
				return 2
			}
		}
		return cmp.Compare(value(b), value(a))
	case sortDown:
		return cmp.Compare(b.rate.down, a.rate.down)
	case sortUp:
		return cmp.Compare(b.rate.up, a.rate.up)
	}
	return cmp.Compare(b.rate.up+b.rate.down, a.rate.up+a.rate.down)
}

func (m *model) changeSort(by sortKey) {
	m.reverse = m.order == by && !m.reverse
	m.order = by
	m.filterApps()
}

func (s *screen) tabs(m *model) {
	titles := tabTitles
	if s.w < 80 {
		titles = shortTitles
	}
	s.fill(1, inset)
	x := 1
	if s.w == minWidth {
		x = 0
	}
	for i, title := range titles {
		fg, back := muted, inset
		label := fmt.Sprintf(" %d %s ", i+1, title)
		if tab(i) == m.tab {
			fg, back = inset, cyan
			label = "[" + label[1:len(label)-1] + "]"
		}
		s.put(x, 1, label, fg, back, true)
		if tab(i) != m.tab {
			s.put(x+1, 1, strconv.Itoa(i+1), cyan, inset, true)
		}
		s.target(x, 1, width(label), 1, "tab", i, "")
		x += width(label) + 1
	}
	right := s.w - 2
	for _, control := range []struct{ key, name string }{{"?", "help"}, {"t", "theme"}} {
		label := control.key + " " + control.name
		if right-width(label) < x || control.key == "t" && (m.noColor || m.review.remember) {
			continue
		}
		right -= width(label)
		s.put(right, 1, label, text, inset, false)
		s.put(right, 1, control.key, cyan, inset, true)
		s.target(right, 1, width(label), 1, "key", 0, control.key)
		right -= 3
	}
}

func (m *model) navKey(key string, now time.Time) bool {
	if len(key) == 1 && key[0] >= '1' && key[0] < '1'+byte(tabCount) {
		m.switchTo(tab(key[0] - '1'))
		return true
	}
	switch key {
	case "p":
		m.openCard(0)
		return true
	case "o":
		if m.tab == activityTab && !m.details {
			if row := m.currentRow(); row != nil && row.kind == unidentifiedGroup && m.temporary.pending(now) {
				m.openUDP("review")
				return true
			}
			if i := m.pendingFor(m.currentRow()); i >= 0 {
				m.openCard(i)
			} else {
				m.note = "No matching request for this application"
			}
			return true
		}
	case "r":
		if m.demo {
			m.resetDemo(now)
		} else {
			m.nextPage = time.Time{}
			m.limits.next = time.Time{}
		}
		return true
	case "t":
		m.cycleTheme(1)
		return true
	case "/":
		if !m.details && m.tab != settingsTab {
			m.searching = true
			m.original = m.search[m.tab]
			m.note = ""
		}
		return true
	case "esc":
		if !m.details && !m.paneFocus && m.column == 0 && m.search[m.tab] != "" {
			m.search[m.tab] = ""
			m.pageOffset = 0
			if m.tab == activityTab {
				m.filterApps()
			}
			return true
		}
	}
	if m.tab != activityTab {
		m.pageKey(key, now)
		return true
	}
	if m.details {
		return false
	}
	switch key {
	case "g":
		m.syncScale = !m.syncScale
	case "[", "]":
		if len(m.links.devices) == 0 {
			m.note = "Interface counters unavailable · showing all interfaces"
			return true
		}
		m.note = ""
		m.links.cycle(key == "]")
	case "a":
		m.active = !m.active
		m.filterApps()
	case "s":
		m.changeSort((m.order + 1) % sortKey(len(sortNames)))
	case "S":
		m.changeSort(m.order)
	case "v":
		m.hidePane = !m.hidePane
		m.paneFocus = false
	case "right":
		if row := m.currentRow(); row != nil && row.kind == applicationRow && row.app.Key != "" && !m.paneFocus {
			m.selected = row.id
			m.column = min(m.column+1, outgoingField)
		}
	case " ":
		if row := m.currentRow(); row != nil && row.expandable() {
			m.toggleGroup(row)
		}
	case "left":
		if m.paneFocus {
			m.paneFocus = false
		} else {
			m.column = max(m.column-1, rowField)
		}
	case "esc":
		if m.paneFocus || m.column == rowField {
			return false
		}
		m.column = 0
	case "enter":
		if m.paneFocus || m.column == rowField {
			return false
		}
		if row := m.currentRow(); row != nil && row.kind == applicationRow {
			m.editApp(*row, m.column, now)
		}
	default:
		return false
	}
	return true
}

func (m *model) cycleTheme(delta int) {
	if m.noColor {
		m.note = "Colors disabled · restart without --no-color or NO_COLOR"
		return
	}
	m.theme = (m.theme + len(themes) + delta) % len(themes)
	m.note = "Theme · " + themes[m.theme].name
}
