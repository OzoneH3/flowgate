package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/uploadshape"
)

type infoLine struct {
	left, right string
	key         string
	ink         color
	heading     bool
	share       *float64
}

type infoPanel struct {
	w     int
	lines []infoLine
	total rate
}

func (p *infoPanel) line(s string, ink color) {
	for _, v := range wrap(s, p.w) {
		p.lines = append(p.lines, infoLine{left: v, ink: ink})
	}
}

func (p *infoPanel) section(name string) {
	p.lines = append(p.lines, infoLine{left: name, ink: cyan, heading: true})
}

// Compare the selected application's current sample with the same direction
// in the aggregate. An idle link has no defined share.
func (p *infoPanel) share(label string, part, total float64, known bool, ink color) {
	if !known || !(total > 0 && part >= 0 && part <= total) {
		p.field(label, "—", muted)
		return
	}
	fraction := part / total
	value := fmt.Sprintf("%.0f%%", 100*fraction)
	if fraction > 0 && fraction < .01 {
		value = "<1%"
	} else if fraction > .99 && fraction < 1 {
		value = ">99%"
	}
	p.lines = append(p.lines, infoLine{left: label, right: value, ink: ink, share: &fraction})
}

func (p *infoPanel) field(label, v string, ink color) {
	if width(label)+width(v)+1 > p.w {
		p.line(label, muted)
		p.line(v, ink)
		return
	}
	p.lines = append(p.lines, infoLine{left: label, right: v, ink: ink})
}

// Summarize only fresh per-socket observations. A rule or an open socket
// alone is never evidence that a packet used the UDP fast path.
func (r *appRow) fastPath(now time.Time) (string, color) {
	idle, unknown, normal := false, len(r.fast) == 0, false
	for _, f := range r.fast {
		switch {
		case f == nil || now.Sub(f.SampledAt) > 3*time.Second || f.SampledAt.After(now.Add(time.Second)):
			unknown = true
		case f.State == "in_use":
			return "In use", lime
		case f.State == "authorized":
			idle = true
		case f.State == "inactive":
			normal = true
		case f.State != "unsupported":
			unknown = true
		}
	}
	switch {
	case idle:
		return "Grant idle", cyan
	case unknown:
		return "Unknown", muted
	case normal:
		return "Normal path", text
	default:
		return "Unsupported", muted
	}
}

func bytesLabel(value string) string {
	v, err := strconv.ParseUint(value, 10, 64)
	return speed(float64(v), err == nil)
}

func (p *infoPanel) limits(row *appRow, v *limitView, now time.Time) {
	l, status := v.lookup(row, now)
	if l != nil && (l.internet.Application != "" || l.local.Application != "") {
		p.section("Traffic · all networks")
	} else {
		p.section("Traffic settings")
	}
	if row.app.Kind == "wine" {
		p.line("Wine · TCP only · UDP unsupported", amber)
		if row.proto == "UDP" {
			p.line("No UDP handle renewal proof", muted)
		}
		if row.wineSetting {
			p.line("Application identity verified", text)
		}
		if row.proto == "UDP" || row.sockets == 0 {
			p.line("Waiting for verified TCP", muted)
		}
	}
	if l == nil {
		p.line(status, muted)
		return
	}
	if status != "Configured" {
		p.field("Controller", status, amber)
	} else if v.known != "" {
		state := v.known
		if state == "Active" && l.expired {
			state = "Unknown"
		}
		p.field("Known sockets", state, muted)
	}
	// Each network lists only explicit settings. Missing directions must
	// not imply that the application-wide limit is disabled in this zone.
	for i, c := range []uploadshape.Cap{l.all, l.internet, l.local} {
		if i != 0 {
			if c.Application == "" {
				continue
			}
			if c.Scope == "internet" {
				p.section("Internet")
			} else {
				p.section("Local network")
			}
		}
		if c.StoredOnly {
			p.line("Saved only", amber)
		}
		if i == 0 || c.TrafficPriority != "" {
			name, ink := priorityLabel(c.TrafficPriority)
			if !v.support.priority {
				name, ink = "Unavailable", muted
			} else if name != "Normal" && !c.StoredOnly {
				name += " · " + v.budget
			}
			p.field("Priority", name, ink)
			if l.reporting && c.TrafficPriority != "" && !c.StoredOnly && v.support.priority {
				for _, d := range []struct {
					name, dir string
					budget    uint64
				}{{"UL", "upload", v.config.UploadBudget}, {"DL", "download", v.config.DownloadBudget}} {
					state := "Unknown"
					if d.budget == 0 {
						state = "Inactive · no budget"
					} else {
						for _, e := range l.priorities {
							if e.Direction != d.dir || e.Scope != c.Scope {
								continue
							}
							state = e.State
							if state == "Active" && l.expired {
								state = "Unknown"
							}
							if state == "Active" {
								state = "Active · scheduled"
							}
							if state == "Idle" {
								state = "Waiting for sockets"
							}
						}
					}
					p.field(d.name+" priority", state, text)
				}
			}
		}
		if i == 0 || c.BitsPerSecond != 0 {
			p.limit("Upload limit", c.BitsPerSecond, lime)
			p.enforcement(l, c.Scope, "upload")
		}
		if !v.support.download && i == 0 {
			p.field("Download limit", "Unavailable", muted)
		} else if v.support.download && (i == 0 || c.DownloadBitsPerSecond != 0) {
			p.limit("Download limit", c.DownloadBitsPerSecond, cyan)
			p.enforcement(l, c.Scope, "download")
		}
	}
}

func (p *infoPanel) limit(label string, bits uint64, ink color) {
	if bits == 0 {
		p.field(label, "Off", muted)
	} else {
		p.field(label, megabits(bits)+" Mbit/s", ink)
	}
}

func (p *infoPanel) properties(row *appRow, v *limitView, now time.Time) {
	if row.kind.group() || row.kind == networkRow || row.kind == closingRow {
		if row.state != "" {
			p.line(row.state, text)
		}
		if row.kind != inactiveGroup {
			p.field("Sockets", strconv.Itoa(row.sockets), text)
			p.field("Down/s", speed(row.rate.down, row.rate.known), cyan)
			p.field("Up/s", speed(row.rate.up, row.rate.known), lime)
		}
		p.section("Overview")
		p.line(row.summary, text)
		if row.kind.group() {
			p.line("Space to expand or collapse", muted)
		}
		return
	}
	if row.kind == pendingRow {
		p.field("Pending", fmt.Sprintf("UID %d", row.uid), amber)
		p.line(row.summary, text)
		p.line("o to review the request", cyan)
		p.savedRules(row)
		return
	}
	if row.kind == inactiveRow {
		p.field("Not running", fmt.Sprintf("UID %d", row.uid), text)
		p.line(row.summary, text)
		p.line("Stored rules only · no observed running instance", muted)
		p.savedRules(row)
		return
	}
	if len(row.protocols) > 0 {
		tcp, udp := row.protocols[0], row.protocols[1]
		p.field("TCP "+tcp.state, "UDP "+udp.state, stateInk(udp.state))
		if row.partialRate() {
			p.line("+ marks a rate from one protocol only", amber)
		}
	} else {
		p.field(row.proto, row.state, stateInk(row.state))
	}
	if row.app.Key != "" {
		p.field(row.app.Kind, fmt.Sprintf("UID %d", row.uid), text)
	} else {
		p.line("No verified application", amber)
	}
	if row.proto == "UDP" {
		label, ink := row.fastPath(now)
		p.field("Fast path", label, ink)
	}
	if row.kind == protocolRow {
		p.field("Down/s", speed(row.rate.down, row.rate.known), cyan)
		p.field("Up/s", speed(row.rate.up, row.rate.known), lime)
	} else {
		p.limits(row, v, now)
	}
	if row.app.Executable != "" {
		p.section("Program")
		p.line(row.app.Executable, text)
		if row.app.Prefix != "" {
			p.line("Wine prefix", muted)
			p.line(row.app.Prefix, text)
		}
	}
	if len(row.pids) > 0 {
		label := "PID"
		if row.app.Kind == "wine" {
			label = "Windows PID"
		}
		if len(row.pids) > 1 {
			label += "s"
		}
		p.field(label, strings.Join(row.pids, ", "), text)
	}
	if row.usage != nil {
		p.section("Observed bytes")
		p.field("Downloaded", bytesLabel(row.usage.Downloaded), cyan)
		p.field("Uploaded", bytesLabel(row.usage.Uploaded), lime)
	}
	if row.app.Key != "" {
		p.section("Share of sampled traffic")
		known := row.rate.known && p.total.known && !row.partialRate()
		p.share("Down", row.rate.down, p.total.down, known, cyan)
		p.share("Up", row.rate.up, p.total.up, known, lime)
	}
	if row.kind != protocolRow {
		p.savedRules(row)
	}
	p.section("Sockets · " + strconv.Itoa(row.sockets))
	if len(row.protocols) > 0 {
		label, ink := row.fastPath(now)
		p.field("UDP fast path", label, ink)
	}
	if len(row.endpoints) > 0 {
		for _, ep := range row.endpoints {
			p.line(ep, text)
		}
	}
	if row.app.Key != "" {
		p.field("Revision", row.app.Revision, muted)
		p.field("Application key", row.app.Key, muted)
	}
}

func (p *infoPanel) savedRules(row *appRow) {
	p.section("Saved rules")
	if row.saved == nil {
		p.line("Unavailable", muted)
		return
	}
	for _, d := range []*daemon.DirectionPolicy{&row.saved.in, &row.saved.out} {
		direction := "Incoming"
		if d.Direction == "outgoing" {
			direction = "Outgoing"
		}
		if len(d.Rules) == 0 {
			p.field(direction, "Not set", muted)
		}
		for i := range d.Rules {
			ref := &d.Rules[i]
			label := direction
			if ref.Kind != "application" {
				label += " · scoped"
			}
			value, ink := ruleWord(ref)
			if ref.Disabled || ref.Expired {
				value += " · " + ref.Action
			}
			if d.ApplicationRule != nil && ref.ID == d.ApplicationRule.ID && d.ScopedRules > 0 {
				value += fmt.Sprintf(" +%d scoped", d.ScopedRules)
			}
			p.field(label, value, ink)
			p.line(ruleScope(*ref), text)
			if row.kind == inactiveRow {
				if ref.Scope.WineReportedPrefix != "" {
					p.field("Wine prefix", ref.Scope.WineReportedPrefix, text)
				}
				p.field("Revision", ref.Scope.Revision, muted)
				p.field("Rule ID", ref.ID, muted)
			}
		}
	}
}

func (m *model) toggleInfo(row *appRow) {
	m.selected = row.id
	m.hidePane = false
	m.paneFocus = !m.paneFocus
}

func (s *screen) appInfo(m *model, row *appRow, x, w, h int, now time.Time) {
	edge := paneBorder(m.paneFocus)
	s.frame(x, 1, w, h, "", edge, bg)
	s.target(x, 1, w, h, "pane", 0, row.id)
	end := s.inspectorTabs(m, x, 1, w, edge, now)
	if w < s.w {
		if s.borderKey(end, x+w-2, 1, "v", "full", edge, false) == x+w-2 {
			s.caption(x+2, h, "v full", edge, text, true)
			s.put(x+3, h, "v", cyan, bg, true)
			s.target(x+2, h, 8, 1, "key", 0, "v")
		}
	}
	p := infoPanel{w: w - 4, total: m.meter.current()}
	p.properties(row, &m.limits, now)
	available := m.panePage
	m.paneLast = max(0, len(p.lines)-available)
	m.paneScroll = min(m.paneScroll, m.paneLast)
	heading := clip(row.name, p.w)
	s.put(x+2, 2, heading, lime, bg, true)
	s.infoLines(x, 3, p, m.paneScroll, available)
	if len(p.lines) > available {
		hint := "Tab to scroll"
		if m.paneFocus {
			hint = fmt.Sprintf("%d–%d / %d", m.paneScroll+1, m.paneScroll+available, len(p.lines))
		}
		s.footer(x+w-2, h, hint, edge)
	}
}

func (s *screen) infoLines(x, y int, p infoPanel, offset, available int) {
	w := p.w + 4
	for j, l := range p.lines[offset:min(len(p.lines), offset+available)] {
		yy := j + y
		ink := l.ink
		if l.right != "" {
			ink = muted
		}
		s.put(x+2, yy, l.left, ink, bg, l.heading)
		if l.heading {
			n := max(0, p.w-width(l.left)-1)
			s.right(x+w-2, yy, strings.Repeat("─", n), grid, bg, false)
		}
		if l.share != nil {
			n := p.w - 10
			filled := int(*l.share*float64(n) + .5)
			s.put(x+7, yy, strings.Repeat("■", filled), l.ink, bg, false)
			s.put(x+7+filled, yy, strings.Repeat("·", n-filled), grid, bg, false)
		}
		if l.right != "" {
			s.right(x+w-2, yy, l.right, l.ink, bg, true)
		}
		if l.key != "" {
			s.put(x+2, yy, l.key, cyan, bg, true)
			s.target(x+1, yy, w-2, 1, "review-key", 0, l.key)
		}
	}
}
