package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	udp "flowgate/internal/temporaryudp"
)

func udpTime(d time.Duration) string {
	n := int((d + time.Second - 1) / time.Second)
	if n >= 60 {
		return fmt.Sprintf("%d:%02d", n/60, n%60)
	}
	return fmt.Sprintf("%ds", max(0, n))
}
func udpRowID(id string) string { return "temporary-udp/" + id }
func (u *temporaryPanel) hasQuestion() bool {
	return u.state != nil && u.state.Review != nil && u.state.Review.State == "pending"
}
func (m *model) totalPending(now time.Time) int {
	if m.temporary.pending(now) {
		return len(m.pending) + 1
	}
	return len(m.pending)
}
func (m *model) udpFirst(now time.Time) bool {
	return m.temporary.pending(now) && (len(m.pending) == 0 || m.temporary.left(m.temporary.state.Review.EndNS, now) < m.pending[0].Deadline.Sub(now))
}

// Mouse tabs, shortcuts and their labels must offer the same operations.
// Inventory and history may still be available when setup is disabled.
func (u *temporaryPanel) canVisit(id string) bool {
	s := u.state
	if id == "home" {
		return true
	}
	if s == nil || u.problem != "" {
		return false
	}
	switch id {
	case "review":
		return s.Review != nil
	case "active":
		return slices.Contains(s.Actions, "permissions")
	case "history":
		return slices.Contains(s.Actions, "outcomes")
	case "watch", "advance", "auto":
		if !s.Available || s.Features == nil || len(s.Attachments) == 0 || s.Review != nil {
			return false
		}
		if id == "advance" {
			return slices.Contains(s.Actions, "preview")
		}
		if id == "auto" {
			return u.link != nil && u.link.auto && s.AutoReview == nil && slices.Contains(s.Actions, "auto-review")
		}
		return slices.Contains(s.Actions, "watch")
	}
	return false
}

func (u *temporaryPanel) navigate(id string) {
	if u.action != nil || u.state == nil || !u.canVisit(id) {
		return
	}
	u.show(id)
	switch id {
	case "history":
		u.queue("outcomes", udp.Request{After: "0"}, "")
	case "active":
		u.queue("permissions", udp.Request{}, "")
	}
}

type udpSheet struct {
	infoPanel
	ids    map[int]string
	fields []string
}

func (p *udpSheet) control(id, label, value string, ink color) {
	start := len(p.lines)
	p.field("  "+label, value, ink)
	for i := start; i < len(p.lines); i++ {
		p.ids[i] = id
	}
	p.fields = append(p.fields, id)
}
func (p *udpSheet) button(id, label string, ink color) {
	p.control(id, label, "›", ink)
}
func (p *udpSheet) scope(q udp.Scope) {
	addr := q.Peer
	if q.Target == "one-port" {
		addr = "Any address in zone"
	}
	p.field("Destination", fmt.Sprintf("%s · UDP %d", addr, q.Port), amber)
	p.field("This network only", udpNetwork(q.Attachment, q.Zone), text)
	p.field("Accounts", "All on this computer", text)
	check := policyTitle(q.Policy)
	if q.Policy == "informed" {
		check = "Incomplete identity accepted"
	}
	p.field("Policy", check, text)
	duration := time.Millisecond * time.Duration(q.DurationMS)
	label := duration.String()
	if duration > 0 && duration%time.Second == 0 {
		label = durationLabel(int64(duration / time.Second))
	}
	p.field("Duration", label, lime)
	p.field("Replies", "Sending socket only · "+udpTime(time.Duration(q.ReplyIdleMS)*time.Millisecond)+" idle", text)
}
func udpNetwork(a udp.Attachment, zone string) string {
	name := a.Interface
	if a.Network != a.Interface && a.Network != "" {
		name = a.Network + " / " + a.Interface
	}
	if zone == "" {
		return name
	}
	return name + " · " + zone
}
func policyTitle(v string) string {
	if v == "informed" {
		return "Accept hidden risk"
	}
	if v == "positive-clearance" {
		return "Rule out restrictions first"
	}
	return v
}
func (p *udpSheet) effect(original string, retained int, cutoff time.Duration, retry bool) {
	switch {
	case original == "no-live-question":
		p.line("Advance · future sends only. No held packet.", text)
	case original == "peer-window-unknown":
		p.line("Original packet window unknown for this peer. A retry may be needed.", amber)
	case original == "first-window-open" && cutoff > 0:
		p.field("First packet window", udpTime(cutoff), amber)
		p.line("First held packet may proceed. Later packets can have different deadlines.", text)
	case original == "first-window-open":
		p.line("First window closed. Refresh before approving. The app may need to retry.", amber)
	case original == "original-window-ended" || original == "no-longer-held" || original == "no-held-original":
		p.line("First packet unavailable. The app must retry. Other packets have separate deadlines.", amber)
	case retry || original == "retry-required":
		p.line("Original discarded · future sends only. The app must retry.", amber)
	default:
		p.line("Original · "+udpReason(original), amber)
	}
	if retained > 0 {
		p.field("Held across review", strconv.Itoa(retained), amber)
	}
}

var udpFlags = map[string]string{
	"machine_acknowledged":     "All accounts on this computer",
	"hidden_risk_acknowledged": "Accept possible hidden Block or Ask",
	"changing_acknowledged":    "Any address in this zone on this port",
	"future_acknowledged":      "The app may need to retry",
	"duration_chosen":          "Use the selected duration",
}

func (p *udpSheet) confirm(u *temporaryPanel, now time.Time) {
	v := u.preview
	p.section("Permission scope")
	p.scope(v.Scope)
	p.section("Packet effects")
	p.effect(v.Original, v.Retained, u.left(v.FirstCutoffNS, now), v.RetryRequired)
	p.line("Only eligible unidentified sends. No automatic resend or delivery guarantee.", text)
	p.section("Important restrictions")
	p.line(v.Notice, text)
	// The v1 fields above and the unabridged notice cover these warnings.
	// Keep any additional daemon warnings visible, even on an older client.
	for _, w := range v.Warnings {
		switch w {
		case "machine_wide", "current_attachment_only", "same_socket_after_send",
			"no_resend", "delivery_unconfirmed", "hidden_restriction_possible",
			"positive_clearance_required", "changing_addresses", "original_not_assured":
			continue
		default:
			p.line(udpReason(w), amber)
		}
	}
	p.section("Required acknowledgements")
	for _, k := range v.Requires {
		box := "[ ]"
		color := amber
		if b := u.flag(k); b != nil && *b {
			box = "[x]"
			color = lime
		}
		p.control(k, box+" "+udpFlags[k], "", color)
	}
	p.button("edit", "Edit scope", cyan)
	if u.validPreview(now) == 0 {
		p.button("confirm", "Refresh preview", amber)
	} else {
		p.button("confirm", "Confirm temporary Allow", lime)
	}
}
func (p *udpSheet) setup(u *temporaryPanel, now time.Time) {
	s, d := u.state, u.input
	f := s.Features
	if f == nil || !u.fresh(now) || !s.Available {
		return
	}
	if u.page == "review" {
		r := s.Review
		if r == nil {
			return
		}
		p.section("Unidentified · outgoing UDP")
		if r.Automatic {
			p.line("Automatic question · Block by default", amber)
		}
		p.field("Network", udpNetwork(r.Attachment, r.Zone), text)
		p.field("Policy", policyTitle(r.Policy), text)
		if r.State == "waiting" {
			port := "First observed"
			if r.Port != 0 {
				port = strconv.Itoa(int(r.Port))
			}
			p.field("Service port", port, amber)
			p.field("Watch mode", r.Mode, cyan)
			p.line("Waiting for eligible traffic. Watching grants no permission.", muted)
			return
		}
		p.field("Flows", fmt.Sprintf("%d · %s", r.FlowCount, r.Mode), text)
		if len(r.Flows) > 0 {
			flow := r.Flows[0]
			p.line(flow.Local+" → "+flow.Remote, text)
			p.line(udpReason(flow.Reason), amber)
		}
		original := r.Original
		if d.target == "exact" && len(r.Peers) > 1 {
			original = "peer-window-unknown"
		}
		p.effect(original, r.Retained, u.left(r.FirstCutoffNS, now), r.RetryRequired)
		if !u.pending(now) || !slices.Contains(r.Actions, "preview") {
			return
		}
		p.section("Temporary scope")
		p.field("Service port", strconv.Itoa(int(r.Port)), text)
	} else {
		title := "Watch for outgoing UDP"
		if u.page == "auto" {
			title = "Automatic reviews"
		}
		if u.page == "advance" {
			title = "Authorize in advance"
		}
		p.section(title)
		p.control("link", "Interface", udpNetwork(d.link, ""), cyan)
		p.control("zone", "Zone", d.zone, cyan)
		p.control("policy", "Policy", policyTitle(d.policy), cyan)
		if d.policy == "informed" {
			p.line("An unidentified app may have a hidden Block or Ask. Known restrictions still apply.", amber)
		} else {
			p.line("Refuse if a restriction could apply.", muted)
		}
		if u.page == "watch" || u.page == "auto" {
			p.control("mode", "First packets", d.mode, cyan)
			if d.mode == "retry-only" {
				p.line("Discard originals. The app must retry after approval.", amber)
			} else {
				p.line("Hold briefly if eligible. Each packet has its own cutoff.", muted)
			}
		}
		if u.page == "auto" {
			p.line("Ask about eligible services on this attachment until stopped, disconnected from this network or protection restarts. No permission is granted.", amber)
			if f.AutoCooldownMS > 0 {
				p.line("After Block, this service stays quiet for "+udpTime(time.Duration(f.AutoCooldownMS)*time.Millisecond)+".", muted)
			}
			p.button("start", "Enable automatic reviews", cyan)
			return
		}
		port := d.port
		if port == "" && u.page == "watch" {
			port = "First observed"
		}
		p.control("port", "Service port", port+"_", text)
		if u.page == "watch" {
			p.line("Clear the port to use the first observed. Watching grants no permission.", muted)
			p.button("start", "Start watch · "+udpTime(time.Duration(f.WatchDurationMS)*time.Millisecond), cyan)
			return
		}
		p.line("No original packet · future sends only.", amber)
	}
	target := "Exact address"
	if d.target == "one-port" {
		target = "Changing addresses"
	}
	p.control("target", "Destination", target, cyan)
	if d.target == "exact" {
		peer := d.peer
		if u.page == "advance" {
			peer += "_"
		}
		p.control("peer", "IPv4 address", peer, text)
	} else {
		p.line("Any eligible address on this port in the selected zone.", amber)
	}
	p.control("duration", fmt.Sprintf("Seconds (%d–%d)", f.MinDurationMS/1000, f.MaxDurationMS/1000), d.duration+"_", lime)
	p.line("All accounts · same-socket replies only. No saved application rule.", amber)
	p.button("preview", "Preview temporary Allow", lime)
	if r := s.Review; r != nil && len(r.Flows) > 1 {
		p.section("Other observed flows")
		for _, flow := range r.Flows[1:] {
			p.line(flow.Local+" → "+flow.Remote, text)
			p.line(udpReason(flow.Reason), muted)
		}
	}
}

func (u *temporaryPanel) sheet(w int, now time.Time) udpSheet {
	p := udpSheet{infoPanel: infoPanel{w: w}, ids: make(map[int]string)}
	s := u.state
	switch {
	case u.problem != "":
		p.line(u.problem, amber)
		return p
	case s == nil && u.link == nil:
		p.line("Temporary UDP requires a supported live administrator connection.", amber)
		return p
	case s == nil:
		p.line("Reading temporary UDP status…", muted)
		return p
	case !s.Available:
		p.line(udpReason(s.Reason), amber)
	case !u.fresh(now):
		p.line("Refreshing · live times unavailable", amber)
		if u.page != "active" {
			return p
		}
	}
	if u.preview != nil && u.fresh(now) && s.Available {
		p.confirm(u, now)
		return p
	}
	switch u.page {
	case "watch", "review", "advance", "auto":
		p.setup(u, now)
	case "active":
		p.button("home", "Temporary UDP controls", cyan)
		p.section("Active · machine-wide UDP")
		if len(s.Permissions) == 0 {
			p.line("No active temporary permissions.", muted)
		}
		for i, q := range s.Permissions {
			remaining := "Checking inventory"
			if d := u.left(q.EndNS, now); d > 0 {
				remaining = udpTime(d) + " left"
			}
			p.field(fmt.Sprintf("Permission %d", i+1), remaining, lime)
			p.scope(q.Scope)
			if slices.Contains(s.Actions, "end") {
				p.button(endKey(q), fmt.Sprintf("End permission %d now", i+1), red)
			}
		}
		p.line("End stops further use of this permission. Packets already released may still arrive.", muted)
	case "history":
		p.section("Outcomes · newest first")
		p.line("Approval does not confirm delivery.", muted)
		if u.gap {
			p.line("Earlier outcomes are unavailable.", amber)
		}
		if u.more {
			p.button("more", "Read next page", cyan)
		}
		if len(u.history) == 0 {
			p.line("No recorded outcomes.", muted)
		}
		for i := len(u.history) - 1; i >= 0; i-- {
			event := u.history[i]
			label := udpReason(event.Code)
			ink := text
			if event.Reason != "" {
				label += " · " + udpReason(event.Reason)
				ink = amber
			}
			if event.Direction != "" {
				label = event.Direction + " · " + label
			}
			p.line("#"+event.Sequence+"  "+label, ink)
		}
	default:
		p.section("Unidentified · outgoing UDP")
		p.line("Temporary access covers every account on this machine. It creates no app rule.", text)
		if u.canVisit("review") {
			p.button("review", "Review · "+s.Review.State, amber)
		}
		if u.canVisit("watch") {
			p.button("watch", "Watch for traffic", cyan)
			p.line("Ask about the first eligible service. Starts at Block.", muted)
		}
		if u.canVisit("advance") {
			p.button("advance", "Authorize in advance", cyan)
			p.line("Choose a destination before the app sends.", muted)
		}
		if s.Available && len(s.Attachments) == 0 {
			p.line("No supported network attachment.", amber)
		}
		p.section("Manage")
		if u.link != nil && u.link.auto {
			if a := s.AutoReview; a != nil {
				p.field("Auto review", udpNetwork(a.Attachment, a.Zone), amber)
				p.line(policyTitle(a.Policy)+" · "+a.Mode, text)
				if slices.Contains(s.Actions, "stop-auto-review") {
					p.button("stop/"+a.ID, "Stop automatic reviews", red)
				}
			} else if u.canVisit("auto") {
				p.button("auto", "Set up automatic reviews", cyan)
			}
		}
		if u.canVisit("active") {
			p.button("active", fmt.Sprintf("Active permissions (%d)", len(s.Permissions)), lime)
		}
		if u.canVisit("history") {
			p.button("history", "Outcome history", cyan)
		}
	}
	return p
}

func (s *screen) temporaryDashboard(m *model, chartH int, now time.Time) bool {
	u := &m.temporary
	w, y, h := s.w, 1, s.h-3
	inline := m.tab == activityTab && s.w >= 104 && s.h >= 24
	if inline {
		s.tabs(m)
		w, y, h = max(42, inspectorWidth(s.w)), 2, s.h-4
		left := s.w - w - 1
		body := screen{cells: s.cells[s.w:], w: s.w, h: s.h - 1}
		body.graphs(left, chartH, m)
		body.applicationList(m, left, chartH+1, h-chartH, now)
		for _, hit := range body.hits {
			if hit.kind == "review" {
				hit.y++
				s.hits = append(s.hits, hit)
			}
		}
	}
	x := s.w - w
	s.frame(x, y, w, h, "", cyan, bg)
	if inline {
		s.inspectorTabs(m, x, y, w, cyan, now)
	} else {
		s.caption(x+2, y, "Pending · Temporary UDP", cyan, text, false)
	}
	s.caption(s.w-11, y, "Esc back", cyan, muted, false)
	s.target(s.w-11, y, 10, 1, "udp-back", 0, "")
	state := u.state
	active := 0
	if state != nil {
		active = len(state.Permissions)
	}
	tx := x + 2
	for _, tab := range []struct{ id, title string }{{"home", "UDP"}, {"review", "Review"}, {"active", fmt.Sprintf("Active %d", active)}, {"history", "History"}} {
		if !u.canVisit(tab.id) {
			continue
		}
		label := " " + tab.title + " "
		ink, back := muted, bg
		if tab.id == "review" {
			ink = amber
		}
		if tab.id == "active" && active > 0 {
			ink = lime
		}
		if tab.id == u.page || tab.id == "home" && (u.page == "watch" || u.page == "advance" || u.page == "auto") {
			ink, back = inset, cyan
			label = "[" + tab.title + "]"
		}
		s.put(tx, y+1, label, ink, back, true)
		s.target(tx, y+1, width(label), 1, "udp-tab", 0, tab.id)
		tx += width(label) + 1
	}
	p := u.sheet(w-6, now)
	top := y + 3
	bottom := y + h - 2
	capacity := bottom - top
	if u.width != w || u.height != capacity {
		u.offset, u.seen = 0, 0
	}
	u.width, u.height = w, capacity
	u.last = max(0, len(p.lines)-capacity)
	u.offset = min(u.offset, u.last)
	previous := u.focus
	fields := p.fields
	pinned := ""
	if u.page == "review" && state != nil && state.Review != nil && slices.Contains(state.Review.Actions, "decline") {
		pinned = "block"
	} else if u.page == "advance" || u.page == "watch" || u.page == "auto" {
		pinned = "cancel"
	}
	if pinned != "" {
		fields = append([]string{pinned}, fields...)
	}
	u.fields = fields
	if !slices.Contains(fields, u.focus) {
		u.focus = ""
		if len(fields) > 0 {
			u.focus = fields[0]
		}
	}
	if u.follow {
		if u.focus == pinned {
			u.offset = 0
		}
		for i := range p.lines {
			if p.ids[i] == u.focus && u.focus != "" {
				u.offset = min(i, max(u.offset, i-capacity+1))
				break
			}
		}
		u.follow = false
	}
	if u.offset <= u.seen {
		u.seen = max(u.seen, min(len(p.lines), u.offset+capacity))
	}
	indicator := "OUT UDP4 · Temporary"
	if u.page == "review" && state != nil && state.Review != nil && u.fresh(now) {
		indicator = "Review " + udpTime(u.left(state.Review.EndNS, now))
	}
	if u.preview != nil {
		indicator += " · Preview " + udpTime(u.validPreview(now))
	}
	s.put(x+2, y+2, indicator, amber, bg, true)
	if u.last > 0 {
		s.right(s.w-2, y+2, fmt.Sprintf("%d/%d", u.offset+capacity, len(p.lines)), muted, bg, false)
	}
	s.infoLines(x+1, top, p.infoPanel, u.offset, capacity)
	visible := false
	for i := u.offset; i < min(u.offset+capacity, len(p.lines)); i++ {
		id := p.ids[i]
		if id == "" {
			continue
		}
		yy := top + i - u.offset
		s.target(x+1, yy, w-2, 1, "udp-field", 0, id)
		if id == u.focus {
			visible = true
			for j := x + 1; j < s.w-1; j++ {
				s.cells[yy*s.w+j].back = panel
			}
			s.put(x+1, yy, " ›", cyan, panel, true)
		}
	}
	if pinned != "" {
		title, ink := "Block", red
		if pinned == "cancel" {
			title, ink = "Cancel", text
		} else if state.Review.State == "waiting" {
			title = "Stop watch"
		}
		label := " " + title + " "
		if u.focus == pinned {
			label = "[" + title + "]"
			visible = true
		}
		s.put(x+2, bottom, label, ink, panel, true)
		s.target(x+2, bottom, width(label), 1, "udp-field", 0, pinned)
	}
	help := "U close · Esc back"
	switch {
	case u.action != nil:
		help = "Waiting for daemon…"
	case u.focus == "block" && state.Review.State != "waiting":
		help = "Default · no access"
	case u.page == "history":
		help = "PgUp/Dn through events"
	case u.last > 0:
		help = "PgUp/Dn for details"
	}
	s.right(s.w-2, bottom, help, muted, bg, false)
	msg, ink := u.message, amber
	if msg == "" {
		ink = muted
		if state != nil {
			msg = "b manage"
			for _, hint := range []struct{ page, key string }{{"watch", "w"}, {"advance", "a"}, {"review", "p"}, {"active", "n"}, {"history", "t"}} {
				if u.canVisit(hint.page) {
					msg += "   " + hint.key + " " + hint.page
				}
			}
		}
	}
	if u.focus == "duration" || u.focus == "port" || u.focus == "peer" && u.page == "advance" {
		if u.message == "" {
			msg = "Type digits · x clear · Backspace erase"
		}
	}
	s.put(1, s.h-2, clip(msg, s.w-2), ink, inset, true)
	switch {
	case len(fields) == 0 || u.action != nil:
		s.shortcuts("PgUp/Dn read   Esc back")
	case !visible:
		s.shortcuts("↑↓ choose   PgUp/Dn read   Esc back")
	default:
		s.shortcuts("↑↓ choose   " + u.controlHint(now) + "   Esc back")
	}
	return visible && previous == u.focus && u.action == nil
}

// Show what Enter does on the focused control. In particular, refreshing
// an expired preview never confirms the permission.
func (u *temporaryPanel) controlHint(now time.Time) string {
	switch u.focus {
	case "block":
		if u.state.Review.State == "waiting" {
			return "Enter stop watch"
		}
		return "Enter Block"
	case "confirm":
		switch {
		case u.validPreview(now) == 0:
			return "Enter refresh preview"
		case !u.acknowledged():
			return "Check required boxes"
		case u.unreadPreview():
			return "Enter read full preview"
		default:
			return "Enter confirm"
		}
	case "preview":
		return "Enter preview"
	case "duration", "port":
		return "Enter next"
	case "peer":
		if u.page == "advance" {
			return "Enter next"
		}
		fallthrough
	case "link", "zone", "policy", "mode", "target":
		return "←→ change"
	case "start":
		return "Enter start"
	case "cancel":
		return "Enter cancel"
	case "edit":
		return "Enter edit scope"
	}
	switch {
	case strings.HasPrefix(u.focus, "end/"):
		return "Enter end permission"
	case strings.HasPrefix(u.focus, "stop/"):
		return "Enter stop automatic reviews"
	case u.flag(u.focus) != nil:
		return "Space toggle"
	default:
		return "Enter select"
	}
}
