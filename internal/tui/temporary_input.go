package tui

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	udp "flowgate/internal/temporaryudp"
)

func (m *model) openUDP(page string) {
	m.closeCard()
	u := &m.temporary
	u.open = true
	if page == "" {
		page = "home"
		if u.state != nil && u.state.Review != nil {
			page = "review"
		} else if u.state != nil && len(u.state.Permissions) > 0 {
			page = "active"
		}
	}
	u.show(page)
	u.next = time.Time{}
}

func (u *temporaryPanel) show(page string) {
	u.page, u.focus, u.message = page, "", ""
	u.offset, u.fields = 0, nil
	u.clearPreview()
	d := udpInput{zone: "internet", policy: "positive-clearance", mode: "retained", target: "exact"}
	s := u.state
	if s != nil {
		if len(s.Attachments) > 0 {
			d.link = s.Attachments[0]
		}
		if s.Features != nil {
			d.duration = strconv.Itoa(s.Features.DefaultDurationMS / 1000)
		}
		if r := s.Review; r != nil && page == "review" {
			d.link, d.zone, d.policy, d.mode = r.Attachment, r.Zone, r.Policy, r.Mode
			if r.Port != 0 {
				d.port = strconv.Itoa(int(r.Port))
			}
			if len(r.Peers) > 0 {
				d.peer = r.Peers[0]
			}
			u.focus = "block"
		}
	}
	u.input = d
}

// Configuring an unidentified permission never goes through the application
// event queue, the rule editor or ordinary Remember.
func (u *temporaryPanel) prepare(now time.Time) {
	s, d := u.state, u.input
	if !u.fresh(now) || !s.Available || s.Features == nil || !slices.Contains(s.Attachments, d.link) {
		u.next = time.Time{}
		u.message = "Waiting for current network details"
		return
	}
	f := s.Features
	if !slices.Contains(f.Zones, d.zone) || !slices.Contains(f.Policies, d.policy) || f.Protocol != "udp4" || f.Reply != "same-socket" || !f.MachineWide || f.DefaultDecision != "block" {
		u.message = "Unsupported temporary UDP settings"
		return
	}
	q := udp.Request{Session: s.Session, Revision: s.Revision, AtNS: s.AtNS, Interface: d.link.Interface, Attachment: d.link.Attachment, Zone: d.zone, Policy: d.policy}
	if u.page == "auto" {
		if u.link.auto && s.AutoReview == nil && s.Review == nil && slices.Contains(s.Actions, "auto-review") && slices.Contains(f.WatchModes, d.mode) {
			q.Mode = d.mode
			u.queue("auto-review", q, "")
		}
		return
	}
	port, err := strconv.ParseUint(d.port, 10, 16)
	if u.page == "watch" && d.port == "" {
		q.FirstObservedPort = true
	} else if err != nil || port == 0 {
		u.message = "Enter a service port from 1 to 65535"
		return
	} else {
		q.Port = uint16(port)
	}
	if u.page == "watch" {
		if s.Review != nil || !slices.Contains(s.Actions, "watch") || !slices.Contains(f.WatchModes, d.mode) {
			return
		}
		q.Mode = d.mode
		u.queue("watch", q, "")
		return
	}
	if !slices.Contains(s.Actions, "preview") || !slices.Contains(f.Targets, d.target) {
		return
	}
	if u.page == "review" {
		r := s.Review
		if !u.pending(now) || !slices.Contains(r.Actions, "preview") || r.Decision != "block" || r.Attachment != d.link || r.Port != q.Port || r.Zone != d.zone || r.Policy != d.policy || (d.target == "exact" && !slices.Contains(r.Peers, d.peer)) {
			u.message = "Choose a current review and destination"
			return
		}
		q.Kind, q.ReviewID = "answer", r.ID
	} else if u.page == "advance" && s.Review == nil {
		q.Kind = "advance"
	} else {
		return
	}
	seconds, err := strconv.ParseUint(d.duration, 10, 16)
	if err != nil || seconds == 0 || int(seconds)*1000 < f.MinDurationMS || int(seconds)*1000 > f.MaxDurationMS {
		u.message = "Choose a duration within the shown range"
		return
	}
	q.DurationMS = uint32(seconds) * 1000
	q.Interactive = u.link.interactive
	q.Reply, q.Target = "same-socket", d.target
	if q.Target == "exact" {
		if addr, err := netip.ParseAddr(d.peer); err != nil || !addr.Is4() {
			u.message = "Enter one numeric IPv4 address"
			return
		}
		q.Peer = d.peer
	} else if q.Target != "one-port" {
		return
	}
	u.token = ""
	u.queue("preview", q, "")
}

func (u *temporaryPanel) acknowledged() bool {
	for _, k := range u.preview.Requires {
		if f := u.flag(k); f == nil || !*f {
			return false
		}
	}
	return true
}

func (u *temporaryPanel) unreadPreview() bool {
	return u.last > 0 && u.seen < u.last+u.height
}

func (u *temporaryPanel) approve(now time.Time) {
	if u.preview == nil || !u.fresh(now) || !u.state.Available {
		return
	}
	if u.validPreview(now) == 0 {
		u.prepare(now)
		return
	}
	if !u.acknowledged() {
		u.message = "Check each required acknowledgement"
		return
	}
	if u.unreadPreview() {
		u.offset = min(u.last, u.seen)
		u.message = "Read the full preview before confirming"
		return
	}
	if u.page == "review" && (!u.pending(now) || u.preview.ReviewID != u.state.Review.ID) {
		return
	}
	u.queue("confirm", udp.Request{Consent: u.consent}, u.token)
	u.token = ""
}

func stepUDP[T comparable](values []T, current T, d int) T {
	if len(values) == 0 {
		return current
	}
	i := slices.Index(values, current)
	if i < 0 {
		return values[0]
	}
	return values[(i+d+len(values))%len(values)]
}

func (u *temporaryPanel) key(key string, now time.Time, drawn bool) {
	if key == "esc" {
		u.open = false
		u.clearPreview()
		return
	}
	if u.action != nil {
		return
	}
	switch key {
	case "w":
		u.navigate("watch")
		return
	case "a":
		u.navigate("advance")
		return
	case "n":
		u.navigate("active")
		return
	case "t":
		u.navigate("history")
		return
	case "b":
		u.navigate("home")
		return
	case "p":
		u.navigate("review")
		return
	case "pgup":
		u.offset = max(0, u.offset-u.height)
		return
	case "pgdn":
		u.offset = min(u.last, u.offset+u.height)
		return
	case "home":
		u.offset = 0
		return
	case "end":
		u.offset = u.last
		return
	case "down", "tab", "up", "backtab":
		d := 1
		if key == "up" || key == "backtab" {
			d = -1
		}
		u.focus = stepUDP(u.fields, u.focus, d)
		u.follow = true
		u.message = ""
		return
	}
	if !slices.Contains(u.fields, u.focus) {
		return
	}
	d := &u.input
	var value *string
	limit := 5
	switch u.focus {
	case "peer":
		if u.page == "advance" {
			value, limit = &d.peer, 15
		}
	case "port":
		value = &d.port
	case "duration":
		value = &d.duration
	}
	if value != nil && u.preview == nil {
		switch {
		case key == "backspace":
			if *value != "" {
				*value = (*value)[:len(*value)-1]
			}
		case key == "delete" || key == "x":
			*value = ""
		case len(key) == 1 && ((key[0] >= '0' && key[0] <= '9') || (key == "." && u.focus == "peer")):
			if len(*value) < limit {
				*value += key
			}
		case key == "enter":
			u.focus = stepUDP(u.fields, u.focus, 1)
			u.follow = true
		default:
			return
		}
		u.message = ""
		return
	}
	if key != "left" && key != "right" && key != "enter" && key != " " && key != "click" {
		return
	}
	s := u.state
	if s == nil {
		return
	}
	delta := 1
	if key == "left" {
		delta = -1
	}
	switch u.focus {
	case "link":
		d.link = stepUDP(s.Attachments, d.link, delta)
	case "zone":
		d.zone = stepUDP(s.Features.Zones, d.zone, delta)
	case "policy":
		d.policy = stepUDP(s.Features.Policies, d.policy, delta)
	case "mode":
		d.mode = stepUDP(s.Features.WatchModes, d.mode, delta)
	case "target":
		d.target = stepUDP(s.Features.Targets, d.target, delta)
	case "peer":
		if s.Review != nil {
			d.peer = stepUDP(s.Review.Peers, d.peer, delta)
		}
	default:
		if key == "left" || key == "right" {
			return
		}
		if b := u.flag(u.focus); b != nil && u.preview != nil && slices.Contains(u.preview.Requires, u.focus) {
			*b = !*b
			u.message = ""
			return
		}
		switch u.focus {
		case "home", "watch", "advance", "review", "auto", "active", "history":
			u.navigate(u.focus)
		case "more":
			u.queue("outcomes", udp.Request{After: u.after}, "")
		case "edit":
			u.clearPreview()
			u.offset, u.focus = 0, "target"
		case "cancel":
			u.show("home")
		case "preview":
			u.prepare(now)
		default:
			// Mouse and space only select destructive/authorizing controls. Enter
			// must follow a drawn selection and the same current authority.
			if key != "enter" || !drawn {
				u.message = "Press Enter to confirm the selection"
				return
			}
			if !u.fresh(now) && !strings.HasPrefix(u.focus, "end/") {
				u.next = time.Time{}
				u.message = "Refreshing status · check again"
				return
			}
			switch {
			case u.focus == "start":
				u.prepare(now)
			case s.AutoReview != nil && u.link.auto && u.focus == "stop/"+s.AutoReview.ID && slices.Contains(s.Actions, "stop-auto-review"):
				u.queue("stop-auto-review", udp.Request{AutoID: s.AutoReview.ID}, "")
			case u.focus == "confirm":
				u.approve(now)
			case u.focus == "block" && s.Review != nil && slices.Contains(s.Review.Actions, "decline"):
				u.queue("decline", udp.Request{ReviewID: s.Review.ID}, "")
			case strings.HasPrefix(u.focus, "end/") && slices.Contains(s.Actions, "end"):
				for _, p := range s.Permissions {
					if u.focus == endKey(p) {
						u.queue("end", udp.Request{PermissionID: p.ID, Epoch: p.Epoch}, "")
						return
					}
				}
			}
		}
	}
}

func endKey(p udp.Permission) string { return "end/" + p.ID + "/" + p.Epoch }
