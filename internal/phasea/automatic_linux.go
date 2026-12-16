//go:build socketprototype && linux && cgo

package phasea

import (
	udp "flowgate/internal/temporaryudp"
	"time"
)

// A subscription is a request to ask, never a permission. It belongs to one
// activation and one physical attachment. An ordinary manual watch has
// priority. While idle there is no public question and no retained traffic.
type automaticReview struct {
	config      udp.AutoReview
	index, wire uint32
	next        *reviewWindow
	quiet       [8]quietService
}

type quietService struct {
	port  uint16
	until uint64
}

// A busy service must not re-open a declined question on the next datagram.
// Bound the number of distinct services too. A manual watch is independent.
func (a *automaticReview) suppressed(port uint16, at uint64) bool {
	full := true
	for _, s := range a.quiet {
		if at >= s.until {
			full = false
		} else if s.port == port {
			return true
		}
	}
	return full
}

func (a *automaticReview) silence(port uint16, at uint64) {
	for i, s := range a.quiet {
		if at >= s.until || s.port == port {
			a.quiet[i] = quietService{port, at + uint64(udp.AutoCooldownMS)*uint64(time.Millisecond)}
			return
		}
	}
}

func (g *gate) startAutoLocked(q udp.Request) string {
	if g.automatic != nil || g.window != nil {
		return "review_busy"
	}
	if zoneValue(q.Zone) == 0 || (q.Policy != Strict && q.Policy != Informed) ||
		(q.Mode != "retained" && q.Mode != "retry-only") || q.Port != 0 || q.FirstObservedPort {
		return "invalid_watch"
	}
	ix := g.links[q.Interface]
	wire, ok := g.wires.get(ix)
	if !ok || ix == 0 || wire == 0 || q.Attachment != dec(uint64(wire)) {
		return "attachment_changed"
	}
	g.automatic = &automaticReview{index: ix, wire: wire, config: udp.AutoReview{
		ID: dec(nonce()), Attachment: network(q.Interface, wire), Zone: q.Zone, Mode: q.Mode, Policy: q.Policy,
	}}
	g.changedLocked(udp.Outcome{Code: "auto_review_started"})
	return ""
}

func (g *gate) stopAutoLocked(why string) {
	if g.automatic == nil {
		return
	}
	g.automatic = nil
	if g.window != nil && g.window.automatic {
		g.closeReviewLocked("superseded", why)
	}
	g.changedLocked(udp.Outcome{Code: "auto_review_stopped", Reason: why})
}

// Capture a private, versioned opportunity before queue delay. Only Offer,
// after healthy missing-attribution and restriction checks, can publish it.
// All candidates captured while idle share one pointer. No per-flow or
// per-packet question allocation is needed.
func (g *gate) autoCandidateLocked(p *Item, wire uint32) *reviewWindow {
	a := g.automatic
	if a == nil || a.index != p.Flow.Interface || wire == 0 || a.wire != wire || zoneValue(a.config.Zone) != p.Zone || a.suppressed(p.Flow.Remote.Port(), now()) {
		return nil
	}
	if a.next == nil {
		a.next = &reviewWindow{Question: Question{Mode: a.config.Mode, Scope: a.config.Interface, Policy: a.config.Policy, Zone: a.config.Zone},
			index: a.index, wire: wire, generation: g.session, automatic: true}
	}
	return a.next
}

func (g *gate) canOpenLocked(w *reviewWindow, port uint16, at uint64) bool {
	a := g.automatic
	return a != nil && g.window == nil && w != nil && w == a.next && w.automatic &&
		w.generation == g.session && !a.suppressed(port, at) && g.readinessLocked(true, at) == ""
}
