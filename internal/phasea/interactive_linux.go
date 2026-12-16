//go:build socketprototype && linux && cgo

package phasea

import (
	"flowgate/internal/identity"
	udp "flowgate/internal/temporaryudp"
	"slices"
	"time"
)

func (g *gate) expireQuestionLocked() {
	if w := g.window; w != nil {
		if !g.attached || g.paused || w.generation != g.session {
			g.closeReviewLocked("superseded", "state_changed")
			return
		}
		wire, _ := g.wires.get(w.index)
		if w.wire != wire {
			g.closeReviewLocked("superseded", "attachment_changed")
		} else if w.End <= now() {
			g.closeReviewLocked("expired", "watch_elapsed")
		}
	}
}
func (g *gate) checkApprovalLocked(q udp.Request, l lease) bool {
	g.expireQuestionLocked()
	w := g.window
	if w == nil {
		return q.Kind == "advance" && q.ReviewID == ""
	}
	return q.Kind == "answer" && q.ReviewID == dec(w.ID) && w.Port == l.Lo && w.index == l.Iface &&
		w.wire == l.Wire && zoneValue(w.Zone) == l.Zone && q.Policy == w.Policy && len(w.Peers) != 0 &&
		(q.Target == "one-port" || slices.Contains(w.Peers, q.Peer))
}

// Capture only the opportunity to ask. No grant created later may pick up
// an old packet unless it was retained on this same question.
func (g *gate) watchItemLocked(p *Item, wire uint32) {
	if p.Candidate() || p.Reply || p.Flow.Direction != "outgoing" {
		return
	}
	w := g.window
	if w == nil {
		w = g.autoCandidateLocked(p, wire)
	}
	if w == nil || w.generation != g.session ||
		w.wire != wire || w.index != p.Flow.Interface || zoneValue(w.Zone) != p.Zone || (w.End != 0 && now() >= w.End) ||
		(w.Port != 0 && w.Port != p.Flow.Remote.Port()) {
		return
	}
	p.window = w
	p.session = g.session
	p.PositiveClearance = w.Policy == Strict
}
func endpoint(f flow) flow { f.Peer = 0; f.Dport = 0; return f }
func (g *gate) Offer(p *Item, a identity.Attribution, epoch uint64, until time.Time) bool {
	g.Lock()
	defer g.Unlock()
	g.expireQuestionLocked()
	w := p.window
	if !p.Reviewable() || p.session != g.session || !p.InZone(g.zones.ClassifyFlow(p.Flow)) ||
		(w.Port != 0 && w.Port != p.Flow.Remote.Port()) || !a.UDPReviewObserved() || !time.Now().Before(until) {
		return false
	}
	f := tuple(p.Flow)
	opening := w != g.window
	if opening && !g.canOpenLocked(w, f.Dport, now()) {
		return false
	}
	if w.history == nil {
		w.history = map[flow][]identity.Process{}
	}
	_, present := w.history[f]
	history, ok := negativeHolders(w.history[f], a.Owners)
	if len(a.Sockets) > 16 || !ok || (!present && len(w.history) >= udp.MaxFlows) {
		p.Refusal("capacity")
		if !opening {
			g.closeReviewLocked("refused", "capacity")
		}
		return false
	}
	if opening {
		w.ID = nonce()
		w.started = now()
		w.End = w.started + uint64(udp.WatchDurationMS)*uint64(time.Millisecond)
		g.window = w
	}
	w.history[f] = history
	w.Port = f.Dport
	peer := p.Flow.Remote.Addr().String()
	if !slices.Contains(w.Peers, peer) {
		w.Peers = append(w.Peers, peer)
	}
	p.item = nonce()
	if !present {
		w.observed = append(w.observed, udp.Flow{Local: p.Flow.Local.String(), Remote: p.Flow.Remote.String(), Reason: a.ReasonCode})
		code := "review_updated"
		if len(w.observed) == 1 {
			code = "review_created"
		}
		g.changedLocked(udp.Outcome{Code: code, Reason: a.ReasonCode, ReviewID: dec(w.ID), ItemID: dec(p.item)})
	}
	if w.Mode != "retained" {
		p.reason = "retry_only"
		return false
	}
	n := now()
	remain := time.Until(until)
	if remain <= 0 || n >= w.End {
		p.Refusal("deadline")
		return false
	}
	w.pendingHolds++
	if g.draining == nil {
		g.draining = map[flow]int{}
	}
	g.draining[endpoint(f)]++
	p.ReleaseEpoch, p.ReleaseUntil = epoch, until
	// Keep only the bounded initial evidence needed for a second veto.
	a.Owners = history
	p.OriginalObservation = &a
	return true
}

// Retain is called at the queue admission boundary, after packet and byte
// capacity checks. An offer alone never increments the visible held count.
func (g *gate) Retain(p *Item) bool {
	g.Lock()
	defer g.Unlock()
	g.expireQuestionLocked()
	if !p.Held() || p.counted || p.window != g.window || p.session != g.session {
		return false
	}
	w := p.window
	at := now()
	d := time.Until(p.ReleaseUntil)
	if d <= 0 || at >= w.End {
		return false
	}
	if w.FirstCutoff == 0 {
		w.FirstCutoff = min(at+uint64(d), w.End)
		w.first = p.item
	}
	w.pendingHolds--
	w.Held++
	p.counted = true
	g.changedLocked(udp.Outcome{Code: "traffic_retained", ReviewID: dec(w.ID), ItemID: dec(p.item)})
	return true
}

func (g *gate) Finish(p *Item) {
	if !p.Held() {
		return
	}
	g.Lock()
	defer g.Unlock()
	if p.counted {
		p.window.Held--
		if p.window.first == p.item {
			p.window.firstDone = true
		}
	} else {
		p.window.pendingHolds--
	}
	if g.window == p.window {
		g.changedLocked(udp.Outcome{Code: "review_updated", ReviewID: dec(p.window.ID)})
	}
	k := endpoint(tuple(p.Flow))
	if g.draining[k] <= 1 {
		delete(g.draining, k)
	} else {
		g.draining[k]--
	}
}
func (g *gate) Reviewed(p *Item) string {
	g.Lock()
	defer g.Unlock()
	g.expireQuestionLocked()
	if !p.Held() || p.session != g.session || !g.attached || g.paused || !time.Now().Before(p.ReleaseUntil) {
		return "drop"
	}
	w := p.window
	if w == g.window {
		return "pending"
	}
	l := w.approval
	if l.Epoch == 0 || !match(l, tuple(p.Flow), w.wire) {
		return "drop"
	}
	p.key = binding{tuple(p.Flow), l.Epoch, w.wire, l.Slot}
	// A reconnect cannot adopt a pending item from an earlier generation.
	if !g.validLocked(p) {
		return "drop"
	}
	return "reviewed"
}
