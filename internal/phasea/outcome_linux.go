//go:build socketprototype && linux && cgo

package phasea

import (
	udp "flowgate/internal/temporaryudp"
	"time"
)

// A verdict write may complete before the final kernel check. The bounded
// sampler never waits in a queue callback and cannot affect enforcement.
// Ticket priorities wrap. Only a consumed one-shot ticket can copy its trace
// to the kernel event. A missing or overwritten sample is unconfirmed.
type verification struct {
	item  uint64
	mark  uint32
	key   binding
	reply bool
	until uint64
	event udp.Outcome
}

func (g *gate) Outcome(p *Item, allow bool, err error) {
	if p == nil || (p.item == 0 && (!p.Reviewable() || p.reason == "")) {
		return
	}
	g.Lock()
	defer g.Unlock()
	if p.item == 0 {
		// Unpublished automatic candidates are not review IDs. Ordinary
		// inspection failures must not produce an automatic prompt or flood the
		// review stream with unrelated traffic.
		if p.window.automatic && (p.window.ID == 0 || p.window.Port != p.Flow.Remote.Port()) {
			return
		}
		// A relevant inspection failure or veto before admission may explain
		// why a watch is still waiting. It never creates an answerable review.
		g.notifyLocked(udp.Outcome{Code: "packet_refused", Reason: p.reason, ReviewID: dec(p.window.ID), ItemID: dec(nonce()), Direction: p.Flow.Direction})
		return
	}
	ev := udp.Outcome{ItemID: dec(p.item), Direction: p.Flow.Direction}
	if w := p.window; w != nil {
		ev.ReviewID = dec(w.ID)
	}
	if p.Candidate() {
		ev.PermissionID = slotID(p.key.Slot)
		ev.Epoch = dec(p.key.Epoch)
	}
	switch {
	case err != nil:
		ev.Code, ev.Reason = "verdict_failed", "verdict_write_failed"
	case allow && p.Issued != 0:
		ev.Code = "verdict_submitted"
		g.notifyLocked(ev)
		if g.attached && len(g.ui.checks) < udp.MaxOutcomes {
			g.ui.checks = append(g.ui.checks, verification{p.item, p.Issued, p.key, p.Reply, now() + ticketLife, ev})
			return
		}
		ev.Code, ev.Reason = "delivery_unconfirmed", "verification_unavailable"
	case allow:
		ev.Code, ev.Reason = "ordinary_decision", "ordinary_authority"
	default:
		ev.Code, ev.Reason = "packet_refused", p.reason
		if p.window != nil {
			ev.Code = "original_discarded"
			switch {
			case p.reason != "":
			case !time.Now().Before(p.ReleaseUntil):
				ev.Code, ev.Reason = "original_expired", "deadline"
			case p.window.terminal != "" && p.window.terminal != "operator_approved":
				ev.Reason = p.window.terminal
			case !p.counted:
				ev.Reason = "retention_capacity"
			case p.window.approval.Epoch != 0 && !match(p.window.approval, tuple(p.Flow), p.window.wire):
				ev.Reason = "destination_excluded"
			default:
				ev.Reason = "state_changed"
			}
		}
		if ev.Reason == "" {
			ev.Reason = "no_current_authority"
		}
	}
	g.notifyLocked(ev)
}

func (v verification) matches(a kernelEvent) bool {
	return a.Trace == v.item && v.item != 0 && a.Epoch == v.key.Epoch && a.Flow == v.key.Flow && a.Ticket == v.mark &&
		((!v.reply && a.Direction == 1) || (v.reply && a.Direction == 2))
}

var gateReasons = [...]string{
	10: "bad_header", 11: "bad_ticket", 12: "flow_mismatch", 13: "stale_permission", 14: "deadline", 15: "off_scope",
	16: "no_socket", 17: "pin_mismatch", 18: "no_original", 19: "reply_idle", 20: "changed_socket", 21: "kernel_capacity",
	22: "attachment_changed", 23: "restriction", 24: "replacement_socket", 25: "inspection_failed", 26: "no_listener",
	27: "no_arrival", 28: "wrong_receiver", 29: "closed_receiver", 30: "no_send", 31: "old_arrival",
}

func (g *gate) checkOutcomesLocked(at uint64) {
	keep := g.ui.checks[:0]
	for _, v := range g.ui.checks {
		ev := v.event
		var a kernelEvent
		if g.attached {
			a, _ = g.audit.get(v.mark)
		}
		switch {
		case !v.matches(a):
			if g.attached && at < v.until {
				keep = append(keep, v)
				continue
			}
			ev.Code, ev.Reason = "delivery_unconfirmed", "no_correlated_sample"
		case a.Result == 1 && !v.reply || a.Result == 2 && v.reply:
			if v.reply {
				ev.Code = "socket_verified"
			} else {
				ev.Code = "packet_released"
			}
			g.notifyLocked(ev)
			ev.Code, ev.Reason = "delivery_unconfirmed", "no_independent_receipt"
		default:
			ev.Code, ev.Reason = "packet_refused", "gate_refused"
			if a.Result < uint32(len(gateReasons)) && gateReasons[a.Result] != "" {
				ev.Reason = gateReasons[a.Result]
			}
		}
		g.notifyLocked(ev)
	}
	g.ui.checks = keep
}
