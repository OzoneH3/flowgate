//go:build socketprototype && linux && cgo

package phasea

import (
	udp "flowgate/internal/temporaryudp"
	"slices"
	"strconv"
	"time"
)

// All mutable state here is owned by gate.Mutex. Nothing about a preview,
// a closed question, a receipt or a notification grants authority.
type apiState struct {
	checks      []verification
	seq         uint64
	wake        chan struct{}
	events      [udp.MaxOutcomes]udp.Outcome
	closed      [16]closedReview
	closedNext  int
	permissions [udp.MaxPermissions]*udp.Permission
	previews    map[string]plan
	receipts    map[string]decision
}

type closedReview struct {
	until uint64
	view  udp.Review
}

const historyLife = uint64(5 * time.Minute)

func dec(v uint64) string       { return strconv.FormatUint(v, 10) }
func slotID(slot uint32) string { return "s" + dec(uint64(slot)) }
func network(name string, wire uint32) udp.Attachment {
	return udp.Attachment{Network: name, Interface: name, Attachment: dec(uint64(wire))}
}

func (g *gate) notifyLocked(ev udp.Outcome) {
	if !g.temporary {
		return
	}
	g.ui.seq++
	ev.AtNS = dec(now())
	ev.Sequence = dec(g.ui.seq)
	g.ui.events[(g.ui.seq-1)%udp.MaxOutcomes] = ev
	if g.ui.wake != nil {
		close(g.ui.wake)
		g.ui.wake = nil
	}
}

func (g *gate) changedLocked(ev udp.Outcome) {
	// Do not let an older queued item create a question after an edit,
	// manual watch, decline, or change in active permissions.
	if g.automatic != nil {
		g.automatic.next = nil
	}
	g.review = nonce()
	g.notifyLocked(ev)
}

func (g *gate) historyLocked(op string, q udp.Request, r *udp.Result) {
	after, ok := udp.Decimal(q.After, true)
	if !ok || after > g.ui.seq {
		r.ErrorCode = "invalid_cursor"
		return
	}
	if after == g.ui.seq && op == "wait" {
		if g.ui.wake == nil {
			g.ui.wake = make(chan struct{})
		}
		r.Wait = g.ui.wake
		return
	}
	if g.ui.seq-after > udp.MaxOutcomes {
		after = g.ui.seq - udp.MaxOutcomes
		r.Gap = true
	}
	for after < g.ui.seq && len(r.Outcomes) < udp.PageSize {
		ev := g.ui.events[after%udp.MaxOutcomes]
		after++
		if op == "wait" {
			r.Notification = &ev
			break
		}
		r.Outcomes = append(r.Outcomes, ev)
	}
	r.Next = dec(after)
	r.More = after < g.ui.seq
}

func (w *reviewWindow) view(at uint64) udp.Review {
	v := udp.Review{Automatic: w.automatic, Attachment: network(w.Scope, w.wire), ID: dec(w.ID), State: "waiting", Decision: "block",
		Protocol: "udp4", Zone: w.Zone, Policy: w.Policy, Port: w.Port, Mode: w.Mode, CreatedNS: dec(w.started), EndNS: dec(w.End),
		Flows: slices.Clone(w.observed), FlowCount: len(w.observed), Peers: slices.Clone(w.Peers), Retained: w.Held,
		FirstCutoffNS: dec(w.FirstCutoff), Original: "listening", Actions: []string{"decline"}}
	if v.Flows == nil {
		v.Flows = []udp.Flow{}
	}
	if v.Peers == nil {
		v.Peers = []string{}
	}
	if len(w.Peers) == 0 {
		return v
	}
	v.State = "pending"
	v.Actions = append(v.Actions, "preview")
	switch {
	case w.Mode == "retry-only":
		v.Original = "retry-required"
	case w.FirstCutoff == 0:
		v.Original = "no-held-original"
	case w.FirstCutoff <= at:
		v.Original = "original-window-ended"
	case w.Held == 0 || w.firstDone:
		v.Original = "no-longer-held"
	default:
		v.Original = "first-window-open"
	}
	v.RetryRequired = v.Original != "first-window-open"
	return v
}

func (g *gate) closeReviewLocked(state, reason string) {
	w := g.window
	if w == nil {
		return
	}
	at := now()
	v := w.view(at)
	v.State, v.Reason, v.Actions = state, reason, []string{}
	// This is the review decision. Queue disposition follows as a separate outcome.
	v.Original = "no-live-question"
	v.RetryRequired = len(w.Peers) > 0
	v.Retained = 0
	v.FirstCutoffNS = "0"
	if state == "approved" {
		v.Original = "delivery-unconfirmed"
		v.RetryRequired = w.Mode == "retry-only" || w.FirstCutoff <= at || w.firstDone || (len(w.Peers) > 1 && w.approval.Peer != 0)
	}
	g.ui.closed[g.ui.closedNext] = closedReview{at + historyLife, v}
	g.ui.closedNext = (g.ui.closedNext + 1) % len(g.ui.closed)
	if w.automatic && g.automatic != nil && (state == "declined" || state == "expired" || state == "refused") {
		g.automatic.silence(w.Port, at)
	}
	w.terminal = reason
	g.window = nil
	code := "review_" + state
	if state == "declined" {
		code = "permission_declined"
	}
	g.changedLocked(udp.Outcome{Code: code, Reason: reason, ReviewID: v.ID})
}

func (g *gate) forgetPermissionLocked(slot uint32, code, reason string) {
	p := g.ui.permissions[slot]
	if p == nil {
		return
	}
	g.ui.permissions[slot] = nil
	g.changedLocked(udp.Outcome{Code: code, Reason: reason, ReviewID: p.ReviewID, PermissionID: p.ID, Epoch: p.Epoch})
}

func (g *gate) retireLocked(reason string) {
	g.stopAutoLocked(reason)
	g.closeReviewLocked("superseded", reason)
	for i := range g.ui.permissions {
		g.forgetPermissionLocked(uint32(i), "permission_ended", reason)
	}
	g.changedLocked(udp.Outcome{Code: "protection_changed", Reason: reason})
}

// Only a matching live kernel lease may be displayed as active.
// The eight-slot scan is also run on reads so expiry is exact between sweeps.
func (g *gate) expirePermissionsLocked(at uint64) error {
	for i, p := range g.ui.permissions {
		if p == nil {
			continue
		}
		slot := uint32(i)
		l, ok := g.active.get(slot)
		if !ok || dec(l.Epoch) != p.Epoch {
			g.forgetPermissionLocked(slot, "permission_ended", "superseded")
			continue
		}
		wire, _ := g.wires.get(l.Iface)
		if at < l.End && wire != 0 && wire == l.Wire {
			continue
		}
		if err := g.active.remove(slot); err != nil {
			return err
		}
		if at >= l.End {
			g.forgetPermissionLocked(slot, "permission_expired", "duration_elapsed")
		} else {
			g.forgetPermissionLocked(slot, "permission_ended", "attachment_changed")
		}
	}
	return nil
}
