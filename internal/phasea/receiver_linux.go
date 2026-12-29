//go:build socketprototype && linux && cgo

package phasea

import (
	"errors"
	"flowgate/internal/identity"

	"time"
)

// Incoming IDs and issued IDs share the TCX sequence, independently of
// the temporary sender ticket space. Receipt of NFQA_PRIORITY does not grant
// a permit. Acquire the original kernel observation exactly once.
func (g *gate) captureReceiveLocked(id, mark uint32, f identity.Flow, stamp *time.Time) *Item {
	p := &Item{Flow: f, ID: id, Ingress: mark & ReceiverID}
	switch mark &^ ReceiverID {
	case Arrival:
	case Response:
		p.Response = true
	case TemporaryReturn:
		p.Reply = true
	default:
		return nil
	}
	if !g.attached || g.session == 0 || g.paused || p.Ingress == 0 {
		return nil
	}
	if stamp == nil || stamp.UnixMicro() <= 0 {
		g.removed["missing_timestamp"]++
		return nil
	}
	receipt := receiptKey{US: uint64(stamp.UnixMicro()), Mark: p.Ingress}
	t, ok := g.arrivals.get(receipt)
	if !ok {
		g.removed["missing_arrival"]++
		return nil
	}
	if !t.matches(stamp) {

		return nil
	}
	if err := g.arrivals.remove(receipt); err != nil {
		g.failLocked(err)
		return nil
	}
	p.proof = t
	p.Original = t.Priority
	p.attachment = g.attachmentID
	if t.Session != g.session || !g.receiverLive(p) {
		return nil
	}
	p.session = g.session
	if p.Response {
		_, p.Reactivated = g.cont.resumed[t.Flow]
	}

	return p
}

func (g *gate) receiverLive(p *Item) bool {
	if !g.attached || g.paused || g.session == 0 || p.attachment == 0 || p.attachment != g.attachmentID ||
		p.proof.Flow != tuple(p.Flow) || p.proof.Wire == 0 || p.proof.Label == 0 ||
		p.proof.Start == 0 || now() >= p.proof.Start+uint64(61*time.Second) {
		return false
	}
	wire, ok := g.wires.get(p.Flow.Interface)
	return ok && p.proof.Wire == wire
}

func (g *gate) priorSendLocked(p *Item, cookie uint64, owner string) bool {
	if !g.receiverLive(p) || !p.Response || cookie == 0 {
		return false
	}
	s, ok := g.ordinary.get(p.proof.Flow)
	n := now()
	if !ok {
		if !g.continuedLocked(p, cookie, owner, n) {
			return false
		}
		r := g.cont.resumed[p.proof.Flow]
		s = sent{Cookie: cookie, End: r.end, Attachment: g.attachmentID, Start: r.offered, Wire: p.proof.Wire, Continued: 1}
		if err := g.ordinary.put(p.proof.Flow, s, 1); err != nil {
			return false
		}

	} else if s.Continued != 0 {
		if !g.continuedLocked(p, cookie, owner, n) {
			return false
		}
	} else {
		delete(g.cont.resumed, p.proof.Flow)
	}
	return s.Wire == p.proof.Wire && s.Cookie == cookie && s.Attachment == g.attachmentID && s.Start != 0 && s.Start <= p.proof.Start && n < s.End
}

// Permit is called under the daemon's policy lock after an ordinary Allow
// or a fresh retained recheck. An Ask may move the policy generation. It
// cannot move the datagram to another interface, socket or activation.
func (g *gate) Permit(p *Item, cookie uint64, owner string, deadline time.Time) error {
	g.Lock()
	defer g.Unlock()
	if !p.Ordinary() || p.Issued != 0 || !g.receiverLive(p) || cookie == 0 || cookie == ^uint64(0) {
		return errors.New("no live receiver")
	}
	var reverse uint64
	if p.Response {
		if !g.priorSendLocked(p, cookie, owner) {
			return errors.New("missing matching ordinary send")
		}
		reverse = 1
	}
	n := now()
	remain := time.Until(deadline)
	if remain <= 0 {
		return errors.New("ordinary decision expired")
	}
	t := ticket{Key: binding{Flow: p.proof.Flow, Wire: p.proof.Wire},
		Cutoff:  min(n+min(ticketLife, uint64(remain)), p.proof.Start+uint64(61*time.Second)),
		Session: g.session, Recipient: cookie, Label: p.proof.Label, Arrival: p.proof.Start, OriginalStamp: p.proof.OriginalStamp, Priority: p.Original, Version: reverse}
	if p.PermissionEndNS != 0 {
		t.Cutoff = min(t.Cutoff, p.PermissionEndNS)
		if t.Cutoff <= n {
			return errors.New("temporary permission expired")
		}
	}
	key := Deliver | p.Ingress
	if err := g.pending.put(p.receipt(key), t, 1); err != nil {
		g.removed["receiver_issue_failed"]++
		return err
	}
	p.session, p.Issued = g.session, key
	return nil
}

// The kernel exports the receive timestamp to the queue at microsecond precision.
func (a arrival) matches(stamp *time.Time) bool {
	return stamp != nil && stamp.UnixMicro() > 0 && uint64(stamp.UnixMicro()) == a.Start/1000
}
