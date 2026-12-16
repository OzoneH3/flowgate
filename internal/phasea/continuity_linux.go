//go:build socketprototype && linux && cgo

package phasea

import (
	"log"
	"time"
)

// A clean, explicit Stop may keep one bounded set of ordinary send facts
// in this process only. Neither a saved tuple nor a current Allow suffices.
// Never save temporary grants, tickets, queued items or reply permissions.
const (
	maxContinuity = 8192
	sendLifetime  = uint64(180 * time.Second)
	stopScanLimit = uint64(20 * time.Millisecond)
)

type sourceReceipt struct {
	cookie, offered, end uint64
	wire                 uint32
	owner                string
}
type continuity struct {
	seen    map[flow]sourceReceipt
	saved   map[flow]sourceReceipt
	resumed map[flow]sourceReceipt
}

func (g *gate) clearActivationLocked() {
	g.cont.seen = nil
	g.cont.resumed = nil
}

// Sent runs only after a successful ordinary queue submission. At Stop
// require independent confirmation at kernel egress for this exact socket.
func (g *gate) Sent(p *Item) {
	if p == nil || p.OriginCookie == 0 || p.OriginIdentity == "" || p.Issued != 0 || p.Held() || p.Reply ||
		p.Quarantined || p.Flow.Direction != "outgoing" || p.offered == 0 || p.originWire == 0 {
		return
	}
	g.Lock()
	defer g.Unlock()
	if g.session == 0 || g.paused || g.attachmentID != p.attachment || !g.attached || g.broken != nil {
		return
	}
	f := tuple(p.Flow)
	if g.cont.seen == nil {
		g.cont.seen = make(map[flow]sourceReceipt)
	}
	if _, ok := g.cont.seen[f]; !ok && len(g.cont.seen) >= maxContinuity {
		return
	}
	g.cont.seen[f] = sourceReceipt{cookie: p.OriginCookie, offered: p.offered, end: p.offered + sendLifetime, wire: p.originWire, owner: p.OriginIdentity}
}

func (r sourceReceipt) confirmed(s sent, attachment uint64, n uint64) bool {
	return r.cookie != 0 && r.cookie == s.Cookie && r.owner != "" && s.Continued == 0 &&
		r.wire != 0 && r.wire == s.Wire && s.Attachment == attachment && attachment != 0 &&
		s.Start != 0 && s.End >= sendLifetime && s.Start <= s.End-sendLifetime && s.End-sendLifetime >= r.offered &&
		s.End-sendLifetime <= n && r.offered != 0 && r.offered <= n && n < r.end && r.end-r.offered <= sendLifetime && n < s.End
}

// EndForStop is reserved for confirmed deliberate monitoring transitions.
// The network watcher stays subscribed while the links are detached. A
// relevant change, lost visibility or another failed activation discards it.
func (g *gate) EndForStop() {
	g.Lock()
	defer g.Unlock()
	g.cont.saved = nil
	n := now()
	if g.attached && g.session != 0 && !g.paused && g.broken == nil && g.topology != "" {
		if h, ok := g.health.get(0); ok && h.Generation == g.session && h.Attachment == g.attachmentID && n < h.Until {
			for f, r := range g.cont.seen {
				if now() >= min(h.Until, n+stopScanLimit) {
					break
				}
				w, ok := g.wires.get(f.Iface)
				if !ok || w != r.wire || g.attachments[f.Iface] == "" {
					continue
				}
				s, ok := g.ordinary.get(f)
				if !ok || !r.confirmed(s, g.attachmentID, n) {
					continue
				}
				if g.cont.saved == nil {
					g.cont.saved = make(map[flow]sourceReceipt)
				}
				r.end = min(s.End, r.end)
				g.cont.saved[f] = r
			}
		}
	}
	log.Printf("m3 deliberate stop observed=%d saved=%d", len(g.cont.seen), len(g.cont.saved))
	g.failLocked(g.resetLocked())
}

func (r sourceReceipt) accepts(cookie uint64, owner string, arrived, n uint64) bool {
	return r.cookie != 0 && cookie == r.cookie && owner != "" && owner == r.owner && r.offered != 0 &&
		r.offered <= arrived && arrived <= n && n < r.end && r.end-r.offered <= sendLifetime
}

// Called only after fresh ordinary attribution and evaluation of both legs.
// A record is restored lazily, without replacing an intervening live send.
// Revalidate the identity on every use, including later packets. The kernel
// independently checks the cookie, original expiry, arrival and current link.
func (g *gate) continuedLocked(p *Item, cookie uint64, owner string, n uint64) bool {
	if p == nil || !p.Reactivated || !p.Response || !p.Ordinary() {
		return false
	}
	f := p.proof.Flow
	r, ok := g.cont.resumed[f]
	if !ok {
		return false
	}
	if !r.accepts(cookie, owner, p.proof.Start, n) {
		delete(g.cont.resumed, f)
		return false
	}
	return true
}

func (g *gate) expireContinuityLocked(n uint64) {
	for _, m := range []map[flow]sourceReceipt{g.cont.seen, g.cont.saved, g.cont.resumed} {
		for f, r := range m {
			if n >= r.end {
				delete(m, f)
			}
		}
	}
}
