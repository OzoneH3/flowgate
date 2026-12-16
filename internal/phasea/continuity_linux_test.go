//go:build socketprototype && linux && cgo

package phasea

import "testing"

func TestOrdinarySourceRequiresEgress(t *testing.T) {
	r := sourceReceipt{cookie: 42, offered: 100, end: 100 + sendLifetime, wire: 3, owner: "direct"}
	s := sent{Cookie: 42, Start: 96, End: 125 + sendLifetime, Wire: 3, Attachment: 8}
	if !r.confirmed(s, 8, 126) {
		t.Fatal("valid current send")
	}
	for _, change := range []func(*sent){
		func(p *sent) { p.Cookie++ }, func(p *sent) { p.Wire++ }, func(p *sent) { p.Attachment++ },
		func(p *sent) { p.Start = 0 }, func(p *sent) { p.Start = 127 }, func(p *sent) { p.Continued = 1 },
		func(p *sent) { p.End = sendLifetime + 99 }, func(p *sent) { p.End = sendLifetime + 127 },
	} {
		c := s
		change(&c)
		if r.confirmed(c, 8, 126) {
			t.Fatalf("invalid proof accepted %+v", c)
		}
	}
	if r.confirmed(s, 0, 126) || r.confirmed(s, 8, r.end) {
		t.Fatal("wrong activation or expired")
	}
	r.end++
	if r.confirmed(s, 8, 126) {
		t.Fatal("extended receipt")
	}
}
func TestContinuedReplyIsConditional(t *testing.T) {
	f := flow{Iface: 4, Sport: 43}
	r := sourceReceipt{cookie: 17, owner: "only", offered: 10, end: 20, wire: 11}
	p := Item{Ingress: 2, Response: true, Reactivated: true, proof: arrival{Flow: f, Start: 17, Wire: 12}}
	var g gate
	replace := func() { g.cont.resumed = map[flow]sourceReceipt{f: r} }
	replace()
	for _, n := range []uint64{17, 18, 19} {
		if !g.continuedLocked(&p, 17, "only", n) {
			t.Fatal("expected current source", n)
		}
	}
	for _, v := range []struct {
		cookie, n uint64
		owner     string
	}{{17, 16, "only"}, {17, 20, "only"}, {18, 19, "only"}, {17, 19, "other"}, {17, 19, ""}} {
		replace()
		if g.continuedLocked(&p, v.cookie, v.owner, v.n) || len(g.cont.resumed) != 0 {
			t.Fatal("wrong source", v)
		}
	}
	replace()
	for _, change := range []func(*Item){func(q *Item) { q.Reactivated = false }, func(q *Item) { q.Response = false }, func(q *Item) { q.Reply = true }, func(q *Item) { q.proof.Flow.Sport++ }} {
		q := p
		change(&q)
		if g.continuedLocked(&q, 17, "only", 19) {
			t.Fatal("ineligible item")
		}
	}
}
func TestReceiptLifetimeWhileDetached(t *testing.T) {
	a, b := flow{Iface: 1}, flow{Iface: 2}
	g := gate{attachments: map[uint32]string{1: "old", 2: "live"}}
	for _, list := range []*map[flow]sourceReceipt{&g.cont.seen, &g.cont.saved, &g.cont.resumed} {
		*list = map[flow]sourceReceipt{a: {end: 30}, b: {end: 25}}
	}
	if err := g.changeLocked(1, "next"); err != nil {
		t.Fatal(err)
	}
	g.expireContinuityLocked(24)
	for _, list := range []map[flow]sourceReceipt{g.cont.seen, g.cont.saved, g.cont.resumed} {
		if len(list) != 1 || list[b].end != 25 {
			t.Fatal("link invalidation", list)
		}
	}
	g.expireContinuityLocked(25)
	if len(g.cont.seen)+len(g.cont.saved)+len(g.cont.resumed) > 0 {
		t.Fatal("expired receipt")
	}
}
