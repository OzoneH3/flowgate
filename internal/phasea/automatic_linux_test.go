//go:build socketprototype && linux && cgo

package phasea

import (
	"flowgate/internal/identity"
	udp "flowgate/internal/temporaryudp"
	"net/netip"
	"testing"
	"time"
)

func TestAutomaticReviewCaptureIsOnlyAnOpportunity(t *testing.T) {
	g := gate{session: 33, temporary: true}
	p := Item{Zone: zoneValue("local"), Flow: identity.Flow{Interface: 5, Direction: "outgoing", Remote: netip.MustParseAddrPort("192.0.2.3:1700")}}
	g.watchItemLocked(&p, 11)
	if p.Reviewable() {
		t.Fatal("default enabled")
	}
	a := &automaticReview{index: 5, wire: 11, config: udp.AutoReview{ID: "9", Mode: "retry-only", Policy: Strict, Zone: "local", Attachment: network("test0", 11)}}
	g.automatic = a
	for _, edit := range []func(*Item){
		func(i *Item) { i.Flow.Direction = "incoming" }, func(i *Item) { i.Reply = true },
		func(i *Item) { i.Zone = zoneValue("internet") }, func(i *Item) { i.Flow.Interface = 9 },
		func(i *Item) { i.key.Epoch = 1 },
	} {
		other := p
		edit(&other)
		g.watchItemLocked(&other, 11)
		if other.Reviewable() || a.next != nil {
			t.Fatal("captured outside enrollment", other)
		}
	}
	g.watchItemLocked(&p, 7)
	if p.Reviewable() {
		t.Fatal("wrong wire")
	}
	other := p
	g.watchItemLocked(&p, 11)
	g.watchItemLocked(&other, 11)
	if !p.Reviewable() || p.Candidate() || p.Held() || p.window == nil || p.window != other.window || !p.PositiveClearance || g.window != nil || g.ui.seq != 0 {
		t.Fatal("capture published a question, authority, or per-packet allocations")
	}
	g.changedLocked(udp.Outcome{Code: "state_changed"})
	if g.canOpenLocked(p.window, 1700, now()) {
		t.Fatal("admitted a stale queued opportunity")
	}
	g.stopAutoLocked("operator_stopped")
	if g.automatic != nil || g.window != nil || g.ui.events[1].Code != "auto_review_stopped" {
		t.Fatal("listener survived stop")
	}
}

func TestAutomaticReviewBoundedCooldown(t *testing.T) {
	a := automaticReview{}
	at := uint64(16)
	for i := range a.quiet {
		port := uint16(i + 1)
		if a.suppressed(port, at) {
			t.Fatal("unrelated port blocked early")
		}
		a.silence(port, at)
		if !a.suppressed(port, at) {
			t.Fatal("repeated question")
		}
	}
	cutoff := at + uint64(udp.AutoCooldownMS)*uint64(time.Millisecond)
	if !a.suppressed(1900, cutoff-1) || a.suppressed(1900, cutoff) || a.suppressed(1, cutoff) {
		t.Fatal("incorrect cooldown limit")
	}
}

func TestAutomaticReviewShutdownAndManualWatch(t *testing.T) {
	g := gate{temporary: true, session: 11}
	w := &reviewWindow{Question: Question{ID: 91, Port: 123}, started: now()}
	g.window = w
	g.automatic = &automaticReview{}
	g.stopAutoLocked("operator_stopped")
	if g.window != w {
		t.Fatal("manual watch was cancelled")
	}
	w.automatic = true
	g.automatic = &automaticReview{}
	g.retireLocked("protection_stopped")
	if g.automatic != nil || g.window != nil || !g.ui.closed[0].view.Automatic || g.ui.closed[0].view.State != "superseded" {
		t.Fatal("failed to retire automatic review")
	}
}
