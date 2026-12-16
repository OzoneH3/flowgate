//go:build linux

package temporaryudp_test

import (
	"context"
	"errors"
	"flowgate/internal/daemon"
	udp "flowgate/internal/temporaryudp"
	"fmt"
	"os"
	"testing"
	"time"
)

func (g *guest) enableAuto(mode string) *udp.Response {
	g.t.Helper()
	state := g.must(g.client.Status())
	expect(g.t, state.AutoReview == nil && state.Features.AutoCooldownMS == 30000 && state.Features.InteractivePreviewMS == 30000, "unexpected auto default")
	q := scope(state)
	q.Mode, q.Port = mode, 0
	state = g.must(g.client.AutoReview(q))
	expect(g.t, state.AutoReview != nil && state.AutoReview.ID != "" && state.AutoReview.Mode == mode && state.Review == nil && state.State == "idle" && len(state.Permissions) == 0, "enabling notifications opened traffic")
	q = scope(state)
	q.Mode, q.Port = mode, 0
	r, err := g.client.AutoReview(q)
	expect(g.t, err != nil && r.ErrorCode == "review_busy", "silently replaced another subscription")
	return state
}

func (g *guest) interactive(s *udp.Response) daemon.Response {
	g.t.Helper()
	q := proposal(s, false, 0)
	q.Interactive = true
	r, err := g.client.Preview(q)
	v := g.must(r, err)
	expect(g.t, v.Preview != nil && r.PreviewToken != "", "missing interactive preview")
	at, _ := udp.Decimal(v.AtNS, false)
	until, _ := udp.Decimal(v.Preview.ExpiresNS, false)
	expect(g.t, until > at && until-at <= uint64(udp.InteractivePreviewMS)*uint64(time.Millisecond), "invalid reading interval")
	g.t.Logf("preview original=%s remaining_ms=%d cutoff=%s", v.Preview.Original, (until-at)/1000000, v.Preview.FirstCutoffNS)
	return r
}

func TestTemporaryUDPAutomatic(t *testing.T) {
	g := setup(t)
	c := g.client
	a := g.flow()
	g.sendTo(a, "off", peerA, service)
	g.received("off", false)
	expect(t, g.must(c.Status()).Review == nil, "unsolicited review")
	// The known local listener also supplies the positive control. Never
	// send to a public address to test a mismatched Internet subscription.
	off := scope(g.must(c.Status()))
	off.Port, off.Mode, off.Zone = 0, "retained", "internet"
	internet := g.must(c.AutoReview(off))
	g.sendTo(a, "off-zone", peerA, service)
	g.received("off-zone", false)
	expect(t, g.must(c.Status()).Review == nil, "promoted off-zone traffic")
	g.must(c.StopAutoReview(internet.AutoReview.ID))
	cfg := g.enableAuto("retained")
	id := cfg.AutoReview.ID
	g.sendTo(a, "declined-auto", peerA, service)
	pending := g.pending(cfg, 1, 1)
	expect(t, pending.Review.Automatic && pending.Review.Port == service, "missing actual service")
	old := g.interactive(pending)
	g.must(c.Decline(pending.Review.ID))
	g.received("declined-auto", false)
	consent := udp.Consent{MachineAcknowledged: true, HiddenRiskAcknowledged: true}
	stale, err := c.Confirm(old.PreviewToken, consent)
	expect(t, err != nil && stale.ErrorCode == "stale_state", "stale automatic preview authorized")
	g.sendTo(a, "cooldown", peerB, service)
	g.received("cooldown", false)
	state := g.must(c.Status())
	expect(t, state.Review == nil && state.AutoReview.ID == id && len(state.Permissions) == 0, "decline cooldown lost")
	g.sendTo(a, "second-service", peerA, service+1)
	pending = g.pending(state, 1, 1)
	expect(t, pending.Review.Port == service+1, "review on different service lost")
	state = g.must(c.StopAutoReview(id))
	expect(t, state.AutoReview == nil && state.Review == nil && len(state.Permissions) == 0, "stopped subscription left a question")
	g.received("second-service", false)
	cfg = g.enableAuto("retained")
	stale, err = c.StopAutoReview(id)
	expect(t, err != nil && stale.ErrorCode == "stale_auto_review" && stale.TemporaryUDP.AutoReview.ID == cfg.AutoReview.ID, "stale client stopped the replacement")
	b := g.flow()
	g.sendTo(b, "human", peerA, service)
	pending = g.pending(cfg, 1, 1)
	old = g.preview(pending, false, 0)
	reviewed := g.interactive(pending)
	expect(t, reviewed.TemporaryUDP.Preview.ExpiresNS == pending.Review.FirstCutoffNS, "retained deadline changed")
	g.received("human", false)
	time.Sleep(3150 * time.Millisecond)
	stale, err = c.Confirm(old.PreviewToken, consent)
	expect(t, err != nil && stale.ErrorCode == "preview_unavailable", "legacy token extended")
	lease := g.confirm(reviewed, consent)
	g.received("human", true)
	g.reply(b, "human", true)
	state = g.must(c.StopAutoReview(cfg.AutoReview.ID))
	expect(t, state.AutoReview == nil && len(state.Permissions) == 1, "stopping notifications revoked a separate grant")
	g.end(lease)
	g.reply(b, "human", false)
	cfg = g.enableAuto("retry-only")
	d := g.flow()
	g.sendTo(d, "discard", peerA, service)
	pending = g.pending(cfg, 1, 0)
	expect(t, pending.Review.RetryRequired && pending.Review.FirstCutoffNS == "0", "discard presented as held")
	reviewed = g.interactive(pending)
	bad, err := c.Confirm(reviewed.PreviewToken, consent)
	expect(t, err != nil && bad.ErrorCode == "acknowledgement_required", "missing future acknowledgement")
	reviewed = g.interactive(g.must(c.Status()))
	time.Sleep(3500 * time.Millisecond)
	consent.FutureAcknowledged = true
	lease = g.confirm(reviewed, consent)
	g.received("discard", false)
	g.sendTo(d, "retry", peerA, service)
	g.received("retry", true)
	g.reply(d, "retry", true)
	g.end(lease)
	g.must(c.StopAutoReview(cfg.AutoReview.ID))
	g.requireOutcomes("auto_review_started", "review_created", "traffic_retained", "permission_declined", "auto_review_stopped", "permission_activated", "permission_ended", "future_send_required")
}

func TestTemporaryUDPReadingTime(t *testing.T) {
	g := setup(t)
	c := g.client
	a := g.flow()
	cfg := g.enableAuto("retained")
	g.sendTo(a, "original", peerA, service)
	pending := g.pending(cfg, 1, 1)
	original := g.interactive(pending)
	consent := udp.Consent{MachineAcknowledged: true, HiddenRiskAcknowledged: true}
	time.Sleep(5200 * time.Millisecond)
	r, err := c.Confirm(original.PreviewToken, consent)
	expect(t, err != nil && r.ErrorCode == "preview_unavailable", "original token lasted beyond retention")
	state := g.must(c.Status())
	expect(t, state.Review != nil && state.Review.RetryRequired && state.Review.Retained == 0, "missing expiration")
	missed := g.interactive(state)
	r, err = c.Confirm(missed.PreviewToken, consent)
	expect(t, err != nil && r.ErrorCode == "acknowledgement_required", "silent conversion to future sends")
	next := g.interactive(g.must(c.Status()))
	consent.FutureAcknowledged = true
	time.Sleep(4500 * time.Millisecond)
	lease := g.confirm(next, consent)
	g.received("original", false)
	g.sendTo(a, "fresh", peerA, service)
	g.received("fresh", true)
	g.reply(a, "fresh", true)
	g.end(lease)
	g.must(c.StopAutoReview(cfg.AutoReview.ID))
	snap := g.must(c.Status())
	expired := g.interactive(snap)
	time.Sleep(3250 * time.Millisecond)
	q := proposal(snap, false, 0)
	q.Interactive = true
	r, err = c.Preview(q)
	expect(t, err != nil && r.ErrorCode == "snapshot_expired", "allowed stale snapshot")
	later := g.interactive(g.must(c.Status()))
	time.Sleep(27200 * time.Millisecond)
	consent.FutureAcknowledged = false
	r, err = c.Confirm(expired.PreviewToken, consent)
	expect(t, err != nil && r.ErrorCode == "preview_unavailable", "30s preview did not expire")
	lease = g.confirm(later, consent)
	g.sendTo(a, "advance", peerA, service)
	g.received("advance", true)
	g.reply(a, "advance", true)
	g.end(lease)
	g.requireOutcomes("original_expired", "permission_refused", "future_send_required", "permission_ended")
}

// The daemon owns the opt-in. An absent UI, a cancelled read, and a manual
// watch expiring must not turn it into a grant or consume its next event.
func TestTemporaryUDPAutomaticIdle(t *testing.T) {
	if os.Getenv("FLOWGATE_UDP_LONG_WATCH") != "1" {
		t.Skip("requires uninterrupted two-minute guest trial")
	}
	g := setup(t)
	cfg := g.enableAuto("retained")
	c := g.client
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err := c.WaitContext(ctx, cfg.Sequence)
	expect(t, errors.Is(err, context.DeadlineExceeded), "cancelled wait", err)
	manual := g.watch("retry-only")
	expect(t, manual.AutoReview != nil && manual.AutoReview.ID == cfg.AutoReview.ID && !manual.Review.Automatic, "manual watch displaced notification setting")
	a := g.flow()
	g.sendTo(a, "other-service-during-manual", peerA, service+1)
	g.received("other-service-during-manual", false)
	s := g.must(c.Status())
	expect(t, s.Review != nil && s.Review.ID == manual.Review.ID && s.State == "waiting" && s.Review.FlowCount == 0, "manual watch did not have priority")
	time.Sleep(121 * time.Second)
	reconnected, err := daemon.NewTemporaryUDPClient(g.path, callList(t, g.path))
	if err != nil {
		t.Fatal(err)
	}
	s = g.must(reconnected.Status())
	expect(t, s.Review == nil && s.AutoReview != nil && s.AutoReview.ID == cfg.AutoReview.ID && len(s.Permissions) == 0, "passive opt-in lost with no subscriber")
	g.sendTo(a, "late-service", peerA, service+1)
	g.received("late-service", false)
	g.client = reconnected
	pending := g.pending(s, 1, 1)
	expect(t, pending.Review.Automatic && pending.Review.Port == service+1, "missing notification after idle")
	s = g.must(reconnected.StopAutoReview(cfg.AutoReview.ID))
	expect(t, s.Review == nil && s.AutoReview == nil && len(s.Permissions) == 0, "implicit release at opt-out")
	g.received("late-service", false)
	t.Log("PASS manual priority, cancelled subscriber, offline for 121 seconds, catch-up event and opt-out")
}

// Same-service retries need no new answer in retry-only mode until the
// observed flow set changes. A new peer invalidates even a long-lived token.
func TestTemporaryUDPAutomaticPeers(t *testing.T) {
	g := setup(t)
	c := g.client
	a := g.flow()
	cfg := g.enableAuto("retry-only")
	g.sendTo(a, "first-peer", peerA, service)
	s := g.pending(cfg, 1, 0)
	old := g.interactive(s)
	for i := 0; i < 4; i++ {
		g.sendTo(a, fmt.Sprintf("again-%d", i), peerA, service)
		time.Sleep(45 * time.Millisecond)
	}
	same := g.must(c.Status())
	expect(t, same.Revision == s.Revision && same.Review != nil && same.Review.FlowCount == 1 && same.Review.Retained == 0, "retry changed scope")
	g.sendTo(a, "other-peer", peerB, service)
	after := same.Sequence
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		s = g.must(c.Wait(after))
		if s.Review != nil && s.Review.FlowCount == 2 {
			break
		}
		after = s.Sequence
	}
	expect(t, s.Review != nil && s.Review.FlowCount == 2 && s.Revision != same.Revision, "second peer did not invalidate old review")
	ack := udp.Consent{MachineAcknowledged: true, HiddenRiskAcknowledged: true, FutureAcknowledged: true}
	stale, err := c.Confirm(old.PreviewToken, ack)
	expect(t, err != nil && stale.ErrorCode == "stale_state", "stale peer selection approved")
	g.received("first-peer", false)
	g.received("other-peer", false)
	now := g.interactive(g.must(c.Status()))
	time.Sleep(3200 * time.Millisecond)
	l := g.confirm(now, ack)
	expect(t, l.Peer == peerA && l.Target == "exact", "expanded peer scope")
	g.must(c.StopAutoReview(cfg.AutoReview.ID))
	g.sendTo(a, "authorized-peer", peerA, service)
	g.sendTo(a, "excluded-peer", peerB, service)
	g.received("authorized-peer", true)
	g.reply(a, "authorized-peer", true)
	g.received("excluded-peer", false)
	g.received("first-peer", false)
	g.received("other-peer", false)
	for i := 0; i < 4; i++ {
		g.received(fmt.Sprintf("again-%d", i), false)
	}
	g.end(l)
	t.Log("PASS repeated attempts, additional peer, exact decision and no resend")
}
