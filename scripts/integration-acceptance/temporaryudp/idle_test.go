//go:build linux

package temporaryudp_test

import (
	"slices"
	"testing"
	"time"

	udp "flowgate/internal/temporaryudp"
)

// The reply window starts at a permitted send. A reply is not a new
// outbound send, and the permission itself has a separate fixed lifetime.
func TestTemporaryUDPReplyIdle(t *testing.T) {
	g := setup(t)
	c := g.client
	s := g.must(c.Status())
	expect(t, s.Features != nil && s.Features.ReplyIdleMS > 0, "missing reply idle contract")
	duration := s.Features.ReplyIdleMS + 8000
	expect(t, duration <= s.Features.MaxDurationMS, "fixture needs a grant longer than reply idle", s.Features)
	consent := udp.Consent{MachineAcknowledged: true, HiddenRiskAcknowledged: true, DurationChosen: true}
	grant := g.confirm(g.preview(s, false, uint32(duration)), consent)
	expect(t, int(grant.ReplyIdleMS) == s.Features.ReplyIdleMS && int(grant.DurationMS) == duration, "changed clocks", grant)
	ns := func(value string) uint64 {
		n, ok := udp.Decimal(value, false)
		expect(t, ok, "invalid daemon time", value)
		return n
	}
	// Take a conservative upper bound after observing actual delivery.
	// Only read the inventory over the Unix socket during the idle window.
	flow := g.flow()
	g.sendTo(flow, "original", peerA, service)
	g.received("original", true)
	g.reply(flow, "original", true)
	s = g.must(c.Status())
	start := ns(s.AtNS)
	bound := start + uint64(grant.ReplyIdleMS)*1000000
	end := ns(grant.EndNS)
	expect(t, bound < end && slices.Contains(s.Permissions, grant), "insufficient lifetime", grant)
	t.Logf("socket=%s permission=%s epoch=%s grant_ms=%d reply_idle_ms=%d start_ns=%s observed_ns=%d idle_bound_ns=%d end_ns=%d",
		flow.LocalAddr(), grant.ID, grant.Epoch, grant.DurationMS, grant.ReplyIdleMS, grant.StartNS, start, bound, end)
	limit := time.Now().Add(time.Duration(duration)*time.Millisecond + 5*time.Second)
	until := func(target uint64) *udp.Response {
		for time.Now().Before(limit) {
			v := g.must(c.Status())
			expect(t, v.Session == s.Session && v.Available && v.Authorized && slices.Equal(v.Attachments, s.Attachments), "session changed", v)
			now := ns(v.AtNS)
			// Removing an expired permission changes the review revision.
			expect(t, (v.Revision == s.Revision) == (now < end), "wrong revision boundary", s.Revision, now, v)
			if now >= target {
				return v
			}
			expect(t, slices.Contains(v.Permissions, grant), "premature expiry", now, grant)
			time.Sleep(min(time.Duration(target-now), 250*time.Millisecond))
		}
		t.Fatalf("no inventory boundary at %d before %s", target, limit)
		return nil
	}
	v := until(bound)
	expect(t, ns(v.AtNS) < end && slices.Contains(v.Permissions, grant), "permission ended before idle check")
	g.reply(flow, "original", false)
	v = g.must(c.Status())
	expect(t, ns(v.AtNS) < end && slices.Contains(v.Permissions, grant), "permission lost during reply check")
	t.Logf("idle reply absent with permission active at_ns=%s", v.AtNS)
	g.sendTo(flow, "renewed", peerA, service)
	g.received("renewed", true)
	g.reply(flow, "renewed", true)
	v = until(end)
	expect(t, len(v.Permissions) == 0, "grant still active after expiry", v)
	t.Logf("expired at_ns=%s", v.AtNS)
	g.sendTo(flow, "expired", peerA, service)
	g.received("expired", false)
	g.reply(flow, "renewed", false)
	expect(t, slices.ContainsFunc(g.history(), func(o udp.Outcome) bool {
		return o.Code == "permission_expired" && o.PermissionID == grant.ID && o.Epoch == grant.Epoch && o.Reason == "duration_elapsed" && ns(o.AtNS) >= end
	}), "no matching natural expiration")

	// A separate reviewed approval is needed after expiration.
	next := g.confirm(g.preview(g.must(c.Status()), false, 0), udp.Consent{
		MachineAcknowledged: true, HiddenRiskAcknowledged: true,
	})
	expect(t, next.ID != grant.ID || next.Epoch != grant.Epoch, "stale permission identity")
	g.sendTo(flow, "fresh", peerA, service)
	g.received("fresh", true)
	g.reply(flow, "fresh", true)
	g.end(next)
	g.sendTo(flow, "ended", peerA, service)
	g.received("ended", false)
	g.received("expired", false)
	expect(t, slices.ContainsFunc(g.history(), func(o udp.Outcome) bool {
		return o.Code == "permission_ended" && o.PermissionID == next.ID && o.Epoch == next.Epoch
	}), "no matching explicit termination")
}
