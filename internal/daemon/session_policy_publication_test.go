package daemon

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/phasea"
	"flowgate/internal/policy"
)

// Use the durable transaction without a subsequent blanket cache reset.
func (x *sessionCase) publishSessionTestRules(t *testing.T, rules ...policy.Rule) {
	t.Helper()
	x.mu.Lock()
	defer x.unlockAndSettle()
	if err := x.publishRulesLocked(rules); err != nil {
		t.Fatal(err)
	}
}

func TestProcessSessionDeleteWildcardRestriction(t *testing.T) {
	x := newSessionCase(t)
	x.SaveRules = func([]policy.Rule) error { return nil }
	block := x.rule("block")
	block.Filter.RemoteAddress = "10.0.0.7"
	x.publishSessionTestRules(t, block)
	first, restricted := x.flow(1), x.flow(2)
	restricted.Remote = netip.MustParseAddrPort("10.0.0.7:3128")
	l := x.confirm(t, x.preview(t, x.Observe(first, "udp"), "allow", "any", "any"))
	pin := x.sessions[l.ID].session.pin
	if v := x.Observe(restricted, "udp"); v.Rule != block.ID || v.State != "blocked" {
		t.Fatal("configured restriction did not win", v.Rule, v.State)
	}
	if _, err := x.DeleteRule(x.Generation, block.ID, &block.Version, x.p.UID, true); err != nil {
		t.Fatal(err)
	}
	waitRememberedSettlement(t, x.Engine)
	if pin.Alive() || x.sessionActive.Load() || len(x.sessions) != 0 {
		t.Fatal("removing a restriction retained the wildcard permission")
	}
	for _, f := range []identity.Flow{first, restricted} {
		if v := x.Observe(f, "udp"); v.State != "awaiting-decision" {
			t.Fatal("removed restriction broadened authority", v.Rule, v.State)
		}
	}
}

func TestProcessSessionExpiringBlockPublication(t *testing.T) {
	for _, path := range []string{"save", "remember"} {
		t.Run(path, func(t *testing.T) {
			x := newSessionCase(t)
			now := time.Now()
			x.Now = func() time.Time { return now }
			x.SaveRules = func([]policy.Rule) error { return nil }
			first, target := x.flow(1), x.flow(2)
			target.Remote = netip.MustParseAddrPort("10.0.0.7:3128")
			l := x.confirm(t, x.preview(t, x.Observe(first, "udp"), "allow", "any", "any"))
			pin := x.sessions[l.ID].session.pin
			if v := x.Observe(target, "udp"); v.State != "allowed" || v.Rule != sessionPrefix+l.ID {
				t.Fatal("expected permission on target before publication", v.State, v.Rule)
			}
			var block policy.Rule
			if path == "remember" {
				// A second local address is outside the permission. Remember
				// covers the destination and service on either local address.
				other := target
				other.Local = netip.MustParseAddrPort("10.0.0.9:45003")
				v := x.Observe(other, "udp")
				if v.State != "awaiting-decision" {
					t.Fatal("wildcard ignored a different local address", v.Rule, v.State)
				}
				d, err := x.Decide(v.ID, "block", "application", x.p.UID, false)
				if err != nil || d.State != "blocked" || d.decided == nil {
					t.Fatal("Remember did not save its Block", d.State, err)
				}
				block = *d.decided
			} else {
				block = x.rule("block")
				block.ID, block.Priority, block.Expires = "temporary", 100, now.Add(time.Hour)
				block.Filter.RemoteAddress, block.Filter.RemotePort = target.Remote.Addr().String(), target.Remote.Port()
				x.publishSessionTestRules(t, block)
			}
			if !now.Before(block.Expires) || pin.Alive() || len(x.sessions) != 0 || x.NeedsUDPObservation(target) {
				t.Fatal("expiring Block did not retire the permission")
			}
			if v := x.Observe(target, "udp"); v.State != "blocked" || v.Rule != block.ID {
				t.Fatal("expected current Block", v.State, v.Rule)
			}
			now = block.Expires
			for _, f := range []identity.Flow{first, target} {
				if v := x.Observe(f, "udp"); v.State != "awaiting-decision" {
					t.Fatal("expiry revived authority", v.State, v.Rule)
				}
			}
		})
	}
}

func TestProcessSessionTriggerInvalidation(t *testing.T) {
	for _, path := range []string{"expired", "disabled"} {
		t.Run(path, func(t *testing.T) {
			x := newSessionCase(t)
			now := time.Now()
			x.Now = func() time.Time { return now }
			x.SaveRules = func([]policy.Rule) error { return nil }
			ask := x.rule("ask")
			ask.Expires = now.Add(time.Hour)
			x.publishSessionTestRules(t, ask)
			l := x.confirm(t, x.preview(t, x.Observe(x.flow(1), "udp"), "allow", "any", "any"))
			pin := x.sessions[l.ID].session.pin
			if path == "expired" {
				// Even a disjoint transaction may not carry an expired Ask.
				now = ask.Expires
				x.publishSessionTestRules(t, ask, otherSessionRule(x, "allow"))
				if pin.Alive() {
					t.Fatal("expired Ask survived publication")
				}
			} else {
				if err := x.ChangeRule(x.Generation, ask.ID, "disable", &ask.Version, x.p.UID, true); err != nil {
					t.Fatal(err)
				}
				if pin.Alive() {
					t.Fatal("disabled trigger left pin open")
				}
				ask.Version++
				if err := x.ChangeRule(x.Generation, ask.ID, "enable", &ask.Version, x.p.UID, true); err != nil {
					t.Fatal(err)
				}
			}
			if v := x.Observe(x.flow(2), "udp"); pin.Alive() || len(x.sessions) != 0 || v.State != "awaiting-decision" {
				t.Fatal("authority survived trigger invalidation", v.State, v.Rule)
			}
		})
	}
}

func TestProcessSessionReplyAcrossIncomingBlock(t *testing.T) {
	x := newSessionCase(t)
	x.SaveRules = func([]policy.Rule) error { return nil }
	l := x.confirm(t, x.preview(t, x.Observe(x.flow(1), "udp"), "allow", "current", "current"))
	out := x.flow(2)
	reply := identity.WithQueueOutputInterface(out, 0)
	reply.Direction, reply.Interface = "incoming", out.Interface
	plane, old := &processReplyPlane{}, phasea.Live
	phasea.Live = plane
	defer func() { phasea.Live = old }()
	receive := func() Event {
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.observeResolvedLocked(reply, phasea.OrdinaryReply, x.resolve(out))
	}
	send := func() {
		t.Helper()
		if v := x.Observe(out, "udp"); v.State != "allowed" || v.Rule != sessionPrefix+l.ID {
			t.Fatal("disjoint incoming rule revoked outgoing permission", v.State, v.Rule)
		}
	}
	send()
	prior := receive()
	if prior.State != "allowed" || prior.sessionPin == nil {
		t.Fatal("missing initial ordinary reply proof")
	}
	block := x.rule("block")
	block.Filter.Direction = "incoming"
	x.publishSessionTestRules(t, block)
	if !prior.SessionLive() || prior.queuePolicyEpoch == x.QueuePolicyEpoch() || plane.invalidations == 0 {
		t.Fatal("old reply must lose its epoch even when its pin survives")
	}
	send()
	if v := receive(); v.State != "blocked" || v.Rule != block.ID {
		t.Fatal("incoming Block lost to outgoing right", v.State, v.Rule)
	}
	if _, err := x.DeleteRule(x.Generation, block.ID, &block.Version, x.p.UID, true); err != nil {
		t.Fatal(err)
	}
	waitRememberedSettlement(t, x.Engine)
	if v := receive(); v.State != "blocked" || v.Rule != phasea.OrdinaryReply {
		t.Fatal("pre-publication send survived removal", v.State, v.Rule)
	}
	send()
	if v := receive(); v.State != "allowed" || v.sessionPin != prior.sessionPin || v.queuePolicyEpoch != x.QueuePolicyEpoch() {
		t.Fatal("fresh send did not re-establish reply proof", v.State, v.Rule)
	}
}

func TestProcessSessionExistingRestrictionExpires(t *testing.T) {
	for _, scope := range []string{"current", "any"} {
		t.Run(scope, func(t *testing.T) {
			x := newSessionCase(t)
			now := time.Now()
			x.Now = func() time.Time { return now }
			first, target := x.flow(1), x.flow(2)
			target.Remote = netip.MustParseAddrPort("10.0.0.7:3128")
			block := x.rule("block")
			block.Filter.RemoteAddress = "10.0.0.7"
			block.Expires = now.Add(8 * time.Second)
			other := otherSessionRule(x, "block")
			other.Expires = now.Add(time.Second)
			disabled := block
			disabled.ID, disabled.Disabled, disabled.Expires = "off", true, other.Expires.Add(time.Second)
			later := block
			later.ID, later.Expires, later.Filter.RemoteAddress = "later", block.Expires.Add(time.Second), "10.0.0.9"
			x.rules = []policy.Rule{later, block, other, disabled}
			v := x.Observe(first, "udp")
			q := x.preview(t, v, "allow", scope, "any")
			l := x.confirm(t, q)
			pin := x.sessions[l.ID].session.pin
			until := x.sessions[l.ID].Until
			if scope == "any" && !until.Equal(block.Expires) || scope == "current" && !until.IsZero() {
				t.Fatal("wrong policy horizon", until)
			}
			now = other.Expires
			if x.Observe(first, "udp").Rule != sessionPrefix+l.ID || x.Observe(target, "udp").Rule != block.ID {
				t.Fatal("unrelated deadline or precedence")
			}
			now = block.Expires
			if got := x.Observe(target, "udp"); got.State != "awaiting-decision" {
				t.Fatal("restriction expiry expanded a permission", got.Rule)
			}
			if scope == "any" {
				if pin.Alive() || len(x.sessions) != 0 || x.Observe(first, "udp").State != "awaiting-decision" {
					t.Fatal("overlap still active")
				}
			} else if !pin.Alive() || x.Observe(first, "udp").Rule != sessionPrefix+l.ID {
				t.Fatal("unrelated address retired narrow scope")
			}
		})
	}
}

func TestProcessSessionPreviewExpiresWithRestriction(t *testing.T) {
	x := newSessionCase(t)
	now := time.Now()
	x.Now = func() time.Time { return now }
	block := x.rule("block")
	block.Filter.RemotePort = 9988
	block.Expires = now.Add(7 * time.Second)
	x.rules = []policy.Rule{block}
	q := x.preview(t, x.Observe(x.flow(1), "udp"), "allow", "any", "any")
	now = block.Expires
	if _, _, err := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID)); err == nil || len(x.sessions) != 0 {
		t.Fatal("review crossed restriction expiry")
	}
}

// A final write uses real time. Simulate a delayed writer by evaluating the
// request in the past and leaving its pin open until after the guard runs.
func TestProcessSessionPolicyHorizonAtWrite(t *testing.T) {
	x := newSessionCase(t)
	now := time.Now().Add(-time.Hour)
	x.Now = func() time.Time { return now }
	block := x.rule("block")
	block.Filter.RemoteAddress = "10.0.0.7"
	block.Expires = now.Add(15 * time.Second)
	x.rules = []policy.Rule{block}
	v := x.Observe(x.flow(1), "udp")
	q := x.preview(t, v, "allow", "any", "any")
	review := x.sessionReviews[q.PreviewToken].preview
	if !strings.Contains(review.Permission.Description, block.Expires.UTC().Format(time.RFC3339Nano)) {
		t.Fatal("review omitted the policy limit")
	}
	l := x.confirm(t, q)
	if l.Description != review.Permission.Description {
		t.Fatal("installed permission changed the reviewed limit")
	}
	send := x.Observe(x.flow(2), "udp")
	_, deadline := send.QueueSchedulingHint()
	if send.State != "allowed" || !deadline.Equal(block.Expires) || !send.SessionLive() {
		t.Fatal("missing policy deadline on fresh session send", send.State, deadline)
	}
	if guard := x.RetainedSessionGuard(v.ID); guard == nil || guard() {
		t.Fatal("retained Allow could cross an intersecting rule expiry")
	}
}
