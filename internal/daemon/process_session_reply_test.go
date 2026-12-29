package daemon

import (
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/phasea"
)

// Only model entry into the ordinary-reply branch and lifecycle invalidation.
// This does not emulate kernel receipt verification.
type processReplyPlane struct {
	phasea.Controller
	invalidations int
}

func (p *processReplyPlane) Invalidate() error {
	p.invalidations++
	return nil
}

func TestProcessSessionOrdinaryReply(t *testing.T) {
	x := newSessionCase(t)
	now := time.Now()
	x.Now = func() time.Time { return now }
	f := x.flow(1)
	first := x.Observe(f, "udp")
	l := x.confirm(t, x.preview(t, first, "allow", "current", "current"))
	out := x.flow(2)
	send := x.Observe(out, "udp")
	if send.Rule != sessionPrefix+l.ID || send.State != "allowed" {
		t.Fatal(send.Rule)
	}
	plane := &processReplyPlane{}
	old := phasea.Live
	phasea.Live = plane
	defer func() { phasea.Live = old }()
	reply := out
	reply.Direction = "incoming"
	reply = identity.WithQueueOutputInterface(reply, 0)
	reply.Interface = out.Interface
	if _, ok := reply.QueueOutputInterface(); ok {
		t.Fatal("synthetic output evidence")
	}
	// Use the same socket and holder fingerprint on the response.
	observe := func() Event { return x.observeResolvedLocked(reply, phasea.OrdinaryReply, x.resolve(out)) }
	reply.Interface++
	if v := observe(); v.State != "blocked" {
		t.Fatal("another device", v.State)
	}
	reply.Interface--
	v := observe()
	if v.State != "allowed" || v.sessionPin == nil || !v.SessionLive() || v.Token != phasea.OrdinaryReply {
		t.Fatal("missing reply proof", v.State, v.Rule)
	}
	now = send.Deadline.Add(-time.Millisecond)
	if last := x.Observe(out, "udp"); last.State != "allowed" || !last.Deadline.Equal(send.Deadline) {
		t.Fatal("witness changed", last.State)
	}
	now = send.Deadline
	if expired := observe(); expired.State != "blocked" {
		t.Fatal("expired send witness", expired.State)
	}
	if err := x.revokeSession(l.ID, x.p.UID, false); err != nil || plane.invalidations != 1 || v.SessionLive() {
		t.Fatal("permission outlived revoke", err, plane.invalidations)
	}
	if revoked := observe(); revoked.State != "blocked" {
		t.Fatal(revoked.State)
	}
}
