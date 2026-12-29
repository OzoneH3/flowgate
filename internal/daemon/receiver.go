package daemon

import (
	"encoding/binary"
	"encoding/hex"
	"flowgate/internal/identity"
	"flowgate/internal/phasea"

	"strings"
	"time"
)

// A listener's diagnostic cookie is independent of the object label captured
// at arrival. Neither one identifies a process. Ambiguous or unsupported
// ordinary attribution cannot be converted into a network exception here.
func receiveCookie(f identity.Flow, a identity.Attribution) (uint64, bool) {
	if f.Direction != "incoming" || f.Protocol != "udp" || !f.Local.Addr().Is4() || !f.Remote.Addr().Is4() ||
		f.NetNS == "" || f.Interface == 0 || !a.VisibilityComplete || len(a.Sockets) != 1 ||
		a.Fingerprint == "" || a.Application == nil || a.Principal() == nil || a.Application.Key == "" ||
		a.Application.Revision == "" {
		return 0, false
	}
	s := a.Sockets[0]
	if s.Protocol != "udp" || s.Inode == 0 || f.NetNS != s.NetNS || s.Local.Port() != f.Local.Port() ||
		(!s.Local.Addr().IsUnspecified() && s.Local.Addr().Unmap() != f.Local.Addr()) ||
		(s.Remote.Port() != 0 && s.Remote != f.Remote) || (s.Interface != 0 && s.Interface != f.Interface) {
		return 0, false
	}
	if s.UID != a.Principal().UID {
		return 0, false
	}
	b, err := hex.DecodeString(s.Cookie)
	if err != nil || len(b) != 8 {
		return 0, false
	}
	n := binary.NativeEndian.Uint64(b)
	return n, n != 0 && n != ^uint64(0)
}

// Only a directly verified, single native holder can carry evidence through
// monitoring. All ordinary sends keep their existing evaluation path.
func continuityIdentity(a identity.Attribution) string {
	if !a.VisibilityComplete || len(a.Owners) != 1 || a.Application == nil || a.Application.Kind != "native" ||
		a.Application.Hosted != nil || a.Association != nil || a.Application.Key == "" ||
		a.Application.Revision == "" || a.ReportedWine != nil || identity.RuntimeRuleBlocked(a.Application) != "" {
		return ""
	}
	o := a.Owners[0]
	if o.PID <= 0 || o.ThreadGroup != o.PID || o.Start == "" || o.BootID == "" || o.PIDNS == "" ||
		o.NetNS == "" || o.MountNS == "" || o.Executable == "" || o.ExecutableRevision == "" ||
		o.Application.Key != a.Application.Key || o.Application.Revision != a.Application.Revision ||
		o.Executable != a.Application.Executable || o.ExecutableRevision != a.Application.Revision {
		return ""
	}
	return a.Fingerprint
}

func sooner(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// A return never opens an unsolicited listener. Re-evaluate the exact outgoing
// entitlement in addition to the hardware-independent prior-send check.
// An incoming configured Ask or Block remains an ordinary incoming decision.
func (e *Engine) outgoingRightLocked(f identity.Flow, a identity.Attribution, now time.Time) (time.Time, bool) {
	until, _, ok := e.outgoingEntitlementLocked(f, a, now)
	return until, ok
}
func (e *Engine) outgoingEntitlementLocked(f identity.Flow, a identity.Attribution, now time.Time) (time.Time, *sessionBinding, bool) {
	f.Direction = "outgoing"
	// Never synthesize private output-interface evidence from a receive event.
	action, rule, _, lease := e.policyLocked(f, a, now)
	v := e.events[f.Key()+"|udp"]
	if phaseRefusal(v, now) {
		return time.Time{}, nil, false
	}
	if action == "allow" {
		if lease != nil {
			return lease.Until, lease.session, true
		}
		if r := e.ruleLocked(rule); r != nil {
			return r.Expires, nil, true
		}
		return time.Time{}, nil, false
	}
	// Reuse only a matching, actually observed outgoing witness. Never
	// manufacture output-interface evidence by reversing a received packet.
	if action == "ask" && v != nil && v.State == "allowed" && v.sessionPin != nil && v.Flow.Interface == f.Interface &&
		v.Attribution.Fingerprint == a.Fingerprint && now.Before(v.Deadline) {
		if act, id, _, l := e.policyLocked(v.Flow, a, now); act == "allow" && l != nil && l.session != nil && id == v.Rule {
			return sooner(v.Deadline, l.Until), l.session, true
		}
	}
	if action == "ask" && v != nil && v.State == "allowed" && strings.HasPrefix(v.Rule, "once:") &&
		now.Before(v.Deadline) && v.Attribution.Fingerprint == a.Fingerprint {
		return v.Deadline, nil, true
	}
	return time.Time{}, nil, false
}

func (e *Engine) prepareReceiveLocked(p *phasea.Item, v *Event, a identity.Attribution, deadline time.Time) bool {
	if v.State != "allowed" || v.capacity || v.Flow.Key() != p.Flow.Key() || v.Flow.Interface != p.Flow.Interface {
		return false
	}
	c, ok := receiveCookie(p.Flow, a)
	if !ok {
		return false
	}
	if p.Response {
		until, ok := e.outgoingRightLocked(p.Flow, a, e.Now())
		if !ok {
			return false
		}
		deadline = sooner(deadline, until)
	}
	_, until := v.QueueSchedulingHint()
	deadline = sooner(deadline, until)
	if strings.HasPrefix(v.Rule, "once:") || strings.HasPrefix(v.Rule, leaseRulePrefix) {
		deadline = sooner(deadline, v.Deadline)
	}
	if p.Reactivated && !a.FreshConnectionProof() {
		return false
	}
	if t := v.scopedTemporary; t != nil {
		if !t.live() {
			return false
		}
		p.PermissionEndNS = uint64(t.end)
	}
	if err := phasea.Live.Permit(p, c, continuityIdentity(a), deadline); err != nil {

		return false
	}
	p.ReleaseEpoch = e.queuePolicyEpoch.Load()
	p.ReleaseUntil = deadline

	return true
}

func (e *Engine) prepareReceive(p *phasea.Item, v *Event, deadline time.Time) {
	if v.State != "allowed" {
		return
	}
	// A cached observation can authorize neither restoration nor later
	// use of the carried evidence. Perform independent discovery outside
	// the policy lock, then enforce the original deadline and epoch.
	if p.Reactivated && !v.Attribution.FreshConnectionProof() {
		fresh := identity.Resolve(p.Flow)
		if !fresh.FreshConnectionProof() || continuityIdentity(fresh) == "" ||
			fresh.Fingerprint != v.Attribution.Fingerprint {
			v.State = "blocked"
			v.Reason = "No fresh ordinary continuity proof"
			return
		}
		v.Attribution = fresh
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if v.queuePolicyEpoch != e.queuePolicyEpoch.Load() || !e.prepareReceiveLocked(p, v, v.Attribution, deadline) {
		v.State = "blocked"
		v.Reason = "No current receiver proof"
	}
}

func (e *Engine) RetainedReceiver(p *phasea.Item, id, fingerprint string, deadline time.Time) string {
	return e.retainedState(id, fingerprint, func(v *Event, a identity.Attribution) bool {
		return e.prepareReceiveLocked(p, v, a, deadline)
	})
}
