//go:build socketprototype && linux && cgo

package phasea

import (
	"flowgate/internal/identity"
)

const (
	policyFence uint64 = 1 << 63
	replyOnly   uint64 = 1 << 62
)

// Retain only negative evidence for this exact lease/wire/tuple, bounded
// independently of packet count. A missing later observation can't turn a
// previously observed candidate into a new source of authority. Never consult
// this history to issue an ordinary Allow or identify another connection.
func (g *gate) RememberVetoEvidence(p *Item, owners []identity.Process) ([]identity.Process, bool) {
	g.Lock()
	defer g.Unlock()
	if !g.validLocked(p) {
		return nil, false
	}
	if _, ok := g.candidates[p.key]; !ok && len(g.candidates) >= 8192 {
		return nil, false
	}
	known, ok := negativeHolders(g.candidates[p.key], owners)
	if !ok {
		return nil, false
	}
	if len(known) > 0 {
		g.candidates[p.key] = known
	}
	return known, true
}
func negativeHolders(known, owners []identity.Process) ([]identity.Process, bool) {
	for _, o := range owners {
		if o.Application.Key == "" || o.Application.Revision == "" {
			continue
		}
		seen := false
		for _, prior := range known {
			if prior.BootID == o.BootID && prior.PID == o.PID && prior.Start == o.Start && prior.UID == o.UID &&
				prior.NetNS == o.NetNS && prior.MountNS == o.MountNS && prior.Application.Key == o.Application.Key &&
				prior.Application.Revision == o.Application.Revision {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		if len(known) >= 16 {
			return nil, false
		}
		o.Provenance = nil
		known = append(known, o)
	}
	return append([]identity.Process(nil), known...), true
}

// A persistent hard veto (e.g. observed transition to ordinary ownership)
// is never downgraded by policy re-evaluation. A new qualifying send may
// remove a policy-only fence after re-evaluation, but cannot recreate an old
// reply entitlement or change the pinned socket.
func (g *gate) PolicyVeto(p *Item, reason string, incoming bool) {
	g.Lock()
	defer g.Unlock()
	if !g.validLocked(p) {
		return
	}
	l, _ := g.active.get(p.key.Slot)
	value := l.End | policyFence
	if prior, ok := g.denied.get(p.key); incoming && (!ok || prior&replyOnly != 0) {
		value |= replyOnly
	}
	if g.failLocked(g.denied.put(p.key, value, 0)) != nil {
		return
	}
	g.failLocked(g.returns.remove(conversation{p.key, p.version}))

}
func (g *gate) clearFenceLocked(k binding, v uint64) error {
	if err := collect(g, "pending", g.pending, func(id receiptKey, t ticket) bool {
		return k == t.Key && (v&replyOnly == 0 || id.Mark&^ReceiverID == DeliverReturn)
	}); err != nil {
		return err
	}
	return g.denied.remove(k)
}
