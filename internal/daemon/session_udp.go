package daemon

import (
	"net/netip"

	"flowgate/internal/identity"
)

// These keys can only request more evidence. They contain no process facts,
// grants or pin handles. The locked policy and session checks remain mandatory.
// Omit the zone and process on purpose: neither is known before attribution.
type udpSessionScope struct {
	netns, direction string
	device           uint32
	local, remote    netip.Addr
	service          uint16
}
type udpSessionScopes map[udpSessionScope]bool

func udpScope(f identity.Flow) udpSessionScope {
	return udpSessionScope{f.NetNS, f.Direction, f.Interface, f.Local.Addr(), f.Remote.Addr(), servicePort(f)}
}

// Publish immutable routing hints on membership changes. There is at most
// one key per active UDP permission. No map is needed for an idle daemon.
func (e *Engine) publishSessionHintsLocked() {
	var scopes udpSessionScopes
	for _, l := range e.sessions {
		s := l.session
		if s.view.Protocol != "udp" {
			continue
		}
		if scopes == nil {
			scopes = make(udpSessionScopes)
		}
		k := udpScope(s.flow)
		if s.view.RemoteAddress == "*" {
			k.remote = netip.Addr{}
		}
		k.service = s.view.ServicePort
		scopes[k] = true
	}
	if scopes == nil {
		e.udpSessions.Store(nil)
	} else {
		e.udpSessions.Store(&scopes)
	}
	e.sessionActive.Store(len(e.sessions) != 0)
}

func (scopes udpSessionScopes) candidate(f identity.Flow) bool {
	k := udpScope(f)
	if scopes[k] {
		return true
	}
	k.service = 0
	if scopes[k] {
		return true
	}
	k.remote = netip.Addr{}
	if scopes[k] {
		return true
	}
	k.service = servicePort(f)
	return scopes[k]
}

// NeedsUDPObservation is a lock-free scheduling hint for a potential process decision, including the
// outgoing right checked on an incoming UDP reply. If membership races this
// read, sessionHandoff and sessionNeedsProofLocked still check the actual proof.
func (e *Engine) NeedsUDPObservation(f identity.Flow) bool {
	scopes := e.udpSessions.Load()
	if scopes == nil || f.Protocol != "udp" {
		return false
	}
	if scopes.candidate(f) {
		return true
	}
	if f.Direction != "incoming" {
		return false
	}
	f.Direction = "outgoing"
	return scopes.candidate(f)
}

// UDPResolver uses the existing dispatch path for a reuse miss. In particular
// TryResolve continues to defer a busy runtime census without waiting for it.
func (e *Engine) UDPResolver(resolve func(identity.Flow) identity.Attribution) *identity.UDPAttributionReuse {
	r := identity.NewUDPAttributionReuse(resolve)
	r.RequireObservation = e.NeedsUDPObservation
	return r
}
