package daemon

import (
	"fmt"
	"log"
	"slices"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/phasea"
)

const ProcessSessionCapability = "process-session-v1"
const sessionPrefix = "session:"
const sessionScope = "process-session"
const maxSessionsPerUser = 64

type SessionMatch struct {
	Address string `json:"address"`
	Port    string `json:"port"`
}

type ProcessSession struct {
	IdentityScope   string                  `json:"identity_scope,omitempty"`
	DurationSeconds int64                   `json:"duration_seconds,omitempty"`
	PolicyExpiresAt *time.Time              `json:"policy_expires_at,omitempty"`
	ExpiresAt       *time.Time              `json:"expires_at,omitempty"`
	RemainingMS     *int64                  `json:"remaining_ms,omitempty"`
	WineExecution   *identity.WineExecution `json:"wine_execution,omitempty"`
	ID              string                  `json:"id"`
	EventID         string                  `json:"event_id"`
	Action          string                  `json:"action"`
	Direction       string                  `json:"direction"`
	Protocol        string                  `json:"protocol"`
	Application     string                  `json:"application"`
	Name            string                  `json:"application_name"`
	Executable      string                  `json:"executable"`
	Revision        string                  `json:"revision"`
	Kind            string                  `json:"kind"`
	Prefix          string                  `json:"prefix,omitempty"`
	PID             int                     `json:"pid"`
	Start           string                  `json:"start"`
	UID             uint32                  `json:"uid"`
	LocalAddress    string                  `json:"local_address"`
	RemoteAddress   string                  `json:"remote_address"`
	ServicePort     uint16                  `json:"service_port"`
	NetworkZone     string                  `json:"network_zone"`
	NetworkRevision string                  `json:"network_revision"`
	Interface       uint32                  `json:"interface_index"`
	Rule            string                  `json:"rule"`
	Lifetime        string                  `json:"lifetime"`
	Description     string                  `json:"description"`
}

type SessionPreview struct {
	Token      string         `json:"token"`
	ExpiresAt  time.Time      `json:"expires_at"`
	Matching   int            `json:"matching"`
	Permission ProcessSession `json:"permission"`
}

// One pin has one owner: an unconfirmed review or a live permission.
// Borrowed pointers in events never extend its lifetime.
type sessionBinding struct {
	temporary *temporaryLimit
	creator   uint32
	view      ProcessSession
	pin       *identity.SessionProcess
	flow      identity.Flow
	matches   []string
	ask       RuleVersionRef
	cgroup    string
}
type sessionReview struct {
	preview     SessionPreview
	uid         uint32
	admin       bool
	match       SessionMatch
	epoch       uint64
	fingerprint string
	lease       *processLease
}

func servicePort(f identity.Flow) uint16 {
	if f.Direction == "incoming" {
		return f.Local.Port()
	}
	return f.Remote.Port()
}

func sessionOwner(f identity.Flow, a identity.Attribution) (identity.Process, bool) {
	p, ok := sessionPairing(f, a)
	return p, ok && identity.SessionOwner(p)
}

// Verify the socket and the pairing of the attributed and process identities.
// The caller must additionally validate the leader via SessionOwner, either
// directly or as part of SessionProcess.Matches for an existing pin.
func sessionPairing(f identity.Flow, a identity.Attribution) (identity.Process, bool) {
	p, err := leaseOwner(a)
	if err != nil || a.ReportedWine != nil || a.Association != nil || a.DescriptorReadFailure != nil ||
		a.Fingerprint == "" || len(a.Sockets) != 1 || a.Sockets[0].Cookie == "" || a.Sockets[0].Inode == 0 ||
		p.NetNS != f.NetNS || a.Sockets[0].NetNS != p.NetNS || a.Sockets[0].UID != p.UID || a.Sockets[0].Protocol != f.Protocol {
		return identity.Process{}, false
	}
	x, y := p.Application, a.Application
	return p, y.Hosted == nil && y.AppImage == nil && x.Key == y.Key && x.Kind == y.Kind && x.Executable == y.Executable && x.HostExecutable == y.HostExecutable &&
		x.Revision == y.Revision && x.Runtime == y.Runtime && x.Prefix == y.Prefix &&
		(x.Kind == "native" && a.Status == "directly-associated" || x.Kind == "wine" && a.Status == "corroborated")
}

func sessionUnavailable(v *Event) string { return sessionUnavailableFor(v, false) }
func sessionUnavailableFor(v *Event, windows bool) string {
	f := v.Flow
	if v.State != "awaiting-decision" || v.LocalPeer != nil || v.DecisionEffects == nil || f.Protocol != "tcp" && f.Protocol != "udp" ||
		f.Direction != "outgoing" && f.Direction != "incoming" || !f.Local.IsValid() || !f.Remote.IsValid() || f.Local.Port() == 0 || f.Remote.Port() == 0 ||
		f.Local.Addr().IsLoopback() || f.Remote.Addr().IsLoopback() {
		return "A pending non-local TCP or UDP request is required"
	}
	_, out := f.QueueOutputInterface()
	if f.Interface == 0 || f.Direction == "outgoing" && !out || f.NetworkScope.State != "known" || f.NetworkScope.Zone == "" || f.NetworkScope.Revision == "" {
		return "The current network and packet interface must be verified"
	}
	if windows {
		if _, _, ok := windowsOwner(f, v.Attribution); !ok {
			return v.Attribution.WineSessionFailure()
		}
		return ""
	}
	if _, ok := sessionOwner(f, v.Attribution); !ok {
		return "Requires one verified process leader and socket, without broker, report or shared ownership"
	}
	return ""
}

func (s *sessionBinding) covers(f identity.Flow) bool {
	v := s.view
	return s.flow.NetNS == f.NetNS && s.flow.Local.Addr() == f.Local.Addr() && v.Direction == f.Direction && s.protocol(f.Protocol) &&
		(s.temporary == nil || s.flow.Remote.Addr().BitLen() == f.Remote.Addr().BitLen()) &&
		f.Interface == v.Interface && f.NetworkScope.State == "known" && f.NetworkScope.Zone == v.NetworkZone && f.NetworkScope.Revision == v.NetworkRevision &&
		(v.RemoteAddress == "*" || s.flow.Remote.Addr() == f.Remote.Addr()) && (v.ServicePort == 0 || v.ServicePort == servicePort(f))
}

func (s *sessionBinding) matchesOwner(f identity.Flow, a identity.Attribution) bool {
	if !s.covers(f) {
		return false
	}
	if _, ok := f.QueueOutputInterface(); f.Direction == "outgoing" && !ok {
		return false
	}
	if s.application() {
		var p identity.Process
		var ok bool
		if s.windows() {
			p, _, ok = windowsOwner(f, a)
		} else {
			p, ok = sessionPairing(f, a)
		}
		return ok && s.pin.MatchesApplication(p, a)
	}
	if s.windows() {
		p, _, ok := windowsOwner(f, a)
		return ok && p.Cgroup == s.cgroup && s.pin.MatchesWineExecution(a)
	}
	p, ok := sessionPairing(f, a)
	return ok && p.Cgroup == s.cgroup && s.pin.Matches(p)
}

func (s *sessionBinding) pending(v *Event, now time.Time) bool {
	return s.pendingWith(v, v.Attribution, now)
}

func (s *sessionBinding) pendingWith(v *Event, a identity.Attribution, now time.Time) bool {
	return v.State == "awaiting-decision" && now.Before(v.Deadline) && v.LocalPeer == nil && v.Rule == s.view.Rule &&
		slices.Equal(v.Conflicts, s.matches) && s.matchesOwner(v.Flow, a) &&
		(v.AskRule == nil && s.ask.ID == "" || v.AskRule != nil && *v.AskRule == s.ask)
}

func newSession(v *Event, p identity.Process, pin *identity.SessionProcess, action string, match SessionMatch, now time.Time) *processLease {
	f, a := v.Flow, p.Application
	remote, port := f.Remote.Addr().String(), servicePort(f)
	if match.Address == "any" {
		remote = "*"
	}
	if match.Port == "any" {
		port = 0
	}
	id := randomID()
	view := ProcessSession{ID: id, EventID: v.ID, Action: action, Direction: f.Direction, Protocol: f.Protocol,
		Application: a.Key, Name: a.Name, Executable: a.Executable, Revision: a.Revision, Kind: a.Kind, Prefix: a.Prefix,
		PID: p.PID, Start: p.Start, UID: p.UID, LocalAddress: f.Local.Addr().String(), RemoteAddress: remote, ServicePort: port,
		NetworkZone: f.NetworkScope.Zone, NetworkRevision: f.NetworkScope.Revision, Interface: f.Interface, Rule: v.Rule, Lifetime: "process"}
	service := "any service port"
	if port != 0 {
		service = fmt.Sprintf("service port %d", port)
	}
	address := "any remote address"
	if remote != "*" {
		address = "remote " + remote
	}
	view.Description = fmt.Sprintf("%s %s %s for PID %d until this process exits, local %s, %s, %s, %s network on interface %d. Covers matching pending and new requests under the same Ask policy. Configured rules take precedence. Ends on identity loss, policy or network reset, revocation or daemon restart.", action, f.Direction, f.Protocol, p.PID, view.LocalAddress, address, service, view.NetworkZone, f.Interface)
	s := &sessionBinding{view: view, pin: pin, flow: f, matches: slices.Clone(v.Conflicts), cgroup: p.Cgroup}
	if v.AskRule != nil {
		s.ask = *v.AskRule
	}
	return &processLease{ID: id, Action: action, Direction: f.Direction, Application: a, EventID: v.ID, UID: p.UID, PID: p.PID, Start: p.Start, BootID: p.BootID, PIDNS: p.PIDNS, MountNS: p.MountNS, Created: now, session: s}
}

func (e *Engine) sessionConflictLocked(l *processLease) error {
	if l.session != nil && l.session.machineConflict() {
		return mutationError("session_conflict", "Check the overlapping machine UDP permission first")
	}
	for _, other := range e.sessions {
		if !sameSessionPrincipal(l, other) {
			continue
		}
		if l.session != nil {
			a, b := l.session.view, other.session.view
			if a.Protocol != "both" && b.Protocol != "both" && a.Protocol != b.Protocol || a.Interface != b.Interface || a.LocalAddress != b.LocalAddress || a.NetworkZone != b.NetworkZone ||
				a.RemoteAddress != "*" && b.RemoteAddress != "*" && a.RemoteAddress != b.RemoteAddress ||
				a.ServicePort != 0 && b.ServicePort != 0 && a.ServicePort != b.ServicePort {
				continue
			}
		}
		return mutationError("session_conflict", "Revoke the overlapping process permission first")
	}
	if l.session != nil {
		for _, o := range e.processLeases {
			if sameSessionPrincipal(l, o) {
				return mutationError("session_conflict", "An existing For a while permission covers this process and direction")
			}
		}
	}
	return nil
}

// Retire even when acceleration cannot be invalidated cleanly. The ephemeral
// plane stops its heartbeat on failure. Sessions never seed socket grants.
func (e *Engine) retireSessionLocked(l *processLease, reason string) error {
	e.noteWineEndLocked(l, reason)
	log.Printf("process permission %s ended: %s", l.ID, reason)
	delete(e.sessions, l.ID)
	e.publishSessionHintsLocked()
	l.session.pin.Close()
	e.queuePolicyEpoch.Add(1)
	for key, v := range e.events {
		if v.Rule == sessionPrefix+l.ID {
			delete(e.events, key)
		}
	}
	return phasea.Invalidate()
}

func (e *Engine) clearSessionsLocked() {
	if len(e.sessions) != 0 {
		for _, l := range e.sessions {
			e.noteWineEndLocked(l, "network classification or daemon reset")
			log.Printf("process permission %s ended: network classification or daemon reset", l.ID)
			l.session.pin.Close()
		}
		e.sessions = nil
		e.publishSessionHintsLocked()
		for key, v := range e.events {
			if v.sessionPin != nil {
				delete(e.events, key)
			}
		}
		e.queuePolicyEpoch.Add(1)
		_ = phasea.Invalidate()
	}
	for key, r := range e.sessionReviews {
		r.lease.session.pin.Close()
		delete(e.sessionReviews, key)
	}
}

func (e *Engine) pruneSessionsLocked(now time.Time) {
	e.pruneSessionPinsLocked(now, nil)
}

// Only the periodic inventory may share Linux leader reads. A preview,
// confirmation, policy edit or packet never consults this removal set.
func (e *Engine) pruneSessionInventoryLocked(now time.Time) {
	if len(e.sessions) < 2 {
		e.pruneSessionsLocked(now)
		return
	}
	pins := make([]*identity.SessionProcess, 0, len(e.sessions))
	for _, l := range e.sessions {
		pins = append(pins, l.session.pin)
	}
	e.pruneSessionPinsLocked(now, identity.StaleSessionPins(pins))
}

func (e *Engine) pruneSessionPinsLocked(now time.Time, stale map[*identity.SessionProcess]bool) {
	for key, r := range e.sessionReviews {
		if r.lease.session.temporary != nil && !r.lease.session.temporary.reviewLive() || !now.Before(r.preview.ExpiresAt) || r.epoch != e.QueuePolicyEpoch() || !r.lease.session.pin.Alive() {
			r.lease.session.pin.Close()
			delete(e.sessionReviews, key)
		}
	}
	for _, l := range e.sessions {
		if l.session.expired() {
			_ = e.retireSessionLocked(l, "duration expired or clock unavailable")
		} else if !l.Until.IsZero() && !now.Before(l.Until) || l.session.view.NetworkRevision != e.Zones.Revision {
			_ = e.retireSessionLocked(l, "policy expiry or network change")
		} else if stale[l.session.pin] || (stale == nil && !l.session.pin.Current()) ||
			(stale != nil && !l.session.pin.Alive()) {
			_ = e.retireSessionLocked(l, "process exited or identity unavailable during inventory")
		}
	}
}

// Keep one Ask overlay for both lifetimes. Session grants have no independent
// tuple right. Their winner and match set must still be identical every time.
func (e *Engine) applyLeasesLocked(action, rule string, matches []string, f identity.Flow, a identity.Attribution, now time.Time) (string, string, *processLease) {
	if action == "ask" && len(e.sessions) > 0 {
		pid := 0
		if e.WineProcessSessions && a.Table != nil {
			if p, _, ok := windowsOwner(f, a); ok {
				pid = p.PID
			}
		} else if len(a.Owners) == 1 {
			pid = a.Owners[0].PID
		}
		for _, l := range e.sessions {
			s := l.session
			if (!s.application() && l.PID != pid) || rule != s.view.Rule || !slices.Equal(matches, s.matches) || !s.matchesOwner(f, a) {
				continue
			}
			if s.ask.ID != "" {
				r := e.ruleLocked(s.ask.ID)
				if r == nil || r.Version != s.ask.Version || r.Disabled || r.Action != "ask" {
					continue
				}
			}
			if !l.Until.IsZero() && !e.Now().Before(l.Until) {
				_ = e.retireSessionLocked(l, "policy expiry")
				break
			}
			if s.expired() {
				_ = e.retireSessionLocked(l, "duration expired or clock unavailable")
				break
			}
			if !s.pin.LeaderCurrent() {
				_ = e.retireSessionLocked(l, "process exited or credentials unavailable during decision")
				break
			}
			return l.Action, sessionPrefix + l.ID, l
		}
	}
	return e.leaseOverlayLocked(action, rule, f, a, now)
}

// SessionLive is also checked on each attempted Allow write.
func (v Event) SessionLive() bool { return v.sessionPin == nil || v.sessionPin.Alive() }

// RetainedSessionGuard is captured after RetainedState verifies the socket.
// The session may be revoked between that check and the kernel verdict.
func (e *Engine) RetainedSessionGuard(id string) func() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range e.events {
		if v.ID != id {
			continue
		}
		if v.sessionPin == nil {
			return nil
		}
		// A disjoint rule edit can preserve the pin, but an in-flight
		// retained verdict must never carry an old check across publication.
		pin, until, epoch := v.sessionPin, v.retryUntil, e.QueuePolicyEpoch()
		return func() bool {
			return e.QueuePolicyEpoch() == epoch && pin.Alive() && (until.IsZero() || time.Now().Before(until))
		}
	}
	return func() bool { return false }
}

// Native UDP reuse verifies the same kernel socket and current owner facts,
// but cannot see a newly shared or transferred descriptor. Never let a reused
// result by itself satisfy a session. Include ordinary replies to prior sends.
func (e *Engine) sessionNeedsProofLocked(f identity.Flow, a identity.Attribution) bool {
	if f.Protocol != "udp" || a.FreshConnectionProof() || len(a.Owners) != 1 || e.ResolveBlockGroup == nil {
		return false
	}
	f.NetworkScope = e.Zones.ClassifyFlow(f)
	for _, l := range e.sessions {
		if l.session.application() {
			// An incomplete/reused observation may veto, but cannot select a timed application.
			if l.session.covers(f) {
				return true
			}
		} else if l.PID != a.Owners[0].PID {
			continue
		}
		if l.session.matchesOwner(f, a) {
			return true
		}
		if f.Direction == "incoming" && l.Direction == "outgoing" && l.session.protocol("udp") {
			out := f
			out.Direction = "outgoing"
			if l.session.covers(out) {
				return true
			}
		}
	}
	return false
}

// Return the untouched datagram or frozen batch to the bounded census
// lane before recording a decision. A policy race is checked again under mu.
func (e *Engine) sessionHandoff(f identity.Flow, a identity.Attribution) bool {
	if !e.sessionActive.Load() || f.Protocol != "udp" || a.FreshConnectionProof() {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sessionNeedsProofLocked(f, a)
}
