package daemon

import (
	"flowgate/internal/phasea"
	udp "flowgate/internal/temporaryudp"
	"strings"
	"time"
)

// A temporary permission spans accounts. Neither observation access, ordinary
// decision authority nor the local username establishes this authority.
func (e *Engine) temporaryUDPRequest(frame []byte, q Request, r *Response) {
	op, ok := strings.CutPrefix(q.Operation, udp.Prefix)
	status := &udp.Response{Version: udp.Version, Supported: phasea.Supported, State: "unavailable", Actions: []string{}, Permissions: []udp.Permission{}}
	if op == "status" && status.Supported {
		status.Features = udp.Capabilities()
	}
	r.TemporaryUDP = status
	reject := func(code string) {
		r.ErrorCode = code
		r.Error = "Temporary UDP: " + code
		status.Reason = code
	}
	if !ok {
		reject("invalid_request")
		return
	}
	if code := udp.Validate(frame, op, q.TemporaryUDP, q.PreviewToken); code != "" {
		reject(code)
		return
	}
	p := e.permissions(r.PeerUID, r.ReadOnly)
	r.Permissions = &p
	status.Authorized = !r.ReadOnly && e.Mode == "daemon-monitor" && e.APIUID != nil && e.administrator(r.PeerUID) && p.CanManageMachineRules && p.CanControlProtection && e.Protection != nil
	switch {
	case !status.Authorized:
		status.Reason = "forbidden"
	case !phasea.Supported:
		status.Reason = "unsupported_build"
	case phasea.Live == nil:
		status.Reason = "not_enrolled"
	}
	if status.Reason != "" {
		if op != "status" {
			reject(status.Reason)
		}
		return
	}
	if q.Generation != e.Generation && (op != "status" || q.Generation != "") {
		reject("stale_generation")
		return
	}
	ctl, ok := phasea.Live.(udp.Controller)
	if !ok {
		reject("unsupported_build")
		return
	}
	if op == "wait" {
		count := e.listReads.waiters.Add(1)
		defer e.listReads.waiters.Add(-1)
		if count > 4 {
			reject("busy")
			return
		}
	}
	execute := func() udp.Result {
		v := e.Protection.ProtectionStatus()
		operator := udp.Principal{UID: r.PeerUID, Generation: e.Generation, Ready: v.State == "active" && v.Profile == "both"}
		if op == "confirm" {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.pruneSessionsLocked(e.Now())
			if e.fixedConflictLocked(ctl, q.PreviewToken) {
				return udp.Result{ErrorCode: "session_conflict"}
			}
		}
		return ctl.TemporaryUDP(op, *q.TemporaryUDP, q.PreviewToken, operator)
	}
	result := execute()
	if op == "wait" && result.Wait != nil && result.ErrorCode == "" {
		// Register and take the snapshot under the gate lock. Never block the
		// packet path, ordinary decisions or revocation while a desktop is idle.
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-result.Wait:
		case <-timer.C:
		}
		timer.Stop()
		result = execute()
	}
	r.ServerTime = time.Now()
	result.Features = status.Features
	r.TemporaryUDP = &result.Response
	r.PreviewToken = result.Token
	r.Replayed = result.Replayed
	if result.ErrorCode != "" {
		r.ErrorCode = result.ErrorCode
		r.Error = "Temporary UDP: " + result.ErrorCode
	}
}

// All machine UDP installations enter through temporaryUDPRequest. The
// order is Engine.mu -> gate lock, also used by phasea.Invalidate. Scopes
// can expire between reading and committing, but cannot appear or widen.
type machineScopeReader interface {
	TemporaryScopes(token string) []udp.Scope
}

func (s *sessionBinding) intersectsMachine(scope udp.Scope) bool {
	if s.temporary == nil || !s.protocol("udp") || !s.flow.Remote.Addr().Is4() {
		return false
	}
	// Machine permissions may also admit same-socket replies. A UDP
	// listener's service is its local port, not the peer's service.
	v := s.view
	return (v.Direction == "incoming" || v.ServicePort == 0 || v.ServicePort == scope.Port) &&
		(scope.Target != "exact" || v.RemoteAddress == "*" || v.RemoteAddress == scope.Peer)
}

func (s *sessionBinding) machineConflict() bool {
	if s.temporary == nil || !s.protocol("udp") || !s.flow.Remote.Addr().Is4() {
		return false
	}
	if reader, ok := phasea.Live.(machineScopeReader); ok {
		for _, scope := range reader.TemporaryScopes("") {
			if s.intersectsMachine(scope) {
				return true
			}
		}
	} else if _, ok := phasea.Live.(udp.Controller); ok {
		return true
	}
	return false
}

func (e *Engine) fixedConflictLocked(ctl udp.Controller, token string) bool {
	if len(e.sessions) == 0 {
		return false
	}
	reader, ok := ctl.(machineScopeReader)
	if !ok {
		return true
	}
	for _, scope := range reader.TemporaryScopes(token) {
		for _, l := range e.sessions {
			if l.session.intersectsMachine(scope) {
				return true
			}
		}
	}
	return false
}
