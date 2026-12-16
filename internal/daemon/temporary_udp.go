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
