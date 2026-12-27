package tui

import (
	"slices"
	"time"

	"flowgate/internal/daemon"
)

const unconfirmed = "Protection unconfirmed"

type terminalProtection struct {
	mode, detail string
	until        time.Time
}

func (s terminalProtection) protectionExpired(now time.Time) bool {
	return !s.until.IsZero() && !now.Before(s.until)
}

func (s *terminalProtection) limitUntil(deadline time.Time) {
	if !deadline.IsZero() && (s.until.IsZero() || deadline.Before(s.until)) {
		s.until = deadline
	}
}

// Mode describes the API endpoint. Even a read-only host-monitor endpoint
// can be attached to a daemon enforcing policy in both directions.
func protection(r daemon.Response, now time.Time) terminalProtection {
	p, h, e := r.Protection, r.Enforcement, r.Evaluation
	status := terminalProtection{mode: unconfirmed}
	var state, profile, cleanup, reason string
	continuous := slices.Contains(r.Capabilities, daemon.ProtectionCapability)
	bounded := p != nil && p.State == "stopped" && p.DesiredMode == "monitoring" &&
		(p.ReasonCode == "evaluation_active" || e != nil && e.State != "stopped")
	switch {
	case continuous && p == nil:
		return status
	case !continuous && (p != nil || e == nil && h == nil):
		return terminalProtection{mode: "Status unsupported", detail: "No supported protection report from this daemon"}
	case bounded || p == nil && e != nil:
		// The separate bounded evaluation owns interception. A stopped
		// continuous lifecycle here does not establish monitoring.
		if e == nil || bounded && e.State == "stopped" {
			return status
		}
		state, profile, cleanup, reason = e.State, e.Profile, e.Cleanup, e.ReasonCode
		if state == "active" {
			if e.StopsAt.IsZero() || profile != "incoming" {
				return status
			}
			status.until = e.StopsAt
		}
	case p != nil:
		state, profile, cleanup, reason = p.State, p.Profile, p.Cleanup, p.ReasonCode
		if state == "active" && p.DesiredMode != "both" && p.DesiredMode != "incoming" && p.DesiredMode != "monitoring" {
			return status
		}
	default:
		// Older host sessions have enforcement status only.
		state, profile = h.State, h.Profile
		if state == "active" && (r.Mode == "host-enforcement" || r.BackendMode == "host-enforcement") && h.StopsAt.IsZero() {
			return status
		}
	}
	if cleanup == "unconfirmed" {
		status.detail = "Cleanup incomplete"
	}
	if reason != "" {
		if status.detail != "" {
			status.detail += " · "
		}
		status.detail += "Reason " + reason
	}
	switch state {
	case "failed":
		status.mode = "Protection failed"
	case "degraded":
		status.mode = "Protection degraded"
	case "starting":
		status.mode = "Protection starting"
	case "stopping":
		status.mode = "Protection stopping"
	case "stopped":
		switch {
		case h != nil && h.State != "stopped":
			return terminalProtection{mode: unconfirmed}
		case cleanup == "pending" || cleanup == "unconfirmed":
			status.mode = "Cleanup incomplete"
		case p == nil && e == nil:
			status.mode = "Protection stopped"
		case cleanup != "confirmed" && cleanup != "not_needed":
			return terminalProtection{mode: unconfirmed}
		case p == nil || p.DesiredMode == "monitoring":
			status.mode = "Monitoring only"
		case p.DesiredMode == "incoming" || p.DesiredMode == "both":
			status.mode = "Protection stopped"
		}
	case "active":
		if h != nil {
			status.limitUntil(h.StopsAt)
		}
		if status.protectionExpired(now) ||
			(p != nil || e != nil) && cleanup != "pending" && cleanup != "confirmed" && cleanup != "not_needed" ||
			h != nil && (h.State != state || h.Profile != "" && h.Profile != profile) {
			return terminalProtection{mode: unconfirmed}
		}
		switch profile {
		case "incoming":
			status.mode = "Active · incoming only"
		case "both":
			status.mode = "Active · both ways"
		default:
			if p == nil && e == nil {
				status.mode = "Active · scope unknown"
			}
		}
	}
	return status
}
