package daemon

import (
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"fmt"
	"strings"
	"time"
)

// The consent covers repeated incomplete-holder observations. Every packet
// admission still needs the resolver's fresh, single-row TCP socket proof.
const wineRetriesScope = "wine-retries"
const wineProcessScope = "wine-process"

func temporaryWineScope(scope string) bool {
	return scope == wineRetriesScope || scope == wineProcessScope
}

const wineRetryDuration = 5 * time.Minute
const wineRetryPrefix = "wine-retries:"

type wineRetryKey struct {
	UID                               uint32
	BrokerPID                         int
	BrokerStart, Observer             string
	WindowsPID                        uint32
	Created                           uint64
	Key, Revision, Prefix, Executable string
	NetNS, Zone, ZoneRevision         string
	Interface                         uint32
	Port                              uint16
}
type wineRetryConsent struct {
	Request string
	Until   time.Time
	Scope   string
}

func reportedRetryKey(f identity.Flow, a identity.Attribution) (wineRetryKey, bool) {
	r := a.ReportedWine
	if r == nil || r.ConnectionOnly || (r.ExistingConsentOnly && !a.ValidWineProcessReport(f)) ||
		f.Direction != "outgoing" || f.Protocol != "tcp" || f.NetNS == "" || f.Remote.Port() == 0 ||
		f.NetworkScope.State != "known" || f.NetworkScope.Zone == "" || f.NetworkScope.Revision == "" ||
		r.Application.Key == "" || r.Application.Revision == "" || r.Application.Prefix == "" || r.Application.Executable == "" ||
		r.BrokerPID <= 0 || r.BrokerStart == "" || r.Generation == "" || r.Row.PID == 0 || r.Row.Created == 0 || r.Cookie == "" {
		return wineRetryKey{}, false
	}
	return wineRetryKey{UID: r.UID, BrokerPID: r.BrokerPID, BrokerStart: r.BrokerStart, Observer: r.Generation, WindowsPID: r.Row.PID,
		Created: r.Row.Created, Key: r.Application.Key, Revision: r.Application.Revision, Prefix: r.Application.Prefix, Executable: r.Application.Executable,
		NetNS: f.NetNS, Zone: f.NetworkScope.Zone, ZoneRevision: f.NetworkScope.Revision, Interface: f.Interface, Port: f.Remote.Port()}, true
}

// A burst has a presentation group only while an equivalent prompt is live.
// The request ID and socket fingerprint still govern each packet decision.
func (e *Engine) pendingWineGroup(key wineRetryKey, processOnly bool, id string, now time.Time) string {
	for _, v := range e.events {
		if v.State != "awaiting-decision" || !now.Before(v.Deadline) || v.ScopePreviews[wineRetriesScope] == "" {
			continue
		}
		// Do not hide a process-only review behind a request whose saved
		// permission cannot settle it, even when both share a retry key.
		if other, ok := reportedRetryKey(v.Flow, v.Attribution); ok && other == key && v.Attribution.ReportedWine.ExistingConsentOnly == processOnly {
			return v.RequestGroup
		}
	}
	return id
}

func (e *Engine) retryConsent(f identity.Flow, a identity.Attribution, now time.Time) (wineRetryConsent, bool) {
	k, ok := reportedRetryKey(f, a)
	c, found := e.wineRetries[k]
	return c, ok && found && (c.Scope == wineProcessScope || now.Before(c.Until))
}
func (e *Engine) saveRetryConsent(v *Event, a identity.Attribution, scope string, now time.Time) (wineRetryConsent, error) {
	k, ok := reportedRetryKey(v.Flow, a)
	if !ok {
		return wineRetryConsent{}, mutationError("invalid_scope", "A current Wine process report and known network zone are required")
	}
	if e.wineRetries == nil {
		e.wineRetries = make(map[wineRetryKey]wineRetryConsent)
	}
	running := e.instanceRunning
	if running == nil {
		running = identity.InstanceRunning
	}
	for key, c := range e.wineRetries {
		replacedProcess := key.UID == k.UID && key.Prefix == k.Prefix && key.Observer == k.Observer && key.WindowsPID == k.WindowsPID && key.Created != k.Created
		if (!c.Until.IsZero() && !now.Before(c.Until)) || replacedProcess || (c.Scope == wineProcessScope && !running(key.BrokerPID, key.BrokerStart)) {
			delete(e.wineRetries, key)
		}
	}
	if _, exists := e.wineRetries[k]; !exists && len(e.wineRetries) >= maxProcessLeases {
		return wineRetryConsent{}, mutationError("capacity", "Temporary consent capacity reached")
	}
	c := wineRetryConsent{Request: v.ID, Scope: scope}
	if scope == wineRetriesScope {
		c.Until = now.Add(wineRetryDuration)
	}
	e.wineRetries[k] = c
	e.queuePolicyEpoch.Add(1)
	return c, nil
}
func retryDescription(f identity.Flow, scope string) string {
	duration := "For 5 minutes"
	if scope == wineProcessScope {
		duration = "Until this program exits"
	}
	return fmt.Sprintf("%s, allow this running Wine process to connect to any %s address on TCP port %d. This includes connections where FlowGate cannot read a process’s open socket list or independently confirm the loaded executable version. Other programs sharing an admitted socket can use it.", duration, f.NetworkScope.Zone, f.Remote.Port())
}

const wineRememberScope = "wine-remember"
const wineAlwaysScope = "wine-always"

func savedWineScope(scope string) bool {
	return scope == wineRememberScope || scope == wineAlwaysScope
}

func (e *Engine) waitingWineRuleLocked(v *Event, now time.Time) string {
	if v.State != "awaiting-decision" || v.Attribution.ReportedWine == nil || v.queuePolicyEpoch == e.queuePolicyEpoch.Load() {
		return ""
	}
	action, id, _ := e.evaluateLocked(e.rules, v.Flow, v.Attribution, now)
	if action == "allow" {
		if strings.HasPrefix(id, wineRetryPrefix) {
			return id
		}
		if r := e.ruleLocked(id); r != nil && r.IsWineConsent() {
			return id
		}
	}
	return ""
}

func persistentWineRule(v *Event, a identity.Attribution, now time.Time, scope string) (policy.Rule, error) {
	k, ok := reportedRetryKey(v.Flow, a)
	schema := policy.WineHolderTableConsentSchema
	if scope == wineAlwaysScope {
		schema = policy.WineAlwaysConsentSchema
		ok = ok && a.ValidWineAlwaysReport(v.Flow)
	} else {
		ok = ok && scope == wineRememberScope && !a.ReportedWine.ExistingConsentOnly
	}
	if !ok || a.ReportedWine.TemporaryOnly {
		return policy.Rule{}, mutationError("invalid_scope", "A current Wine report and known network zone are required")
	}
	zoneModel := ""
	if v.Flow.NetworkScope.Source == identity.AutomaticZoneModel {
		zoneModel = identity.AutomaticZoneModel
	}
	r := policy.Rule{ID: "user:" + v.ID, Schema: schema, Priority: 100, Version: 1, Action: "allow",
		Created: now, Executable: k.Executable, Filter: policy.Filter{WineReportedPrefix: k.Prefix, Application: k.Key, Revision: k.Revision,
			UID: k.UID, Direction: "outgoing", Protocol: "tcp", RemotePort: k.Port, NetworkZone: k.Zone, ZoneModel: zoneModel}}
	return r, r.Validate()
}

func persistentWineDescription(f identity.Flow, scope string) string {
	if scope == wineAlwaysScope {
		return fmt.Sprintf("Allow future launches for your account, this executable version on disk and this Wine prefix. Any %s address on TCP port %d. Trust Wine’s report even if the loaded version or all socket holders cannot be verified. Other programs sharing the socket can use it. Revoke in Rules.", f.NetworkScope.Zone, f.Remote.Port())
	}
	return fmt.Sprintf("Save an Allow for this executable version in this Wine prefix for your user, including future launches, to any %s address on TCP port %d. This includes connections where FlowGate cannot read a process’s open socket list. Other programs sharing an admitted socket can use it. Remove this permission in Rules.", f.NetworkScope.Zone, f.Remote.Port())
}

// Saving a disabled or expired choice again renews that same inventory entry.
func (e *Engine) withWineConsentLocked(r policy.Rule) ([]policy.Rule, policy.Rule, error) {
	next := append([]policy.Rule(nil), e.rules...)
	for i, old := range next {
		// Keep narrower consent intact so deleting Always restores the
		// prior permission, including its enabled state and expiry.
		if old.IsWineConsent() && old.Filter == r.Filter && (old.Schema == policy.WineAlwaysConsentSchema) == (r.Schema == policy.WineAlwaysConsentSchema) {
			if old.Version == ^uint64(0) {
				return nil, r, mutationError("version_conflict", "Delete the exhausted rule before saving a new choice")
			}
			r.ID, r.Created, r.Version = old.ID, old.Created, old.Version+1
			next[i] = r
			return next, r, nil
		}
	}
	if len(next) >= 256 {
		return nil, r, mutationError("capacity", "Rule capacity reached")
	}
	return append(next, r), r, nil
}

// rememberWineRetries records consent for fresh, independently verified admissions.
// The displayed socket can close while the user is choosing. Its packet verdict
// remains the retained worker's responsibility, under its original deadline.
func (e *Engine) rememberWineRetries(generation, id, scope string, uid uint32, admin bool) (Event, error) {
	e.mu.Lock()
	defer e.unlockAndSettle()
	if generation == "" || generation != e.Generation {
		return Event{}, mutationError("generation_conflict", "Daemon generation changed")
	}
	if !temporaryWineScope(scope) {
		return Event{}, mutationError("invalid_scope", "Select a temporary Wine duration")
	}
	e.refreshZonesLocked()
	now := e.Now()
	e.expire(now)
	for _, v := range e.events {
		if v.ID != id {
			continue
		}
		if !admin && !owned(v.Attribution, uid) {
			return Event{}, mutationError("forbidden", "Not authorized")
		}
		if v.WineRetryReviewUntil == nil || !now.Before(*v.WineRetryReviewUntil) || v.ScopePreviews[scope] == "" ||
			(v.State != "awaiting-decision" && v.State != "expired") || v.Rule != "reported-wine-connection" {
			break
		}
		currentZone := e.Zones.ClassifyFlow(v.Flow)
		if currentZone.State != "known" || currentZone.Zone != v.Flow.NetworkScope.Zone || currentZone.Revision != v.Flow.NetworkScope.Revision {
			return Event{}, mutationError("scope_changed", "The reviewed network scope changed")
		}
		if action, rule, _ := e.evaluateLocked(e.rules, v.Flow, v.Attribution, now); action != "ask" || rule != "reported-wine-connection" {
			return Event{}, mutationError("policy_conflict", "Current policy already covers this request")
		}
		if _, err := e.saveRetryConsent(v, v.Attribution, scope, now); err != nil {
			return Event{}, err
		}
		v.WineRetryReviewUntil = nil
		reason := retryDescription(v.Flow, scope)
		if e.Decisions != nil {
			record := e.baseRecord(v, decisionlog.KindFinal)
			record.RelatedRequestID, record.RequestID = v.ID, ""
			e.writeDecisionRecord(record, v, "allow", "user", scope, reason, nil, &uid, "none", "Temporary permission recorded for matching Wine connections; each socket requires its own live check.")
		}
		row := e.listEventLocked(v, now)
		row.Reason = reason
		return row, nil
	}
	return Event{}, mutationError("stale_decision", "The Wine retry choice is no longer available")
}
