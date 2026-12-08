package policy

import (
	"flowgate/internal/identity"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Filter struct {
	WineReportedPrefix string            `json:"wine_reported_prefix,omitempty"`
	InterfaceIndex     uint32            `json:"interface_index,omitempty"`
	InterfaceName      string            `json:"interface_name,omitempty"`
	LocalAddress       string            `json:"local_address,omitempty"`
	PeerService        PeerService       `json:"peer_service,omitzero"`
	ZoneModel          string            `json:"zone_model,omitempty"`
	NetworkZone        string            `json:"network_zone,omitempty"`
	AllPrograms        bool              `json:"all_programs,omitempty"`
	AllUIDs            bool              `json:"all_uids,omitempty"`
	Process            identity.Instance `json:"process,omitzero"`
	Application        string            `json:"application"`
	Revision           string            `json:"revision"`
	Direction          string            `json:"direction"`
	Protocol           string            `json:"protocol"`
	// Remote retains v1 exact endpoint semantics; new fields are additive (schema 2).
	RemoteAddress string `json:"remote_address,omitempty"`
	LocalPort     uint16 `json:"local_port,omitempty"`
	RemotePort    uint16 `json:"remote_port,omitempty"`
	Remote        string `json:"remote,omitempty"`
	UID           uint32 `json:"uid"`
}
type Rule struct {
	NetworkEndpoint bool   `json:"network_endpoint,omitempty"`
	ShareWithRoot   bool   `json:"share_with_root,omitempty"`
	RootApplication string `json:"root_application,omitempty"`
	// Invocation is historical display context, never a permission matcher.
	Invocation *identity.Invocation `json:"invocation,omitempty"`
	Preset     *Preset              `json:"preset,omitempty"`
	Version    uint64               `json:"version,omitempty"`
	Executable string               `json:"executable,omitempty"`
	Created    time.Time            `json:"created"`
	Disabled   bool                 `json:"disabled"`
	Schema     int                  `json:"schema,omitempty"`
	ID         string               `json:"id"`
	Priority   int                  `json:"priority"`
	Filter     Filter               `json:"filter"`
	Action     string               `json:"action"`
	Expires    time.Time            `json:"expires"`
}

func (r Rule) CanShareRoot() bool {
	return r.validRootPair() && r.ShareWithRoot
}

// Accept old structurally valid pairs on load so startup can persist revocation.
// Matching and new scope construction always require CanShareRoot.
func (r Rule) validRootPair() bool {
	return r.Preset == nil && r.Filter.UID != 0 && !r.Filter.AllPrograms && !r.Filter.AllUIDs && r.Filter.Process.IsZero() && r.Executable != "" && r.Filter.Application == identity.ApplicationKey(r.Filter.UID, identity.Application{Kind: "native", Executable: r.Executable})
}

// FollowsUpdates is application permission, not cached executable evidence.
// The resolver must still prove a stamped executable and its exact stable key
// (user, runtime kind, prefix and executable path) on every admission. Process
// grants and presets stay pinned; application keys require matching path evidence.
func (r Rule) FollowsUpdates() bool {
	return r.Filter.WineReportedPrefix == "" && r.Preset == nil && !r.Filter.AllPrograms && !r.Filter.AllUIDs && r.Filter.Process.IsZero() && r.Filter.Application != "" && r.Filter.Revision != "" && r.Executable != "" && !strings.HasSuffix(r.Executable, " (deleted)")
}

// updateWitness proves the same stored target from current resolver evidence;
// the configured scope and its read-only flag never depend on display context.
func (r Rule) updateWitness(current ...identity.Application) bool {
	for _, app := range current {
		path := app.KeyPath()
		supported := app.Kind == "native" || (app.Kind == "wine" && filepath.IsAbs(app.Prefix)) || identity.BestEffortElectron(app)
		keyMatches := app.Key == r.Filter.Application || (r.CanShareRoot() && app.Key == r.RootApplication)
		if supported && keyMatches && app.Revision != "" && identity.RuntimeRuleBlocked(&app) == "" && filepath.IsAbs(path) && filepath.Clean(path) == path && identity.ApplicationKey(r.Filter.UID, app) == r.Filter.Application {
			return true
		}
	}
	if len(current) != 0 {
		return false
	}
	// Stored native presentation has enough information to check the same key.
	// Admission evaluation always supplies the current resolver witness instead.
	return filepath.IsAbs(r.Executable) && filepath.Clean(r.Executable) == r.Executable && identity.ApplicationKey(r.Filter.UID, identity.Application{Kind: "native", Executable: r.Executable}) == r.Filter.Application
}

func (r Rule) MatchesApplication(key, revision string, uid uint32, current ...identity.Application) bool {
	for _, app := range current {
		if app.Key == key && identity.RuntimeRuleBlocked(&app) != "" && (r.Filter.Process.IsZero() || app.Kind != "native" || app.Executable != r.Filter.Process.Executable || app.Key != identity.ApplicationKey(uid, app)) {
			return false
		}
	}
	if revision == "" || (r.Filter.Revision != revision && (!r.FollowsUpdates() || !r.updateWitness(current...))) {
		return false
	}
	return (r.Filter.Application == key && r.Filter.UID == uid) || (uid == 0 && r.RootApplication != "" && r.RootApplication == key && r.CanShareRoot())
}

func (r Rule) Validate() error {
	if r.IsWineConsent() || r.Filter.WineReportedPrefix != "" {
		return r.validateWineConsent()
	}
	if r.NetworkEndpoint || r.Schema == NetworkEndpointSchema {
		return r.validateNetworkEndpoint()
	}
	if r.RootApplication != "" && (!r.validRootPair() || r.RootApplication != identity.ApplicationKey(0, identity.Application{Kind: "native", Executable: r.Executable})) {
		return fmt.Errorf("invalid paired root application scope")
	}

	if i := r.Invocation; i != nil && (i.Mode != "file" || len(i.Name) > 256 || len(i.Path) > 4096 || len(i.Revision) > 256 || i.Application != nil) {
		return fmt.Errorf("invalid invocation display context")
	}
	if len(r.Executable) > 4096 {
		return fmt.Errorf("executable display path too long")
	}
	if r.Schema != 0 && r.Schema != 1 && r.Schema != 2 && r.Schema != 3 && r.Schema != 4 && r.Schema != 5 && r.Schema != 6 {
		return fmt.Errorf("unsupported rule schema")
	}
	if r.Schema != 2 && r.Schema != 3 && r.Schema != 4 && r.Schema != 5 && r.Schema != 6 && (r.Filter.RemoteAddress != "" || r.Filter.LocalPort != 0 || r.Filter.RemotePort != 0) {
		return fmt.Errorf("address/port fields require rule schema 2")
	}
	if r.Filter.Remote != "" {
		if _, err := netip.ParseAddrPort(r.Filter.Remote); err != nil {
			return err
		}
		if r.Filter.RemoteAddress != "" || r.Filter.RemotePort != 0 {
			return fmt.Errorf("legacy remote cannot be mixed with address/port fields")
		}
	}
	if r.Filter.RemoteAddress != "" && r.Filter.RemoteAddress != "*" {
		if _, err := netip.ParsePrefix(r.Filter.RemoteAddress); err != nil {
			if _, err = netip.ParseAddr(r.Filter.RemoteAddress); err != nil {
				return err
			}
		}
	}
	if !r.Filter.Process.IsZero() {
		b := r.Filter.Process
		if (r.Schema != 3 && r.Schema != 4 && r.Schema != 6) || b.ID == "" || b.Session == "" || b.BootID == "" || b.PID <= 0 || b.Start == "" || b.NetNS == "" || b.MountNS == "" || b.PIDNS == "" || b.Executable == "" || b.Revision != r.Filter.Revision || b.UID != r.Filter.UID {
			return fmt.Errorf("schema3 complete process identity required")
		}
	} else if r.Schema == 3 {
		return fmt.Errorf("schema3 requires a process binding")
	}
	if (r.Schema == 6 && (r.Filter.ZoneModel != identity.AutomaticZoneModel || r.Filter.NetworkZone == "")) || (r.Schema != 6 && r.Filter.ZoneModel != "") {
		return fmt.Errorf("automatic zones require explicit schema6 binding")
	}
	if r.Filter.NetworkZone != "" && r.Filter.NetworkZone != "local" && r.Filter.NetworkZone != "internet" {
		return fmt.Errorf("invalid network zone")
	}
	if (r.Filter.NetworkZone != "" || r.Filter.AllPrograms || r.Filter.AllUIDs) && r.Schema != 4 && r.Schema != 5 && r.Schema != 6 {
		return fmt.Errorf("zone target fields require schema4")
	}
	if r.Filter.AllUIDs && (!r.Filter.AllPrograms || r.Filter.UID != 0) {
		return fmt.Errorf("machine target requires allprograms and canonical UID0")
	}
	if r.Filter.AllPrograms && r.Schema != 5 {
		if (r.Schema != 4 && r.Schema != 6) || r.Filter.NetworkZone == "" || r.Filter.Application != "" || r.Filter.Revision != "" || !r.Filter.Process.IsZero() || r.Executable != "" {
			return fmt.Errorf("zone-wide rule has no application/process identity")
		}
	}
	if r.Schema == 5 {
		if err := r.validatePreset(); err != nil {
			return err
		}
	} else if r.Preset != nil || r.Filter.PeerService != (PeerService{}) || r.Filter.InterfaceIndex != 0 || r.Filter.InterfaceName != "" || r.Filter.LocalAddress != "" {
		return fmt.Errorf("preset/interface fields require schema5")
	}
	if r.ID == "" || (!r.Filter.AllPrograms && (r.Filter.Application == "" || r.Filter.Revision == "")) {
		return fmt.Errorf("rule needs ID, application and revision")
	}
	if r.Action != "allow" && r.Action != "block" && r.Action != "ask" {
		return fmt.Errorf("invalid action")
	}
	if r.Filter.Direction != "incoming" && r.Filter.Direction != "outgoing" {
		return fmt.Errorf("invalid direction")
	}
	if r.Filter.Protocol != "tcp" && r.Filter.Protocol != "udp" && !(r.Filter.Protocol == "*" && (r.Schema == 2 || r.Schema == 3 || r.Schema == 4 || r.Schema == 5 || r.Schema == 6)) {
		return fmt.Errorf("invalid protocol")
	}
	return nil
}
func Evaluate(rules []Rule, f identity.Flow, a identity.Attribution, now time.Time) (string, string, []string) {
	return EvaluateSession(rules, f, a, now, "")
}
func EvaluateSession(rules []Rule, f identity.Flow, a identity.Attribution, now time.Time, session string) (string, string, []string) {
	return EvaluateSessionObserved(rules, f, a, now, session, identity.IsLoopbackFlow)
}

// EvaluateSessionObserved uses the caller's fresh kernel loopback observation
// for this evaluation. It must never be a cached verdict or link observation.
func EvaluateSessionObserved(rules []Rule, f identity.Flow, a identity.Attribution, now time.Time, session string, loopback func(identity.Flow) bool) (string, string, []string) {
	return EvaluateSessionTraced(rules, f, a, now, session, loopback, nil)
}

// EvaluateSessionTraced reports process-binding checks performed by this evaluation.
func EvaluateSessionTraced(rules []Rule, f identity.Flow, a identity.Attribution, now time.Time, session string, loopback func(identity.Flow) bool, trace func(Rule, string)) (string, string, []string) {
	return EvaluateSessionWithTargets(rules, f, a, now, session, loopback, nil, trace)
}

// EvaluateSessionWithTargets uses the daemon's single process-handle observation.
func EvaluateSessionWithTargets(rules []Rule, f identity.Flow, a identity.Attribution, now time.Time, session string, loopback func(identity.Flow) bool, targets map[string]string, trace func(Rule, string)) (string, string, []string) {
	if action, id, ids := EvaluateNetworkEndpoint(rules, f, now); id != "" {
		if trace != nil {
			for _, r := range rules {
				if !r.Filter.Process.IsZero() {
					trace(r, "not_evaluated_network_endpoint")
				}
			}
		}
		return action, id, ids
	}
	localhost := loopback(f)
	if localhost {
		previous := rules
		rules = LoopbackRules(rules, f, now)
		if trace != nil {
			present := map[string]bool{}
			for _, r := range rules {
				present[r.ID] = true
			}
			for _, r := range previous {
				if !r.Filter.Process.IsZero() && !present[r.ID] {
					trace(r, "not_evaluated_loopback_filter")
				}
			}
		}
		if len(rules) == 0 && a.ReportedWine == nil {
			return "allow", DefaultLoopback, nil
		}
	}
	app, principal := a.Application, a.Principal()
	report := a.ReportedWine
	if report != nil {
		app, principal = &report.Application, &identity.PrincipalIdentity{UID: report.UID}
	}
	if app == nil || app.Key == "" || app.Revision == "" || principal == nil {
		if trace != nil {
			for _, r := range rules {
				if !r.Filter.Process.IsZero() {
					trace(r, "not_evaluated_unsafe_attribution")
				}
			}
		}
		return "block", "unsafe-attribution", nil
	}
	var matches, consent []Rule
	for _, r := range EffectiveProgramRules(rules, now) {
		isConsent := r.IsWineConsent()
		if isConsent && !r.wineConsentApplies(f, a, app) {
			continue
		}
		if r.NetworkEndpoint || (report != nil && r.Action != "block" && !isConsent) {
			continue
		}
		x := r.Filter
		// An argv/package-derived hosted identity is not application authority.
		// Keep old rules inspectable, but do not revive either bundle rules or
		// native shared-runtime rules. Explicit AllPrograms scopes retain their
		// normal UID, direction, network and protocol checks below.
		if !x.AllPrograms && identity.RuntimeRuleBlocked(app) != "" && (x.Process.IsZero() || (!identity.NativeProcessAuthority(a) && r.Action != "block")) {
			if trace != nil && !x.Process.IsZero() {
				trace(r, "runtime_authority_unavailable")
			}
			continue
		}
		indeterminate := false
		if !x.Process.IsZero() {
			reason := ProcessBindingReason(x.Process, session, a)
			state := targets[r.ID]
			if state == "retired" || reason == "session_mismatch" {
				if trace != nil {
					trace(r, "binding_retired")
				}
				continue
			}
			if reason == "process_binding_matches" && state != "unavailable" {
				// Normal exact instance match.
			} else if reason == "owner_instance_mismatch" && verifiedOtherInstance(x.Process, session, a) {
				if trace != nil {
					trace(r, "owner_instance_mismatch")
				}
				continue
			} else if r.Action == "block" {
				indeterminate = true
			} else {
				if trace != nil {
					trace(r, reason)
				}
				continue
			}
		}
		if r.Disabled {
			if trace != nil && !x.Process.IsZero() {
				trace(r, "disabled")
			}
			continue
		}
		if !r.Expires.IsZero() && !now.Before(r.Expires) {
			if trace != nil && !x.Process.IsZero() {
				trace(r, "expired")
			}
			continue
		}
		possibleProcessBlock := report != nil && indeterminate && x.UID == principal.UID
		if (!x.AllPrograms && !possibleProcessBlock && !r.MatchesApplication(app.Key, app.Revision, principal.UID, *app)) || (x.AllPrograms && !x.AllUIDs && x.UID != principal.UID) || x.Direction != f.Direction || !ProtocolMatches(x.Protocol, f.Protocol) {
			if trace != nil && !x.Process.IsZero() {
				trace(r, "application_principal_or_flow_mismatch")
			}
			continue
		}
		if x.NetworkZone != "" {
			scope := f.NetworkScope
			if x.ZoneModel == identity.AutomaticZoneModel {
				if scope.Source != identity.AutomaticZoneModel {
					if trace != nil && !x.Process.IsZero() {
						trace(r, "zone_model_mismatch")
					}
					continue
				}
			} else if scope.Source == identity.AutomaticZoneModel {
				scope.State, scope.Zone = scope.LegacyState, scope.LegacyZone
			}
			if scope.State != "known" || scope.Zone != x.NetworkZone {
				if trace != nil && !x.Process.IsZero() {
					trace(r, "zone_unknown_or_mismatch")
				}
				continue
			}
		}
		if x.Remote != "" && x.Remote != f.Remote.String() {
			if trace != nil && !x.Process.IsZero() {
				trace(r, "remote_endpoint_mismatch")
			}
			continue
		}
		if x.LocalPort != 0 && x.LocalPort != f.Local.Port() {
			if trace != nil && !x.Process.IsZero() {
				trace(r, "local_port_mismatch")
			}
			continue
		}
		if x.RemotePort != 0 && x.RemotePort != f.Remote.Port() {
			if trace != nil && !x.Process.IsZero() {
				trace(r, "remote_port_mismatch")
			}
			continue
		}
		if x.RemoteAddress != "" && x.RemoteAddress != "*" {
			prefix, err := netip.ParsePrefix(x.RemoteAddress)
			if err == nil {
				if !prefix.Contains(f.Remote.Addr()) {
					if trace != nil && !x.Process.IsZero() {
						trace(r, "remote_address_mismatch")
					}
					continue
				}
			} else {
				addr, err := netip.ParseAddr(x.RemoteAddress)
				if err != nil || addr != f.Remote.Addr() {
					if trace != nil && !x.Process.IsZero() {
						trace(r, "remote_address_mismatch")
					}
					continue
				}
			}
		}
		if trace != nil && !x.Process.IsZero() {
			if indeterminate {
				trace(r, "ownership_indeterminate")
			} else {
				trace(r, "matched")
			}
		}
		if isConsent {
			consent = append(consent, r)
		} else {
			matches = append(matches, r)
		}
	}
	if len(matches) == 0 {
		matches = consent
	}
	// Root sharing is a fallback. Remove inherited candidates only when an
	// explicit root-principal rule actually matches; preserve normal weighting
	// for machine-wide AllUIDs policy and for all other principals.
	if principal.UID == 0 {
		explicit := false
		for _, r := range matches {
			if r.Filter.UID == 0 && !r.Filter.AllUIDs {
				explicit = true
				break
			}
		}
		if explicit {
			kept := matches[:0]
			for _, r := range matches {
				if r.Filter.UID != 0 && r.RootApplication != "" {
					continue
				}
				kept = append(kept, r)
			}
			matches = kept
		}
	}
	// Shared precedence includes FlowGate named-zone overrides at equal priority.
	// Within the same scope the observed Deny/Allow/Ask ordering is preserved.
	sort.Slice(matches, func(i, j int) bool { return Precedes(matches[i], matches[j]) })
	var ids []string
	for _, r := range matches {
		ids = append(ids, r.ID)
	}
	if len(matches) == 0 {
		if report != nil {
			if report.ExistingConsentOnly {
				return "block", WineProcessConsentRequired, ids
			}
			return "ask", "reported-wine-connection", ids
		}
		if localhost {
			return "allow", DefaultLoopback, ids
		}
		return "ask", "default-ask", ids
	}
	return matches[0].Action, matches[0].ID, ids
}

// A complete, verified single-owner observation can disprove ownership by the
// bound generation; missing or merely conflicting metadata cannot.
func verifiedOtherInstance(bound identity.Instance, session string, a identity.Attribution) bool {
	if !a.VisibilityComplete || len(a.Owners) != 1 || len(a.Sockets) != 1 {
		return false
	}
	p := a.Owners[0]
	if a.Application == nil || p.Application.Key != a.Application.Key || p.Application.Revision != a.Application.Revision {
		return false
	}
	if p.PID == bound.PID && p.Start == bound.Start {
		return false
	}
	_, err := identity.BindInstance(session, p)
	return err == nil
}

// ProcessBindingReason is the exact process-binding predicate used by evaluation.
func ProcessBindingReason(p identity.Instance, session string, a identity.Attribution) string {
	switch {
	case session == "":
		return "session_unavailable"
	case p.Session != session:
		return "session_mismatch"
	case !a.VisibilityComplete:
		return "visibility_incomplete"
	case len(a.Owners) != 1:
		return "owner_count_not_one"
	case len(a.Sockets) != 1:
		return "socket_count_not_one"
	case !p.Matches(a.Owners[0]):
		return "owner_instance_mismatch"
	default:
		return "process_binding_matches"
	}
}

func actionRank(a string) int {
	switch a {
	case "block":
		return 0
	case "allow":
		return 1
	}
	return 2
}

// Weight is NetLimiter's Blocker precedence by target: whole machine 1, zone 2,
// application/filter 3. FlowGate process-instance rules (no NetLimiter
// equivalent) are 4 so an instance override keeps beating its application.
func (r Rule) Weight() int {
	switch {
	case r.NetworkEndpoint:
		return 5
	case !r.Filter.Process.IsZero():
		return 4
	case r.Filter.AllPrograms && r.Filter.NetworkZone != "":
		return 2
	case r.Filter.AllPrograms:
		return 1
	}
	return 3
}

// Remembered defaults to one remote address, not an ephemeral source port.
func Remembered(f identity.Flow, a identity.Attribution) Filter {
	x := Filter{Application: a.Application.Key, Revision: a.Application.Revision, UID: a.Principal().UID, Direction: f.Direction, Protocol: f.Protocol, RemoteAddress: f.Remote.Addr().String()}
	if f.Direction == "incoming" {
		x.LocalPort = f.Local.Port()
	} else {
		x.RemotePort = f.Remote.Port()
	}
	return x
}

// ProtocolMatches deliberately limits wildcard scope to the supported TCP/UDP
// initiation engine. It never means all IP protocols (ICMP, raw traffic, etc.).
func ProtocolMatches(rule, actual string) bool {
	return (actual == "tcp" || actual == "udp") && (rule == actual || rule == "*")
}
func ProtocolsOverlap(a, b string) bool {
	return ProtocolMatches(a, "tcp") && ProtocolMatches(b, "tcp") || ProtocolMatches(a, "udp") && ProtocolMatches(b, "udp")
}
