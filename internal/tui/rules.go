package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/policy"
)

// One authorized list snapshot supplies the rows and their saved inventory.
// No endpoint matching or permission decisions are made in the UI.
type ruleBook struct {
	at    time.Time
	byKey map[string][]policy.Rule
}

type appRules struct {
	in, out daemon.DirectionPolicy
}

func savedRules(r daemon.Response) ruleBook {
	if r.Mode == "host-monitor" || r.ServerTime.IsZero() || (r.SnapshotRevision == "" && r.Rules == nil) {
		return ruleBook{}
	}
	b := ruleBook{at: r.ServerTime, byKey: make(map[string][]policy.Rule)}
	// Match PolicyView's deterministic order before resolving replacement
	// and expiry. The list API does not guarantee storage order.
	saved := slices.Clone(r.Rules)
	slices.SortFunc(saved, func(a, b policy.Rule) int { return strings.Compare(a.ID, b.ID) })
	for _, rule := range policy.EffectiveProgramRules(saved, b.at) {
		f := rule.Filter
		if f.Application == "" || !f.Process.IsZero() || f.AllPrograms || rule.NetworkEndpoint {
			continue
		}
		b.byKey[f.Application] = append(b.byKey[f.Application], rule)
		if rule.RootApplication != "" && rule.CanShareRoot() {
			b.byKey[rule.RootApplication] = append(b.byKey[rule.RootApplication], rule)
		}
	}
	return b
}

func (b ruleBook) describe(row *appRow) {
	row.saved = nil
	for _, child := range row.protocols {
		child.saved = nil
	}
	a := row.app
	if b.byKey == nil || a.Key == "" || a.Revision == "" || a.Executable == "" {
		return
	}
	id := daemon.PolicyIdentity{Key: a.Key, Revision: a.Revision, UID: row.uid}
	s := &appRules{}
	s.in.Direction, s.out.Direction = "incoming", "outgoing"
	for _, rule := range b.byKey[a.Key] {
		if prefix := rule.Filter.WineReportedPrefix; prefix != "" && (a.Kind != "wine" || prefix != a.Prefix || rule.Executable != a.Executable) {
			continue
		}
		d := &s.in
		if rule.Filter.Direction == "outgoing" {
			d = &s.out
		}
		d.AddApplicationRule(id, rule, b.at, a)
	}
	row.saved = s
	for _, child := range row.protocols {
		child.saved = s
	}
}

func ruleWord(r *daemon.PolicyRuleRef) (string, color) {
	switch {
	case r == nil:
		return "Not set", muted
	case r.Expired:
		return "Expired", muted
	case r.Disabled:
		return "Disabled", muted
	case r.Action == "allow":
		return "Allow", lime
	case r.Action == "block":
		return "Block", red
	case r.Action == "ask":
		return "Ask", amber
	default:
		return "Unknown", muted
	}
}

func (a *appRules) label(incoming bool, compact bool) (string, color) {
	if a == nil {
		if compact {
			return "?", muted
		}
		return "Unavailable", muted
	}
	d := &a.out
	if incoming {
		d = &a.in
	}
	label, ink := ruleWord(d.ApplicationRule)
	if d.ScopedRules > 0 {
		if compact {
			if d.ApplicationRule == nil {
				if d.ScopedRules == 1 {
					return "Scoped", cyan
				}
				return fmt.Sprintf("%d scoped", d.ScopedRules), cyan
			}
			return fmt.Sprintf("%s+%d", label, d.ScopedRules), ink
		}
		label += fmt.Sprintf(" +%d scoped", d.ScopedRules)
	}
	return label, ink
}

// This is a description of a saved filter, independent of the protocol
// currently selected in the activity table.
func ruleScope(r daemon.PolicyRuleRef) string {
	f := r.Scope
	parts := []string{}
	if f.Protocol == "*" {
		parts = append(parts, "TCP + UDP")
	} else {
		parts = append(parts, strings.ToUpper(f.Protocol))
	}
	if f.NetworkZone != "" {
		zone := f.NetworkZone
		if f.ZoneModel == "" {
			zone += " (legacy)"
		}
		parts = append(parts, zone)
	} else if r.Kind == "application" {
		parts = append(parts, "all networks")
	}
	if f.Remote != "" {
		parts = append(parts, "remote "+f.Remote)
	}
	if f.RemoteAddress != "" && f.RemoteAddress != "*" {
		parts = append(parts, "remote "+f.RemoteAddress)
	}
	if f.RemotePort != 0 {
		parts = append(parts, fmt.Sprintf("remote port %d", f.RemotePort))
	}
	if f.LocalAddress != "" {
		parts = append(parts, "local "+f.LocalAddress)
	}
	if f.LocalPort != 0 {
		parts = append(parts, fmt.Sprintf("local port %d", f.LocalPort))
	}
	if f.InterfaceName != "" {
		parts = append(parts, f.InterfaceName)
	}
	if f.InterfaceIndex != 0 {
		parts = append(parts, fmt.Sprintf("interface %d", f.InterfaceIndex))
	}
	if f.PeerService != (policy.PeerService{}) {
		parts = append(parts, "peer service "+f.PeerService.Application)
	}
	if f.WineReportedPrefix != "" {
		parts = append(parts, "Wine consent")
	}
	if r.FollowsUpdates {
		parts = append(parts, "follows updates")
	}
	if !r.Expires.IsZero() {
		parts = append(parts, "expires "+r.Expires.Local().Format("2006-01-02 15:04 MST"))
	}
	return strings.Join(parts, " · ")
}

func (a *appRules) cell(incoming bool, w int) (string, color) {
	v, ink := a.label(incoming, true)
	if len(v) <= w {
		return v, ink
	}
	switch {
	case v == "Not set":
		if w >= 5 {
			return "Unset", ink
		}
		return "—", ink
	case v == "Allow":
		return "Alw", ink
	case v == "Block":
		return "Blk", ink
	case v == "Disabled":
		return "Dis", ink
	case v == "Expired":
		return "Exp", ink
	case v == "Scoped" || strings.HasSuffix(v, " scoped"):
		return "Scp", ink
	default:
		if _, n, ok := strings.Cut(v, "+"); ok {
			v = v[:1] + "+" + n
		}
		return clip(v, w), ink
	}
}
