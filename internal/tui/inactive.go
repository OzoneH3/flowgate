package tui

import (
	"fmt"
	"slices"
	"strings"

	"flowgate/internal/daemon"
)

// A partial inventory can omit every socket of an active application.
// Keep saved rules accessible without inferring that the process exited.
func (m *model) inactiveLabel() string {
	if !m.demo && m.activity != nil && !m.activity.Complete {
		return "Not observed"
	}
	return "Not running"
}

// Like the desktop, fold revisions for display by application key and UID.
// Keep the original rule filters. No active identity or edit target is
// synthesized from a stored path, name, or previous observation.
func (m *model) inactiveApps(find string) []*appRow {
	if m.rules.byKey == nil || !m.demo && (m.activity == nil || m.activity.Error != "") {
		return nil
	}
	type program struct {
		key string
		uid uint32
	}
	seen := map[program]bool{}
	for _, a := range m.sourceApps {
		seen[program{a.app.Key, a.uid}] = true
	}
	if m.activity != nil {
		for _, p := range m.activity.Processes {
			seen[program{p.Application.Key, p.UID}] = true
		}
	}
	for _, e := range m.pending {
		if a, uid, ok := subject(e); ok {
			seen[program{a.Key, uid}] = true
		}
	}

	byProgram := map[program]*appRow{}
	for _, r := range m.inventory {
		f := r.Filter
		k := program{f.Application, f.UID}
		if f.Application == "" || f.Revision == "" || f.AllPrograms || f.AllUIDs || !f.Process.IsZero() || r.NetworkEndpoint || seen[k] {
			continue
		}
		row := byProgram[k]
		if row == nil {
			row = &appRow{id: fmt.Sprintf("saved:%d:%s", k.uid, k.key), kind: inactiveRow, name: inventoryName(r), uid: k.uid, state: "Saved", saved: &appRules{}}
			row.saved.in.Direction, row.saved.out.Direction = "incoming", "outgoing"
			row.summary = r.Executable
			byProgram[k] = row
		}
		dir := &row.saved.in
		if f.Direction == "outgoing" {
			dir = &row.saved.out
		}
		dir.AddApplicationRule(daemon.PolicyIdentity{Key: k.key, Revision: f.Revision, UID: k.uid}, r, m.rules.at)
	}
	var result []*appRow
	for k, row := range byProgram {
		matched := matches(find, m.inactiveLabel(), row.name, row.summary, k.key, fmt.Sprint(row.uid))
		for _, dir := range []*daemon.DirectionPolicy{&row.saved.in, &row.saved.out} {
			// Several exact revisions can have conflicting actions. Do not
			// present one of those actions as an app-wide setting.
			if len(dir.Rules)-dir.ScopedRules > 1 {
				dir.ApplicationRule = nil
				dir.ScopedRules = len(dir.Rules)
			}
			slices.SortFunc(dir.Rules, func(a, b daemon.PolicyRuleRef) int { return strings.Compare(a.ID, b.ID) })
			for _, r := range dir.Rules {
				if !matched && matches(find, r.ID, r.Action, r.Scope.WineReportedPrefix, r.Scope.Revision, ruleScope(r)) {
					matched = true
				}
			}
		}
		if matched {
			result = append(result, row)
		}
	}
	slices.SortFunc(result, func(a, b *appRow) int {
		if m.order != sortTraffic {
			n := m.compareApps(*a, *b)
			if m.reverse {
				n = -n
			}
			if n != 0 {
				return n
			}
		}
		if n := strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)); n != 0 {
			return n
		}
		return strings.Compare(a.id, b.id)
	})
	return result
}
