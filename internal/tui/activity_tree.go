package tui

import (
	"fmt"
	"slices"
	"strings"

	"flowgate/internal/identity"
)

// Only the original application rows carry observed edit targets. Sections,
// network summaries and inventory entries are presentation rows.
type activityKind uint8

const (
	applicationRow activityKind = iota
	computerGroup
	unidentifiedGroup
	lifecycleGroup
	inactiveGroup
	networkRow
	closingRow
	inactiveRow
	protocolRow
	pendingRow // request identity only, never an observed edit target
)

func (k activityKind) group() bool { return k >= computerGroup && k <= inactiveGroup }

func (a *appRow) expandable() bool { return a.kind.group() || len(a.protocols) != 0 }

type activityTree struct {
	rows            []*appRow
	first, appCount int
	toggled         [inactiveGroup + 1]bool
	openApps        map[string]bool
}

func countLabel(n int, unit string) string {
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

func (m *model) expanded(k activityKind) bool {
	return m.search[activityTab] != "" || (k == computerGroup) != m.tree.toggled[k]
}

func (m *model) appExpanded(row *appRow) bool {
	return m.search[activityTab] != "" || m.tree.openApps[row.id]
}

func (m *model) rowIndex() int {
	if len(m.tree.rows) == 0 {
		return -1
	}
	if m.selected == "" {
		return m.tree.first
	}
	return slices.IndexFunc(m.tree.rows, func(r *appRow) bool { return r.id == m.selected })
}

func (m *model) currentRow() *appRow {
	if i := m.rowIndex(); i >= 0 {
		return m.tree.rows[i]
	}
	return nil
}

func (m *model) toggleGroup(row *appRow) {
	if m.search[activityTab] != "" {
		m.note = "Search expands matching groups · Esc clears the filter"
		return
	}
	m.selected, m.paneFocus, m.paneScroll, m.column = row.id, false, 0, rowField
	switch {
	case row.kind.group():
		m.tree.toggled[row.kind] = !m.tree.toggled[row.kind]
	case m.tree.openApps[row.id]:
		delete(m.tree.openApps, row.id)
	default:
		if m.tree.openApps == nil {
			m.tree.openApps = make(map[string]bool)
		}
		m.tree.openApps[row.id] = true
	}
	m.buildTree("")
	m.note = ""
}

// Match the desktop's closing-TCP test. A zero inode by itself can also
// describe a live handshake. Leave all ambiguous rows under Unidentified.
func kernelLifecycle(r identity.ActivityRow) bool {
	s := r.Socket
	if s.Protocol != "tcp" || s.Inode != 0 || len(r.Owners) != 0 || r.OwnershipCategory != "no-userspace-inode" ||
		r.RuntimeApplication != nil || r.DisplayApplication != nil || r.WineOpening != nil || r.SharedExecutable != "" || r.CheckedHolder != nil {
		return false
	}
	switch s.State {
	case 4, 5, 6, 9, 11:
		return true
	}
	return false
}

// Use only the daemon's classification. A listener, unconnected datagram
// socket or unclassified peer contributes to neither zone.
func (m *model) overviews() (computer, internet, local, closing *appRow) {
	computer = &appRow{id: "group:computer", kind: computerGroup, name: "Computer", rate: m.meter.current(), summary: "Visible sockets in this network namespace. Rates cover all interfaces in the sampled scope."}
	internet = &appRow{id: "network:internet", kind: networkRow, name: "Internet"}
	local = &appRow{id: "network:local", kind: networkRow, name: "Local Network"}
	closing = &appRow{id: "group:lifecycle", kind: lifecycleGroup, name: "Kernel TCP lifecycle", summary: "Closing TCP records that can outlive their process. No application is assigned."}
	zones := [2]*appRow{internet, local}
	var incomplete [2]bool
	known := false
	if a := m.activity; a != nil && a.Error == "" {
		computer.sockets = len(a.Rows)
		if !a.Complete {
			computer.summary += " Partial visibility."
		}
		for _, r := range a.Rows {
			if kernelLifecycle(r) {
				closing.sockets++
			}
			if r.NetworkScope.State != "known" {
				continue
			}
			i := 0
			switch r.NetworkScope.Zone {
			case "local":
				i = 1
			case "internet":
			default:
				continue
			}
			known = true
			z := zones[i]
			z.sockets++
			z.endpoints = append(z.endpoints, fmt.Sprintf("%s  %s  /  %s  /  %s", strings.ToUpper(r.Socket.Protocol), r.Socket.Local, r.Socket.Remote, r.State))
			t := r.Traffic
			if !t.Available || t.Partial || t.DownloadRate == nil || t.UploadRate == nil {
				incomplete[i] = true
				continue
			}
			z.rate.down += *t.DownloadRate
			z.rate.up += *t.UploadRate
			z.rate.known = true
		}
	}
	for i, z := range zones {
		z.summary = "Only sockets classified by the daemon. Unclassified traffic is excluded."
		if !known {
			z.summary = "No classified sockets in this snapshot. Zone rates are unknown."
		}
		if incomplete[i] {
			z.rate = rate{}
			z.summary += " Incomplete rate samples."
		}
		slices.Sort(z.endpoints)
	}
	return
}

func (m *model) buildTree(find string) {
	computer, internet, local, closing := m.overviews()
	var running, unknown []*appRow
	for i := range m.apps {
		a := &m.apps[i]
		if a.app.Key == "" {
			unknown = append(unknown, a)
		} else {
			a.appNumber = len(running) + 1
			running = append(running, a)
		}
	}
	var rows []*appRow
	first := -1
	add := func(header *appRow, children []*appRow) {
		if len(children) == 0 && header.kind != unidentifiedGroup {
			return
		}
		rows = append(rows, header)
		if !m.expanded(header.kind) {
			return
		}
		for _, child := range children {
			if first < 0 && (child.kind != networkRow || find != "") {
				first = len(rows)
			}
			rows = append(rows, child)
			if len(child.protocols) > 0 && m.appExpanded(child) {
				for _, part := range child.protocols {
					if !m.appMatches(part, find) {
						continue
					}
					part.appNumber = child.appNumber
					rows = append(rows, part)
				}
			}
		}
	}
	var live []*appRow
	if !m.active && m.activity != nil && m.activity.Error == "" {
		for _, z := range []*appRow{internet, local} {
			if matches(find, z.name, computer.name) || matches(find, z.endpoints...) {
				live = append(live, z)
			}
		}
	}
	computer.state = countLabel(len(running), "app")
	m.tree.appCount = len(running)
	add(computer, append(live, running...))
	if len(running) > 0 && m.expanded(computerGroup) {
		first = 1 + len(live)
	}
	unresolved := &appRow{id: "group:unknown", name: "Unidentified", kind: unidentifiedGroup, summary: "No single verified application. Open a protocol row to inspect its sockets."}
	if len(unknown) > 0 || !m.active && matches(find, unresolved.name) && (m.pendingFor(unresolved) >= 0 || m.temporary.hasQuestion()) {
		for _, a := range unknown {
			unresolved.sockets += a.sockets
			unresolved.rate.down += a.rate.down
			unresolved.rate.up += a.rate.up
			unresolved.rate.known = unresolved.rate.known || a.rate.known
		}
		add(unresolved, unknown)
	}
	if !m.active {
		if closing.sockets > 0 {
			add(closing, m.closingRows(find))
		}
		inactive := m.inactiveApps(find)
		add(&appRow{id: "group:inactive", kind: inactiveGroup, name: m.inactiveLabel(), state: countLabel(len(inactive), "app"), summary: "Saved rules with no observed running instance. This list reflects the visible snapshot."}, inactive)
	}
	m.tree.rows, m.tree.first = rows, max(first, 0)
}

// A pending request can precede its first activity sample or outlive the
// socket. Show the verified subject without manufacturing a socket or giving
// the presentation row a rule editor target.
func (m *model) pendingRows(find string) {
	if m.active || len(m.pending) == 0 {
		return
	}
	seen := make(map[string]bool)
	for i := range m.sourceApps {
		a := &m.sourceApps[i]
		if a.app.Key != "" {
			seen[pendingRowID(a.uid, a.app)] = true
		}
	}
	for _, e := range m.pending {
		app, uid, ok := pendingApplication(e)
		if !ok {
			continue
		}
		id := pendingRowID(uid, app)
		if seen[id] {
			continue
		}
		seen[id] = true
		row := appRow{id: id, kind: pendingRow, uid: uid, app: app, name: permissionName(e), state: "Pending",
			summary: "Pending request. No matching socket in this activity sample."}
		m.rules.describe(&row)
		if m.appMatches(&row, find) {
			m.apps = append(m.apps, row)
		}
	}
}

func pendingRowID(uid uint32, a identity.Application) string {
	return fmt.Sprintf("pending:%d:%q:%q:%q:%q:%q:%q", uid, a.Key, a.Revision, a.Kind, a.Executable, a.KeyPath(), a.Prefix)
}

func (m *model) closingRows(find string) []*appRow {
	byState := map[string]*appRow{}
	var rows []*appRow
	for _, r := range m.activity.Rows {
		if !kernelLifecycle(r) {
			continue
		}
		state := r.State
		if state == "" {
			state = fmt.Sprintf("TCP state %d", r.Socket.State)
		}
		line := fmt.Sprintf("%s  /  %s  /  %s", r.Socket.Local, r.Socket.Remote, state)
		if !matches(find, "Kernel TCP lifecycle", line) {
			continue
		}
		a := byState[state]
		if a == nil {
			a = &appRow{id: "closing:" + state, kind: closingRow, name: state, proto: "TCP", summary: "Closing kernel records without a userspace socket owner."}
			byState[state] = a
			rows = append(rows, a)
		}
		a.endpoints = append(a.endpoints, line)
		a.sockets++
	}
	for _, a := range rows {
		slices.Sort(a.endpoints)
	}
	slices.SortFunc(rows, func(a, b *appRow) int { return strings.Compare(a.name, b.name) })
	return rows
}
