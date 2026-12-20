package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
)

type rate struct {
	down, up float64
	known    bool
}

// A rate covers the interval between two counter observations. Keep both
// ends so resizing the plot never assumes a fixed sampling frequency.
type rateSample struct {
	rate
	start, end time.Time
}

type rateHistory []rateSample

type meter struct {
	previous *accounting.Snapshot
	rates    map[string]rate
	history  rateHistory
	label    string
}

// Two samples per column, including when the details pane is hidden.
const historyLimit = 2 * maxWidth

func (h *rateHistory) add(s rateSample) {
	*h = append(*h, s)
	if len(*h) > historyLimit {
		*h = (*h)[len(*h)-historyLimit:]
	}
}

func (m *meter) current() rate {
	if len(m.history) == 0 {
		return rate{}
	}
	return m.history[len(m.history)-1].rate
}

// Subtract exact decimal counters before converting the delta to a rate.
// Snapshot time, not UI polling frequency, is the denominator.
func delta(prev, next string, dt float64) (float64, bool) {
	a, err1 := strconv.ParseUint(prev, 10, 64)
	b, err2 := strconv.ParseUint(next, 10, 64)
	if err1 != nil || err2 != nil || b < a {
		return 0, false
	}
	return float64(b-a) / dt, true
}

func sourceOn(s *accounting.Snapshot, source string) bool {
	for _, src := range s.Sources {
		if src.Source == source {
			return src.State == "active"
		}
	}
	return false
}

// Unattributed bytes contribute to the chart, but never to a named program.
func counters(s *accounting.Snapshot) map[string]accounting.Entry {
	out := make(map[string]accounting.Entry, len(s.Entries)+len(s.Unattributed))
	for _, e := range s.Entries {
		out[e.ID] = e
	}
	for _, e := range s.Unattributed {
		id := "unattributed:" + e.Source
		out[id] = accounting.Entry{ID: id, Source: e.Source, Uploaded: e.Uploaded, Downloaded: e.Downloaded}
	}
	return out
}

func (m *meter) sample(s *accounting.Snapshot, now time.Time) {
	if s == nil || s.Version != 1 || s.Epoch == "" || s.SampledAt == nil || now.Sub(*s.SampledAt) > 10*time.Second ||
		s.CapacityLimited || s.Saturated || (!sourceOn(s, accounting.TCP) && !sourceOn(s, accounting.UDP)) {
		*m = meter{label: "Traffic unavailable"}
		return
	}
	old := m.previous
	if old == nil || old.Epoch != s.Epoch || old.Scope != s.Scope || s.SampledAt.Before(*old.SampledAt) || s.SampledAt.Sub(*old.SampledAt) > 10*time.Second {
		*m = meter{previous: s, label: "Sampling traffic"}
		return
	}
	if s.SampledAt.Equal(*old.SampledAt) {
		return
	}
	m.previous = s
	dt := s.SampledAt.Sub(*old.SampledAt).Seconds()
	m.rates = make(map[string]rate)
	before := counters(old)
	var total rate
	var sources []string
	for _, src := range []string{accounting.TCP, accounting.UDP} {
		if sourceOn(s, src) && sourceOn(old, src) {
			sources = append(sources, protocol(src))
		}
	}
	for id, next := range counters(s) {
		if !sourceOn(s, next.Source) || !sourceOn(old, next.Source) {
			continue
		}
		prev, ok := before[id]
		if !ok {
			if next.FirstObservedAt.Before(*old.SampledAt) {
				continue
			}
			prev = next
			prev.Downloaded, prev.Uploaded = "0", "0"
		}
		if prev.UID != next.UID || prev.Source != next.Source || prev.Application.Key != next.Application.Key || prev.Application.Revision != next.Application.Revision {
			continue
		}
		d, okD := delta(prev.Downloaded, next.Downloaded, dt)
		u, okU := delta(prev.Uploaded, next.Uploaded, dt)
		if !okD || !okU {
			continue
		}
		m.rates[id] = rate{d, u, true}
		total.down += d
		total.up += u
		total.known = true
	}
	m.label = "Sampled " + strings.Join(sources, "+") + " · " + s.Scope
	if s.Partial {
		m.label += " · partial"
	}
	if !total.known {
		m.label = "Waiting for traffic"
	}
	m.history.add(rateSample{total, *old.SampledAt, *s.SampledAt})
}

func protocol(src string) string {
	switch src {
	case accounting.TCP:
		return "TCP"
	case accounting.UDP:
		return "UDP"
	}
	return "?"
}

type appRow struct {
	wineSetting            bool
	id, name, proto, state string
	kind                   activityKind
	protocols              []*appRow
	appNumber              int
	summary                string
	sockets                int
	rate                   rate
	endpoints              []string
	app                    identity.Application
	uid                    uint32
	pids                   []string
	fast                   []*identity.FastPathPresentation
	usage                  *accounting.Entry
	saved                  *appRules
	target                 daemon.ObservedTarget
}

// Show observed initiation separately from network classification. A
// connected socket or a familiar port alone doesn't tell us who opened it.
func socketSummary(r identity.ActivityRow) string {
	line := fmt.Sprintf("%s / %s  %s", r.Socket.Local, r.Socket.Remote, r.State)
	if r.Socket.Protocol == "tcp" && r.Initiation.State == "known" {
		switch r.Initiation.Direction {
		case "incoming", "outgoing":
			line += " · " + r.Initiation.Direction
		}
	}
	if r.NetworkScope.State == "known" {
		switch r.NetworkScope.Zone {
		case "local":
			line += " · Local"
		case "internet":
			line += " · Internet"
		}
	}
	return line
}

func (m *meter) apps(a *identity.ActivitySnapshot) []appRow {
	rows := make(map[string]*appRow)
	if a != nil && a.Error == "" {
		for _, r := range a.Rows {
			if kernelLifecycle(r) {
				continue
			}
			// A listener may have an identity but no traffic counters yet.
			switch r.Socket.Protocol {
			case "tcp":
				r.Traffic.Definition = accounting.TCP
			case "udp":
				r.Traffic.Definition = accounting.UDP
			default:
				continue
			}
			e, known := accounting.ActivityEntry(*a, r)
			name, id := e.Application.Name, e.ID
			if !known {
				name, id = "Unattributed", "unattributed:"+r.Traffic.Definition
			}
			if rows[id] == nil {
				rows[id] = &appRow{id: id, name: name, proto: protocol(r.Traffic.Definition), state: "Listening", rate: m.rates[id]}
				if known {
					rows[id].uid = e.UID
					rows[id].app = a.Processes[r.Owners[0]].Application
					if r.RuntimeApplication != nil {
						rows[id].app = r.RuntimeApplication.Application
					}
				}
			}
			row := rows[id]
			if known {
				if w := r.RuntimeApplication; w != nil && w.WineShapingIdentity && w.UID == row.uid && sameApplication(row.app, w.Application) {
					row.wineSetting = true
				}
				if row.target.RowID == "" && r.ID != "" {
					if v := r.RuntimeApplication; v != nil {
						// Only the matching broker generation can witness a runtime
						// preview. The daemon verifies the actual Windows owner.
						for _, id := range r.Owners {
							p := a.Processes[id]
							if p.PID == v.Evidence.BrokerPID && p.Start == v.Evidence.BrokerStart && p.UID == v.UID {
								row.target = daemon.ObservedTarget{RowID: r.ID, ProcessID: id}
								break
							}
						}
					} else if len(r.Owners) == 1 && r.OwnershipCategory == "visible-holder" {
						row.target = daemon.ObservedTarget{RowID: r.ID, ProcessID: r.Owners[0]}
					}
				}
				if v := r.RuntimeApplication; v != nil {
					row.pids = append(row.pids, fmt.Sprint(v.Evidence.Owners[0].PID))
				} else {
					row.pids = append(row.pids, strconv.Itoa(a.Processes[r.Owners[0]].PID))
				}
				if r.Socket.Protocol == "udp" {
					row.fast = append(row.fast, r.FastPath)
				}
			}
			row.endpoints = append(row.endpoints, socketSummary(r))
			row.sockets++
			if r.Socket.Protocol == "udp" || r.Socket.State != 10 {
				row.state = "Open"
			}
		}
	}
	// Include traffic on sockets which closed between snapshots. Do not
	// present cumulative totals from earlier in the session as current rates.
	if m.previous != nil {
		for id, e := range counters(m.previous) {
			speed := m.rates[id]
			if row := rows[id]; row != nil {
				if row.uid == e.UID && row.app.Key == e.Application.Key && row.app.Revision == e.Application.Revision {
					row.usage = &e
				}
				continue
			}
			if speed.down == 0 && speed.up == 0 {
				continue
			}
			name := e.Application.Name
			if name == "" {
				name = "Unattributed"
			}
			row := &appRow{id: id, name: name, proto: protocol(e.Source), state: "Sampled", rate: speed, usage: &e, uid: e.UID}
			if e.Application.Key != "" {
				row.app = identity.Application{Kind: e.Application.Kind, Key: e.Application.Key, Revision: e.Application.Revision}
			}
			rows[id] = row
		}
	}
	// Ledger counters stay per transport. Group only after each transport
	// has its own identity, state, rates and endpoints, before sorting.
	result := make([]appRow, 0, len(rows))
	byApp := make(map[string]int)
	for _, row := range rows {
		slices.Sort(row.endpoints)
		slices.Sort(row.pids)
		row.pids = slices.Compact(row.pids)
		if row.rate.down+row.rate.up > 0 && row.sockets > 0 {
			row.state = "Active"
		}
		if row.name == "" {
			row.name = "Unnamed"
		}
		if row.app.Key != "" && row.app.Revision != "" && (row.proto == "TCP" || row.proto == "UDP") {
			// A stable selection survives the arrival or departure of either
			// transport. Never group on the process name or socket address.
			a := row.app
			id := fmt.Sprintf("app:%d:%q:%q:%q:%q:%q", row.uid, a.Key, a.Revision, a.Kind, a.Runtime, a.Prefix)
			if i, ok := byApp[id]; ok {
				prev := result[i]
				if prev.proto != row.proto && len(prev.protocols) == 0 &&
					(prev.sockets == 0 || row.sockets == 0 || sameApplication(prev.app, a)) {
					result[i] = joinProtocols(prev, *row)
					continue
				}
			} else {
				byApp[id] = len(result)
				row.id = id
			}
		}
		result = append(result, *row)
	}
	// Process identity alone can select preferences. It never supplies
	// traffic counters, an observed firewall target or binding evidence.
	if a != nil && a.Error == "" {
		for _, p := range a.Processes {
			app := p.Application
			if !p.WineShapingIdentity || p.Start == "" || p.PID <= 0 || app.Kind != "wine" || app.Prefix == "" || app.Revision == "" || app.Key != identity.ApplicationKey(p.UID, app) {
				continue
			}
			id := fmt.Sprintf("app:%d:%q:%q:%q:%q:%q", p.UID, app.Key, app.Revision, app.Kind, app.Runtime, app.Prefix)
			if _, ok := byApp[id]; ok {
				continue
			}
			byApp[id] = len(result)
			result = append(result, appRow{id: id, app: app, uid: p.UID, name: app.Name, wineSetting: true, state: "Waiting"})
		}
	}
	slices.SortFunc(result, func(a, b appRow) int {
		if a.rate.down+a.rate.up != b.rate.down+b.rate.up {
			if a.rate.down+a.rate.up > b.rate.down+b.rate.up {
				return -1
			}
			return 1
		}
		if a.name != b.name {
			return strings.Compare(a.name, b.name)
		}
		return strings.Compare(a.id, b.id)
	})
	return result
}

func speed(v float64, known bool) string {
	return rateLabel(v, known, 20)
}

// Keep the byte unit even on compact rows. A bare M would look like
// the decimal Mbit/s setting in the adjacent limit columns.
func rateLabel(v float64, known bool, w int) string {
	if !known {
		return "—"
	}
	for _, unit := range []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"} {
		if v < 1024 || unit == "PiB" {
			precision := 0
			if unit != "B" && v < 100 {
				precision = 2
			}
			for ; precision >= 0; precision-- {
				n := strconv.FormatFloat(v, 'f', precision, 64)
				if len(n)+len(unit) < w {
					return n + " " + unit
				}
				if len(n)+len(unit) == w {
					return n + unit
				}
			}
			// A four-digit value just below the next unit may not fit.
		}
		v /= 1024
	}
	return "—"
}
