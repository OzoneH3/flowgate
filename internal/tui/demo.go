package tui

import (
	"fmt"
	"math"
	"net/netip"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"flowgate/internal/uploadshape"
)

// The demo is entirely local. It has no socket client and cannot send a
// permission to the machine, even if a real request arrives at the same time.
func (m *model) resetDemo(now time.Time) {
	theme, mouse, plain := m.theme, m.noMouse, m.noColor
	*m = model{demo: true, live: true, readOnly: m.readOnly, canDecide: !m.readOnly, generation: "demo", sent: make(map[string]bool)}
	m.theme, m.noMouse, m.noColor = theme, mouse, plain
	m.canRules, m.canShape, m.role = !m.readOnly, !m.readOnly, "demo"
	m.mode = "Simulated"
	m.log = &decisionlog.Page{Scope: "Simulated", Health: decisionlog.Health{State: "offline"}}
	add := func(name, kind, direction, proto, local, remote string) {
		f, _ := identity.ParseFlow(proto, direction, local, remote)
		app := identity.Application{Name: name, Kind: kind, Key: "demo-" + name, Executable: "/opt/demo/" + name, Revision: "demo"}
		scope := "Once · this TCP connection only. No saved rule."
		if kind == "wine" {
			app.Prefix = "/demo/prefix-A"
			app.Executable += "/client.exe"
		}
		if proto == "udp" {
			scope = "Once · this UDP tuple for 30 seconds. No saved rule."
		}
		e := daemon.Event{ID: fmt.Sprint(len(m.pending) + 41), State: "awaiting-decision", Flow: f,
			Attribution:   identity.Attribution{Application: &app, Owners: []identity.Process{{UID: 1000}}, Fingerprint: app.Key},
			ScopePreviews: map[string]string{"once": scope}, Deadline: now.Add(5 * time.Minute)}
		m.pending = append(m.pending, e)
	}
	add("Atlas", "wine", "outgoing", "udp", "192.0.2.10:52318", "203.0.113.7:4040")
	add("Beacon", "native", "incoming", "tcp", "192.0.2.10:8443", "198.51.100.8:52003")
	m.apps = []appRow{
		{id: "web", name: "Browser", proto: "TCP", state: "Active", sockets: 1, pids: []string{"4102"},
			usage:     &accounting.Entry{Downloaded: "367542202", Uploaded: "2904003"},
			endpoints: []string{"192.0.2.10:50802  /  203.0.113.11:443  Established"}},
		{id: "sync", name: "Sync", proto: "TCP", state: "Active", sockets: 1, pids: []string{"8010"},
			usage:     &accounting.Entry{Downloaded: "13094341", Uploaded: "18444"},
			endpoints: []string{"192.0.2.10:50804  /  198.51.100.6:443  Established"}},
		{id: "updater", name: "Updater", proto: "TCP", state: "Blocked"},
		{id: "41", name: "Atlas", proto: "UDP", state: "Pending"},
		{id: "42", name: "Beacon", proto: "TCP", state: "Pending"},
	}
	var rules []policy.Rule
	save := func(name, dir, action, proto string, port uint16) {
		rules = append(rules, policy.Rule{ID: name + "-" + dir, Action: action, Version: 1, Schema: 2, Executable: "/opt/demo/" + name, Filter: policy.Filter{
			UID: 1000, Direction: dir, Application: "demo-" + name, Revision: "demo", Protocol: proto, RemotePort: port,
		}})
	}
	save("Browser", "incoming", "block", "*", 0)
	save("Browser", "outgoing", "allow", "*", 0)
	save("Sync", "outgoing", "allow", "tcp", 443)
	save("Updater", "outgoing", "block", "*", 0)
	save("Atlas", "outgoing", "ask", "*", 0)
	save("Beacon", "incoming", "ask", "*", 0)
	save("Archive", "outgoing", "allow", "*", 0)
	m.inventory = rules
	m.rules = savedRules(daemon.Response{Rules: rules, ServerTime: now})
	m.limits.version = 1
	m.limits.support = limitSupport{available: true, download: true, priority: true}
	m.limits.project(&uploadshape.Snapshot{
		Enabled: true, Status: "Partial", UploadBudget: 50_000_000, DownloadBudget: 250_000_000,
		Caps: []uploadshape.Cap{
			{UID: 1000, Application: "demo-Browser", TrafficPriority: "high", BitsPerSecond: 8_000_000, DownloadBitsPerSecond: 75_000_000},
			{UID: 1000, Application: "demo-Sync", TrafficPriority: "low", BitsPerSecond: 2_500_000},
			{UID: 1000, Application: "demo-Sync", Scope: "internet", DownloadBitsPerSecond: 12_000_000},
			{UID: 1000, Application: "demo-Atlas", TrafficPriority: "high", StoredOnly: true},
		},
	})
	for i := range m.apps {
		row := &m.apps[i]
		row.uid = 1000
		row.app = identity.Application{Name: row.name, Kind: "native", Key: "demo-" + row.name, Executable: "/opt/demo/" + row.name, Revision: "demo"}
		for _, e := range m.pending {
			if row.id == e.ID {
				row.app = *e.Attribution.Application
			}
		}
		m.rules.describe(row)
	}
	udp := m.apps[0]
	udp.proto, udp.state = "UDP", "Open"
	udp.pids = []string{"4140"}
	udp.usage = &accounting.Entry{Downloaded: "40838022", Uploaded: "322667"}
	udp.endpoints = []string{"192.0.2.10:50803  /  198.51.100.9:443  Connected"}
	udp.rate.known = true
	m.apps[0] = joinProtocols(m.apps[0], udp)
	m.sourceApps = m.apps
	m.apps = nil
	// The demo exercises the same zone and closing-socket projection as the
	// daemon. The first three entries correspond to Browser and Sync above.
	socket := func(proto, local, remote, zone string) identity.ActivityRow {
		return identity.ActivityRow{
			Socket:       identity.Socket{Protocol: proto, Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote), State: 1},
			NetworkScope: identity.NetworkScope{State: "known", Zone: zone},
			State:        "Established",
		}
	}
	unknown := socket("udp", "127.0.0.1:51001", "127.0.0.1:25100", "local")
	unknown.State, unknown.OwnershipCategory = "Connected", "shared"
	closing := socket("tcp", "127.0.0.1:51101", "127.0.0.1:25100", "local")
	closing.Socket.State, closing.State, closing.OwnershipCategory = 6, "TIME_WAIT", "no-userspace-inode"
	m.activity = &identity.ActivitySnapshot{Complete: true, Rows: []identity.ActivityRow{unknown, closing}}
	m.sourceApps = append(m.sourceApps, m.meter.apps(m.activity)...)
	datagram := socket("udp", "192.0.2.10:50803", "198.51.100.9:443", "internet")
	datagram.State = "Connected"
	m.activity.Rows = append(m.activity.Rows,
		socket("tcp", "192.0.2.10:50802", "203.0.113.11:443", "internet"),
		datagram,
		socket("tcp", "192.0.2.10:50804", "198.51.100.6:443", "internet"))
	m.log.Records = []decisionlog.Record{
		{ID: "demo-2", Sequence: "2", Time: now.Add(-4 * time.Second), Kind: "final",
			Application: &decisionlog.Application{Name: "Browser", Executable: "/opt/demo/Browser"},
			Flow:        &decisionlog.Flow{Protocol: "tcp", Direction: "outgoing", Local: "192.0.2.10:50802", Remote: "203.0.113.11:443"},
			Decision:    &decisionlog.Decision{Action: "allow", Source: "rule", Rule: decisionlog.Snapshot(rules[1])},
			Verdict:     &decisionlog.Verdict{State: "accept_submitted"}},
		{ID: "demo-1", Sequence: "1", Time: now.Add(-10 * time.Second), Kind: "final",
			Application: &decisionlog.Application{Name: "Updater", Executable: "/opt/demo/Updater"},
			Decision:    &decisionlog.Decision{Action: "block", Source: "rule", Rule: decisionlog.Snapshot(rules[3])},
			Verdict:     &decisionlog.Verdict{State: "drop_submitted"}},
	}
	for i := 59; i >= 0; i-- {
		m.tickDemo(now.Add(-time.Duration(i) * time.Second))
	}
}

func (m *model) tickDemo(t time.Time) {
	m.updated = t
	m.limits.sampled = t
	k := float64(t.Unix() % 3000)
	v := rate{(1.7 + .83*math.Sin(k*.24) + .42*math.Cos(k*.82) + .28*math.Sin(k*1.73)) * 1048576,
		(4.2 + 1.9*math.Cos(k*.33) + .88*math.Sin(k*.71) + .65*math.Cos(1.9*k)) * 1024, true}
	m.meter.history = append(m.meter.history, v)
	if len(m.meter.history) > 60 {
		m.meter.history = m.meter.history[1:]
	}
	for i, p := range []float64{.7, .3} {
		m.sourceApps[i].rate = rate{v.down * p, v.up * p, true}
	}
	m.sourceApps[0].protocols[0].rate = m.sourceApps[0].rate
	for i, share := range []float64{.7, 0, .3} {
		d, u := share*v.down, share*v.up
		m.activity.Rows[i+2].Traffic = identity.Traffic{Available: true, DownloadRate: &d, UploadRate: &u}
	}
	m.filterApps()
}

func (m *model) demoAnswer() {
	e := m.sending.event
	e.Rule = "once:" + e.ID
	e.State = "blocked"
	label := "Blocked"
	if m.sending.request.Action == "allow" {
		e.State = "allowed"
		label = "Allowed"
	}
	for i := range m.sourceApps {
		if m.sourceApps[i].id == e.ID {
			m.sourceApps[i].state = label
		}
	}
	m.filterApps()
	app, _, _ := subject(e)
	m.log.Records = append([]decisionlog.Record{{ID: "demo-" + e.ID, Sequence: e.ID, Time: m.updated, Kind: "final", RequestID: e.ID,
		Application: &decisionlog.Application{Name: app.Name},
		Decision:    &decisionlog.Decision{Action: m.sending.request.Action, Source: "user", Scope: "once"},
		Verdict:     &decisionlog.Verdict{State: "none"}}}, m.log.Records...)
	m.finish(daemon.Response{Version: 1, Generation: m.generation, Decision: &e}, nil)
	m.note = "Demo · " + m.note
}

// Reuse the editor's request and response checks without constructing a
// socket client. The demo's rules and caps live only in this model.
func (m *model) demoEdit(q daemon.Request, now time.Time) {
	for {
		r := m.demoEditReply(q, now)
		save := m.acceptEdit(result{query: q, reply: r, started: now}, now)
		if save == nil {
			break
		}
		q = save.request
	}
	if m.editor == nil {
		m.note = "Demo · " + m.note
	}
	m.filterApps()
}

func (m *model) demoEditReply(q daemon.Request, now time.Time) daemon.Response {
	e := m.editor
	r := daemon.Response{Version: 1, Generation: m.generation}
	switch q.Operation {
	case "rule-preview":
		rule := *q.Rule
		rule.Version++
		r.SavedRule = &rule
		r.ScopePreview = "Update this rule only · the saved scope stays the same."
	case "observed-rule-preview":
		rule := policy.Rule{ID: e.name + "-" + e.direction(), Created: now, Schema: 2, Version: 1, Action: e.next(), Executable: e.app.KeyPath(),
			Filter: policy.Filter{UID: e.uid, Application: e.app.Key, Revision: e.app.Revision, Direction: e.direction(), Protocol: "*", RemoteAddress: "*"}}
		r.ObservedPreview = &daemon.ObservedPreview{Application: e.app,
			PrincipalUID: e.uid, ProcessID: e.target.ProcessID, Token: "demo", ExpiresAt: now.Add(30 * time.Second), Rule: rule, ScopePreview: "Create a whole-application rule for this user."}
	case "rule-save", "observed-rule-save":
		r.SavedRule = &e.preview
		if e.old.ID == "" {
			m.inventory = append(m.inventory, e.preview)
		} else {
			for i, rule := range m.inventory {
				if rule.ID == e.old.ID {
					m.inventory[i] = e.preview
				}
			}
		}
		m.rules = savedRules(daemon.Response{Rules: m.inventory, ServerTime: now})
		for i := range m.sourceApps {
			m.rules.describe(&m.sourceApps[i])
		}
	case "upload-configure":
		c := q.UploadConfig
		r.UploadShaping = &uploadshape.Snapshot{Status: "Active", Version: e.version + 1, AppliedVersion: e.version + 1, Enabled: c.Enabled,
			Caps: e.desiredCaps(), UploadBudget: c.UploadBudget, DownloadBudget: c.DownloadBudget}
	}
	return r
}
