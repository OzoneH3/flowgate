package tui

import (
	"fmt"
	"math"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"flowgate/internal/uploadshape"
)

// The demo is entirely local. It has no socket client and cannot send a
// permission to the machine, even if a real request arrives at the same time.
func (m *model) resetDemo(now time.Time) {
	*m = model{demo: true, live: true, readOnly: m.readOnly, canDecide: !m.readOnly, generation: "demo", sent: make(map[string]bool)}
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
		{id: "web", name: "Browser", proto: "TCP", state: "Active", sockets: 2, pids: []string{"4102", "4140"},
			usage:     &accounting.Entry{Downloaded: "408380224", Uploaded: "3226670"},
			endpoints: []string{"192.0.2.10:50802  /  203.0.113.11:443  Established", "192.0.2.10:50803  /  198.51.100.9:443  Established"}},
		{id: "sync", name: "Sync", proto: "TCP", state: "Active", sockets: 1, pids: []string{"8010"},
			usage:     &accounting.Entry{Downloaded: "13094341", Uploaded: "18444"},
			endpoints: []string{"192.0.2.10:50804  /  198.51.100.6:443  Established"}},
		{id: "updater", name: "Updater", proto: "TCP", state: "Blocked"},
		{id: "41", name: "Atlas", proto: "UDP", state: "Pending"},
		{id: "42", name: "Beacon", proto: "TCP", state: "Pending"},
	}
	var rules []policy.Rule
	save := func(name, dir, action, proto string, port uint16) {
		rules = append(rules, policy.Rule{ID: name + "-" + dir, Action: action, Filter: policy.Filter{
			UID: 1000, Direction: dir, Application: "demo-" + name, Revision: "demo", Protocol: proto, RemotePort: port,
		}})
	}
	save("Browser", "incoming", "block", "*", 0)
	save("Browser", "outgoing", "allow", "*", 0)
	save("Sync", "outgoing", "allow", "tcp", 443)
	save("Updater", "outgoing", "block", "*", 0)
	save("Atlas", "outgoing", "ask", "*", 0)
	save("Beacon", "incoming", "ask", "*", 0)
	m.rules = savedRules(daemon.Response{Rules: rules, ServerTime: now})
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
	for i := 59; i >= 0; i-- {
		m.tickDemo(now.Add(-time.Duration(i) * time.Second))
	}
}

func (m *model) tickDemo(t time.Time) {
	m.updated = t
	k := float64(t.Unix() % 3000)
	v := rate{(1.7 + .83*math.Sin(k*.24) + .42*math.Cos(k*.82) + .28*math.Sin(k*1.73)) * 1048576,
		(4.2 + 1.9*math.Cos(k*.33) + .88*math.Sin(k*.71) + .65*math.Cos(1.9*k)) * 1024, true}
	m.meter.history = append(m.meter.history, v)
	if len(m.meter.history) > 60 {
		m.meter.history = m.meter.history[1:]
	}
	for i, p := range []float64{.7, .3} {
		m.apps[i].rate = rate{v.down * p, v.up * p, true}
	}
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
	for i := range m.apps {
		if m.apps[i].id == e.ID {
			m.apps[i].state = label
		}
	}
	m.finish(daemon.Response{Version: 1, Generation: m.generation, Decision: &e}, nil)
	m.note = "Demo · " + m.note
}
