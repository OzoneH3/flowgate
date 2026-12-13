package tui

import (
	"fmt"
	"math"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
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
		{id: "web", name: "Browser", proto: "TCP", state: "Active", sockets: 2, identity: "native · user 1000 · demo",
			endpoints: []string{"192.0.2.10:50802  /  203.0.113.11:443  Established", "192.0.2.10:50803  /  198.51.100.9:443  Established"}},
		{id: "sync", name: "Sync", proto: "TCP", state: "Active", sockets: 1, identity: "native · user 1000 · demo",
			endpoints: []string{"192.0.2.10:50804  /  198.51.100.6:443  Established"}},
		{id: "updater", name: "Updater", proto: "TCP", state: "Blocked"},
		{id: "41", name: "Atlas", proto: "UDP", state: "Pending"},
		{id: "42", name: "Beacon", proto: "TCP", state: "Pending"},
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
