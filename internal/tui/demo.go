package tui

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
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
	theme, mouse, plain, syncScale := m.theme, m.noMouse, m.noColor, m.syncScale
	*m = model{demo: true, live: true, readOnly: m.readOnly, canDecide: !m.readOnly, generation: "demo", sent: make(map[string]bool)}
	m.theme, m.noMouse, m.noColor, m.syncScale = theme, mouse, plain, syncScale
	m.canRules, m.canShape, m.role = !m.readOnly, !m.readOnly, "demo"
	m.mode = "Simulated"
	m.caps = []string{daemon.DecisionZoneCapability, daemon.DecisionRememberFieldsCapability, daemon.DecisionImpactCapability}
	m.zoneRevision = "demo-zones"
	m.demoResolveAt = now.Add(45 * time.Second)
	m.log = &decisionlog.Page{Scope: "Simulated", Health: decisionlog.Health{State: "offline"}}
	add := func(name, kind, direction, proto, local, remote string, pid int) {
		f, _ := identity.ParseFlow(proto, direction, local, remote)
		f.NetworkScope = identity.NetworkScope{State: "known", Zone: "internet", Revision: m.zoneRevision}
		f.Interface = 1
		app := identity.Application{Name: name, Kind: kind, Key: "demo-" + name, Executable: "/opt/demo/" + name, Revision: "demo"}
		scope := "This app version and user."
		effects := &daemon.DecisionEffects{OnceWindowSeconds: int64(daemon.OnceWindow / time.Second),
			AllowOnce: daemon.QueueRecheck, BlockOnce: daemon.QueueDiscard,
			AllowRemember: daemon.QueueRecheck, BlockRemember: daemon.QueueDiscard}
		if kind == "wine" {
			app.Prefix = "/demo/prefix-A"
			app.Executable += "/client.exe"
			app.Runtime = "Wine / Proton"
		}
		if proto == "udp" && direction == "outgoing" {
			effects.AllowOnce = daemon.QueueFutureOnly
		}
		e := daemon.Event{ID: fmt.Sprint(len(m.pending) + 41), State: "awaiting-decision", Flow: f,
			FirstSeen: now, Rule: name + "-" + direction,
			AskRule: &daemon.RuleVersionRef{ID: name + "-" + direction, Version: 1},
			Attribution: identity.Attribution{Application: &app, Status: "directly-associated", VisibilityComplete: true,
				Owners: []identity.Process{{UID: 1000, PID: pid, Application: app}}, Fingerprint: app.Key},
			ScopePreviews:   map[string]string{"once": scope, "application": "Timed rule", "persistent": "Until removed"},
			DecisionEffects: effects,
			Deadline:        now.Add(time.Duration(90+30*len(m.pending)) * time.Second)}
		filt := policy.Remembered(f, e.Attribution)
		e.RememberedFilter = &filt
		m.pending = append(m.pending, e)
	}
	add("Atlas", "wine", "outgoing", "udp", "192.0.2.10:52318", "203.0.113.7:4040", 6729)
	add("Beacon", "native", "incoming", "tcp", "192.0.2.10:8443", "198.51.100.8:52003", 9421)
	add("Atlas", "wine", "outgoing", "udp", "192.0.2.10:52321", "203.0.113.7:4041", 6729)
	flow, _ := identity.ParseFlow("udp", "outgoing", "192.0.2.10:55204", "203.0.113.42:443")
	flow.NetworkScope = m.pending[0].Flow.NetworkScope
	flow.Interface = 2
	m.pending = append(m.pending, daemon.Event{ID: "44", Flow: flow, State: "awaiting-decision", FirstSeen: now,
		Deadline: now.Add(3 * time.Minute), Reason: "Ownership unavailable",
		Attribution: identity.Attribution{Status: "unidentified", Reason: "Multiple socket holders. No verified application."}})
	socket := func(proto, local, remote, zone string) identity.ActivityRow {
		return identity.ActivityRow{
			Socket:       identity.Socket{Protocol: proto, Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote), State: 1},
			NetworkScope: identity.NetworkScope{State: "known", Zone: zone},
			State:        "Established",
		}
	}
	webTCP := socket("tcp", "192.0.2.10:50802", "203.0.113.11:443", "internet")
	webTCP.Initiation = identity.Initiation{State: "known", Direction: "outgoing"}
	syncTCP := socket("tcp", "192.0.2.10:50804", "198.51.100.6:443", "internet")
	datagram := socket("udp", "192.0.2.10:50803", "198.51.100.9:443", "internet")
	datagram.State = "Connected"
	m.apps = []appRow{
		{id: "web", name: "Browser", proto: "TCP", state: "Active", sockets: 1, pids: []string{"4102"},
			usage:     &accounting.Entry{Downloaded: "367542202", Uploaded: "2904003"},
			endpoints: []string{socketSummary(webTCP)}},
		{id: "sync", name: "Sync", proto: "TCP", state: "Active", sockets: 1, pids: []string{"8010"},
			usage:     &accounting.Entry{Downloaded: "13094341", Uploaded: "18444"},
			endpoints: []string{socketSummary(syncTCP)}},
		{id: "updater", name: "Updater", proto: "TCP", state: "Blocked"},
		{id: "41", name: "Atlas", proto: "UDP", state: "Idle"},
		{id: "42", name: "Beacon", proto: "TCP", state: "Idle"},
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
	udp.endpoints = []string{socketSummary(datagram)}
	udp.rate.known = true
	m.apps[0] = joinProtocols(m.apps[0], udp)
	m.sourceApps = m.apps
	m.apps = nil
	unknown := socket("udp", "127.0.0.1:51001", "127.0.0.1:25100", "local")
	unknown.State, unknown.OwnershipCategory = "Connected", "shared"
	closing := socket("tcp", "127.0.0.1:51101", "127.0.0.1:25100", "local")
	closing.Socket.State, closing.State, closing.OwnershipCategory = 6, "TIME_WAIT", "no-userspace-inode"
	m.activity = &identity.ActivitySnapshot{Complete: true, Rows: []identity.ActivityRow{unknown, closing}}
	m.sourceApps = append(m.sourceApps, m.meter.apps(m.activity)...)
	m.activity.Rows = append(m.activity.Rows, webTCP, datagram, syncTCP)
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
	m.links.devices = []linkSeries{
		{linkReading: linkReading{id: linkID{1, "Ethernet"}}},
		{linkReading: linkReading{id: linkID{2, "Wi-Fi"}}},
		{linkReading: linkReading{id: linkID{3, "VPN"}}},
	}
	for i := historyLimit - 1; i > 0; i-- {
		at := now.Add(-time.Duration(i) * time.Second)
		m.demoSample(at.Add(-time.Second), at)
	}
	m.updated = now.Add(-time.Second)
	m.tickDemo(now)
}

func demoRate(t time.Time) rate {
	k := float64(t.Unix() % 3000)
	return rate{(1.7 + .83*math.Sin(k*.24) + .42*math.Cos(k*.82) + .28*math.Sin(k*1.73)) * 1048576,
		(4.2 + 1.9*math.Cos(k*.33) + .88*math.Sin(k*.71) + .65*math.Cos(1.9*k)) * 1024, true}
}

func (m *model) demoSample(start, end time.Time) rate {
	v := demoRate(end)
	m.meter.history.add(rateSample{v, start, end})
	for i, fraction := range [...]float64{.76, .27, .32} {
		d := demoRate(end.Add(-time.Duration(i) * 5 * time.Second))
		r := rate{fraction * d.down, fraction * d.up, true}
		m.links.devices[i].history.add(rateSample{r, start, end})
	}
	return v
}

func (m *model) tickDemo(t time.Time) {
	start := m.updated
	m.updated = t
	if !m.demoResolveAt.IsZero() && !t.Before(m.demoResolveAt) {
		m.demoResolveAt = time.Time{}
		m.pending = slices.DeleteFunc(m.pending, func(e daemon.Event) bool { return e.ID == "43" })
		m.reconcileReview("Demo · answered in another client")
	}
	m.limits.sampled = t
	v := m.demoSample(start, t)
	// Vary the two directions separately, keeping both app and socket
	// totals consistent with the graph as the meters move.
	k := float64(t.Unix() % 3000)
	web := rate{v.down * (.7 + .12*math.Sin(k*.24)), v.up * (.35 + .18*math.Cos(k*.33)), true}
	sync := rate{v.down - web.down, v.up - web.up, true}
	m.sourceApps[0].rate, m.sourceApps[1].rate = web, sync
	m.sourceApps[0].protocols[0].rate = web
	for i, sample := range []rate{web, {}, sync} {
		d, u := sample.down, sample.up
		m.activity.Rows[i+2].Traffic = identity.Traffic{Available: true, DownloadRate: &d, UploadRate: &u}
	}
	m.filterApps()
}

// Exercise the real preview and receipt checks with local, simulated replies.
func (m *model) demoPreview(tx *submission, now time.Time) {
	q, e := tx.request, tx.event
	if q.Remember == nil {
		q.Remember = &daemon.RememberFields{Address: true, Port: true, Protocol: true}
		if q.Scope == "application" {
			q.DurationSeconds = 3600
		}
	}
	f := policy.Remembered(e.Flow, e.Attribution)
	if !q.Remember.Address {
		f.RemoteAddress = "*"
	}
	if !q.Remember.Port {
		f.LocalPort, f.RemotePort = 0, 0
	}
	if !q.Remember.Protocol {
		f.Protocol = "*"
	}
	if q.NetworkZone != "any" {
		f.NetworkZone = q.NetworkZone
	}
	rule := policy.Rule{ID: "simulated-" + e.ID, Schema: 2, Version: 1, Executable: e.Attribution.Application.KeyPath(),
		Action: q.Action, Filter: f, Created: now}
	life := "until disabled or removed"
	if q.DurationSeconds > 0 {
		rule.Expires = now.Add(time.Duration(q.DurationSeconds) * time.Second)
		life = "for " + durationLabel(q.DurationSeconds)
	}
	port := "any port"
	if f.RemotePort != 0 {
		port = fmt.Sprintf("remote port %d", f.RemotePort)
	}
	if f.LocalPort != 0 {
		port = fmt.Sprintf("local port %d", f.LocalPort)
	}
	p := daemon.DecisionPreview{Token: "offline-" + e.ID, Generation: q.Generation, EventID: q.ID, Action: q.Action,
		Scope: q.Scope, NetworkZone: q.NetworkZone, ZoneRevision: q.ZoneRevision, ConnectionNetwork: e.Flow.NetworkScope,
		Remember: *q.Remember, DurationSeconds: q.DurationSeconds, Rule: rule, ExpiresAt: now.Add(30 * time.Second),
		Summary: fmt.Sprintf("%s %s · %s %s · %s · %s · %s · %s", strings.ToUpper(q.Action), e.Attribution.Application.Name,
			f.Direction, strings.ToUpper(f.Protocol), f.RemoteAddress, port, zoneLabel(q.NetworkZone), life),
		ScopePreview: "This user and program, including updates. Keeps the existing Ask rule."}
	if p.ExpiresAt.After(e.Deadline) {
		p.ExpiresAt = e.Deadline
	}
	if tx.request.ReviewImpact {
		for _, other := range m.pending {
			if other.State == "awaiting-decision" && now.Before(other.Deadline) {
				_, id, _ := policy.EvaluateSessionObserved([]policy.Rule{rule}, other.Flow, other.Attribution, now, m.generation, func(identity.Flow) bool { return false })
				if id == rule.ID {
					p.MatchingPending++
				}
			}
		}
	}
	m.acceptDecisionPreview(result{query: tx.request, draft: tx, reply: daemon.Response{Version: 1, Generation: m.generation, DecisionPreview: &p}}, now)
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
	reply := daemon.Response{Version: 1, Generation: m.generation, Decision: &e, SavedRule: m.sending.rule}
	if r := reply.SavedRule; r != nil {
		e.Rule = r.ID
		m.inventory = append(m.inventory, *r)
		// In the demo only, let the policy evaluator settle any other
		// matching requests. Live settlement comes solely from the API.
		for _, other := range m.pending {
			if other.ID == e.ID || other.Attribution.Principal() == nil {
				continue
			}
			action, id, _ := policy.Evaluate(m.inventory, other.Flow, other.Attribution, m.updated)
			if id == r.ID && action == r.Action {
				reply.Settled = append(reply.Settled, daemon.SettledRequest{ID: other.ID, State: e.State, Rule: id})
			}
		}
		m.rules = savedRules(daemon.Response{Rules: m.inventory, ServerTime: m.updated})
		for i := range m.sourceApps {
			m.rules.describe(&m.sourceApps[i])
		}
	}
	app, _, _ := subject(e)
	m.log.Records = append([]decisionlog.Record{{ID: "demo-" + e.ID, Sequence: e.ID, Time: m.updated, Kind: "final", RequestID: e.ID,
		Application: &decisionlog.Application{Name: app.Name},
		Decision:    &decisionlog.Decision{Action: m.sending.request.Action, Source: "user", Scope: m.sending.request.Scope},
		Verdict:     &decisionlog.Verdict{State: "none"}}}, m.log.Records...)
	m.finish(reply, nil)
	for i := range m.sourceApps {
		row := &m.sourceApps[i]
		if sameApplication(row.app, app) && m.pendingFor(row) < 0 {
			row.state = label
		}
	}
	m.filterApps()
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

// Illustrate unavailable production metadata only inside the offline demo.
func demoFacts(e daemon.Event) requestFacts {
	switch e.ID {
	case "41", "43":
		return requestFacts{hostname: "relay.example"}
	case "42":
		return requestFacts{hostname: "peer.example"}
	case "44":
		return requestFacts{network: &networkNotice{held: 1, firstEnd: e.FirstSeen.Add(15 * time.Second), futureDuration: "2 min · example",
			warning: "An unknown app may have a hidden Block or Ask rule. Replies require the same socket."}}
	}
	return requestFacts{}
}
