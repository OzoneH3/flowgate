package tui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
)

// Display facts have no route to decisionRequest. The current list API has
// neither resolved hostnames nor a temporary network grant. Never substitute
// a reverse lookup, an application deadline or a control based on a label.
type requestFacts struct {
	hostname string
	network  *networkNotice
}

type networkNotice struct {
	held           int
	firstEnd       time.Time
	futureDuration string
	warning        string
}

func (p *infoPanel) networkNotice(n networkNotice, now time.Time) {
	p.section("Temporary network permission")
	p.line("Machine-wide · all accounts", amber)
	p.line(n.warning, text)
	switch {
	case n.held == 0:
		p.line("Original not held. A new send is required.", amber)
	case n.firstEnd.IsZero():
		p.line("Original status unknown for this address.", amber)
	case !now.Before(n.firstEnd):
		p.line("First packet window ended. Later packets may still be held.", amber)
	default:
		p.field("Held at snapshot", strconv.Itoa(n.held), text)
		p.field("First packet", "up to "+timeLeft(n.firstEnd, now), amber)
	}
	p.field("Future sends", n.futureDuration, cyan)
	p.line("A future-only approval requires another send. No network permission active.", muted)
}

func (m *model) interfaceLabel(e daemon.Event) string {
	if e.Flow.Interface == 0 {
		return "Interface unknown"
	}
	// The graph selection is unrelated to the request.
	for _, link := range m.links.devices {
		if link.id.index == e.Flow.Interface && link.id.name != "" {
			return link.id.name
		}
	}
	return fmt.Sprintf("Interface #%d", e.Flow.Interface)
}

func zoneLabel(zone string) string {
	switch zone {
	case "internet":
		return "Internet"
	case "local":
		return "Local network"
	case "any":
		return "All networks"
	}
	return "Zone unknown"
}

func permissionName(e daemon.Event) string {
	if app, _, ok := subject(e); ok && app.Key != "" {
		if app.Name != "" {
			return app.Name
		}
		return "Unnamed application"
	}
	return "Unidentified"
}

func ownerPID(a identity.Attribution) string {
	switch {
	case a.ReportedWine != nil && a.ReportedWine.Row.PID > 0:
		return fmt.Sprintf("Reported Windows PID %d", a.ReportedWine.Row.PID)
	case a.ReportedWine != nil:
		return "PID unknown"
	case a.Table != nil && len(a.Table.Owners) == 1 && a.Table.Owners[0].PID > 0:
		return fmt.Sprintf("Windows PID %d", a.Table.Owners[0].PID)
	case a.Association != nil && a.Association.ClientPID > 0:
		return fmt.Sprintf("PID %d", a.Association.ClientPID)
	case len(a.Owners) == 1 && a.Owners[0].PID > 0:
		return fmt.Sprintf("PID %d", a.Owners[0].PID)
	}
	return "PID unknown"
}

func displayPath(path string) string {
	// Escape control characters, wide runes and quotes without losing the
	// original identity to the terminal's single-cell replacement character.
	v := strconv.QuoteToASCII(path)
	return v[1 : len(v)-1]
}

func (p *infoPanel) requestOwner(e daemon.Event, compact bool) {
	app, uid, ok := subject(e)
	a := e.Attribution
	if !ok || app.Key == "" {
		p.line("PID and user unavailable", muted)
		if a.Reason != "" {
			p.line(a.Reason, amber)
		}
		if a.ReasonCode != "" {
			p.line(a.ReasonCode, muted)
		}
		p.line("No verified application permission.", text)
		return
	}
	p.field(ownerPID(a), fmt.Sprintf("UID %d", uid), text)
	status, ink := a.Status, text
	switch {
	case a.ReportedWine != nil:
		status, ink = "Wine report only", amber
	case identity.BestEffortElectron(app):
		status, ink = "Best-effort identity", amber
	case a.Status == "directly-associated" || a.Status == "corroborated-runtime-table":
		status, ink = "Verified", lime
	case status == "":
		status = "Status unavailable"
	}
	runtime := app.Kind
	if app.Runtime != "" {
		runtime = displayPath(app.Runtime)
	} else if a.Table != nil && a.Table.Runtime != "" {
		runtime = displayPath(a.Table.Runtime)
	}
	if compact {
		p.field(runtime, status, ink)
	} else {
		p.field("Identity", status, ink)
		p.field("Runtime", runtime, text)
	}
	if app.Executable != "" {
		p.line(displayPath(app.Executable), text)
	} else {
		p.line("Executable unavailable", amber)
	}
	if app.Prefix != "" {
		p.field("Prefix", displayPath(app.Prefix), text)
	}
	if a.ReportedWine != nil && a.Reason != "" {
		p.line(a.Reason, amber)
	}
}

func (m *model) reviewInfo(w, rows int, now time.Time) infoPanel {
	e := *m.card
	p := infoPanel{w: w - 4}
	// Condense the owner and connection before giving up the labelled
	// effect rows. Reserve space for the scope editor and reviewed terms.
	compact := rows < 23 || w < 40 || m.review.remember && rows < 34
	facts := requestFacts{}
	if m.demo {
		facts = demoFacts(e)
	}
	if !compact {
		p.section("Application")
	}
	if name := permissionName(e); width(name)+width(e.Flow.Direction)+width(e.Flow.Protocol)+3 > p.w {
		p.line(name, text)
	}
	p.requestOwner(e, compact)
	if !compact {
		p.section("Connection")
	}
	zone := "Zone unknown"
	if e.Flow.NetworkScope.State == "known" {
		zone = zoneLabel(e.Flow.NetworkScope.Zone)
	}
	p.field(zone, m.interfaceLabel(e), cyan)
	p.field("Local", e.Flow.Local.String(), text)
	p.field("Remote", e.Flow.Remote.String(), text)
	if facts.hostname != "" {
		p.field("Host", facts.hostname, text)
	}
	if a := e.Attribution; len(a.Sockets) == 1 {
		p.field("Socket", identity.SocketState(a.Sockets[0]), text)
	} else if !compact {
		p.field("State", "Awaiting decision", amber)
	}
	if !compact {
		p.section("Why FlowGate asks")
	}
	if e.AskRule != nil {
		label := "Ask"
		if !compact {
			label = fmt.Sprintf("Ask rule · v%d", e.AskRule.Version)
		}
		p.field(label, e.AskRule.ID, amber)
		if old, ok := m.ruleByID(e.AskRule.ID); ok && old.Version == e.AskRule.Version && old.Action == "ask" {
			p.line(ruleScope(daemon.PolicyRuleRef{Scope: old.Filter, Expires: old.Expires, Kind: "application"}), muted)
		}
	} else if e.Rule != "" {
		p.field("Rule", e.Rule, amber)
	}
	for _, id := range e.Conflicts {
		if id != e.Rule && (e.AskRule == nil || id != e.AskRule.ID) {
			p.field("Also matches", id, muted)
		}
	}
	if e.Reason != "" {
		p.line(e.Reason, text)
	}
	if e.LocalPeer != nil {
		p.line("Local connection · this direction only.", amber)
	}
	if facts.network != nil {
		p.networkNotice(*facts.network, now)
	}
	if _, _, known := subject(e); known && e.Attribution.ReportedWine == nil {
		shortEffects := rows < 18 || w < 40 || m.review.remember && rows < 30
		if !shortEffects || rows >= 23 && w >= 40 {
			p.section("Decision effects")
		}
		m.decisionEffects(&p, shortEffects, now)
	}
	if m.review.remember {
		m.rememberInfo(&p)
	} else if e.Attribution.ReportedWine != nil {
		p.line(e.Permission, amber)
	} else {
		// The legacy description can discuss both actions and transports.
		// Prefer the daemon's action-neutral scope alongside complete effects.
		scope := e.ScopePreviews["once"]
		if d := e.DecisionEffects; d != nil && d.OnceScope != "" && d.OnceWindowSeconds > 0 {
			switch m.queueEffect() {
			case daemon.QueueFutureOnly, daemon.QueueReprompt, daemon.QueueDiscard, daemon.QueueRecheck:
				scope = d.OnceScope
			}
		}
		if scope != "" {
			p.line(scope, muted)
		}
	}
	return p
}

func durationLabel(seconds int64) string {
	switch {
	case seconds == 0:
		return "Persistent"
	case seconds == 3600:
		return "1 hour"
	case seconds%3600 == 0:
		return fmt.Sprintf("%d hours", seconds/3600)
	case seconds%60 != 0:
		return secondsLabel(seconds)
	}
	return fmt.Sprintf("%d min", seconds/60)
}

func (p *infoPanel) option(key, name, value string) {
	if key != "" {
		name = key + " " + name
	}
	start := len(p.lines)
	p.field(name, value, text)
	if key != "" {
		p.lines[start].key = key
	}
}

func (m *model) rememberInfo(p *infoPanel) {
	r := &m.review
	p.section("Remember scope")
	if p.w >= 36 {
		p.field("Application", permissionName(*m.card), text)
	}
	key := ""
	if !r.fields.Process && m.currentZone() != "any" {
		key = "z"
	}
	p.option(key, "Network", zoneLabel(r.zone))
	if m.processOption() {
		key := "i"
		if m.card.ScopePreviews["process-remember"] != "" {
			key = ""
		}
		target := "Application"
		if r.fields.Process {
			target = "Process only"
		}
		p.option(key, "Target", target)
	}
	f := m.card.Flow
	addr, port, proto := "Any", "Any", "TCP + UDP"
	if r.fields.Address {
		addr = f.Remote.Addr().String()
	}
	service, n := "Remote port", f.Remote.Port()
	if f.Direction == "incoming" {
		service, n = "Local port", f.Local.Port()
	}
	if r.fields.Port {
		port = fmt.Sprint(n)
	}
	if r.fields.Protocol {
		proto = strings.ToUpper(f.Protocol)
	}
	if m.has(daemon.DecisionRememberFieldsCapability) {
		p.option("a", "Remote address", addr)
		p.option("o", service, port)
		p.option("t", "Protocol", proto)
	} else {
		p.line("Fixed peer, service and protocol", muted)
		p.field("Address", addr, text)
		p.field(service, port, text)
		p.field("Protocol", proto, text)
	}
	if v := r.preview; v != nil {
		p.section("Daemon preview")
		if v.Summary != "" {
			p.line(v.Summary, amber)
		}
		p.line(v.ScopePreview, text)
		if v.Replaces != nil {
			p.line(fmt.Sprintf("Replaces %s v%d", v.Replaces.ID, v.Replaces.Version), amber)
		}
	}
	switch {
	case r.preview == nil:
		p.line("Preview before saving. Other matching requests may be decided.", amber)
	case r.preview.MatchingPending > 0:
		if r.preview.MatchingPending > 1 {
			p.line("Includes this one. Others may stay pending.", muted)
		} else {
			p.line("Includes this request only.", muted)
		}
	default:
		p.line("Match count unavailable. Other matching requests may also be decided.", amber)
	}
}
