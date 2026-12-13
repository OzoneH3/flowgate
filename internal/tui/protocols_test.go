package tui

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

func protocolFixture(now time.Time) (identity.ActivitySnapshot, policy.Rule) {
	a, rule := liveFixture(now, 1000)
	rule.Executable = a.Processes["pid"].Application.Executable
	tcp := &a.Rows[0]
	tcp.Traffic.Definition = accounting.TCP
	udp := *tcp
	udp.ID, udp.State = "other", "Connected"
	udp.Socket.Protocol, udp.Socket.Cookie = "udp", "def"
	udp.Socket.Remote = netip.MustParseAddrPort("192.0.2.77:4060")
	udp.Traffic.Definition = accounting.UDP
	udp.FastPath = &identity.FastPathPresentation{State: "in_use", SampledAt: now}
	a.Rows = append(a.Rows, udp)
	return a, rule
}

func TestProtocolTotalsAndLiveChanges(t *testing.T) {
	now := time.Now()
	a, rule := protocolFixture(now)
	var m model
	reply := daemon.Response{Generation: "one", Activity: &a, Rules: []policy.Rule{rule}, ServerTime: now}
	m.update(reply, now)
	m.meter.rates = map[string]rate{}
	m.meter.previous = &accounting.Snapshot{}
	for i, r := range a.Rows {
		e, ok := accounting.ActivityEntry(a, r)
		if !ok {
			t.Fatal("fixture missing identity")
		}
		e.Downloaded, e.Uploaded = "1024", "512"
		m.meter.previous.Entries = append(m.meter.previous.Entries, e)
		m.meter.rates[e.ID] = rate{100 + float64(i), 5, true}
	}
	m.updateApps()
	parent := m.currentRow()
	if len(m.apps) != 1 || m.tree.appCount != 1 || len(parent.protocols) != 2 || m.appExpanded(parent) ||
		parent.rate != (rate{201, 10, true}) || parent.sockets != 2 || parent.state != "Active" ||
		!slices.Equal(parent.pids, []string{"4200"}) || parent.usage.Downloaded != "2048" || parent.usage.Uploaded != "1024" {
		t.Fatalf("bad application totals: %+v", parent)
	}
	if parent.target.RowID != "row" || parent.saved.out.ApplicationRule.ID != rule.ID {
		t.Fatal("lost original witness or rule")
	}
	id := parent.id
	runEditKeys(t, &m, now, "enter", "down", "down", "right")
	udp := m.currentRow()
	if m.column != rowField || udp.proto != "UDP" || udp.rate.down != 101 || udp.target.RowID != "" || udp.appNumber != 1 {
		t.Fatalf("wrong UDP row: %+v", udp)
	}
	s, _ := m.render(140, 35, now)
	if v := plain(s); !strings.Contains(v, "In use") || !strings.Contains(v, "Applications  1/1") {
		t.Fatal(v)
	}
	m.key("enter", now, false)
	s, _ = m.render(120, 25, now)
	if v := plain(s); !m.details || !strings.Contains(v, "192.0.2.77:4060") || strings.Contains(v, "198.51.100.10:80") {
		t.Fatal(v)
	}
	slices.Reverse(a.Rows)
	m.update(reply, now)
	if !m.details || m.currentRow().id != udp.id || m.apps[0].target.RowID != "row" {
		t.Fatal("refresh moved selection or target")
	}
	// The UDP socket and its last accounting sample disappear.
	m.meter = meter{}
	a.Rows = a.Rows[1:]
	m.update(reply, now)
	if m.details || m.currentRow().id != id || m.currentRow().expandable() || m.currentRow().proto != "TCP" {
		t.Fatal("missing child did not return to the same app")
	}
	a, _ = protocolFixture(now)
	m.update(reply, now)
	if m.currentRow().id != id || !m.appExpanded(m.currentRow()) || len(m.tree.rows) != 6 {
		t.Fatal("expansion lost across refresh")
	}
	reply.Generation = "two"
	m.update(reply, now)
	if m.appExpanded(m.currentRow()) || m.selected != "" {
		t.Fatal("old session selection leaked")
	}
}

func TestProtocolIdentityBoundaries(t *testing.T) {
	now := time.Now()
	for _, change := range []string{"uid", "revision", "key", "runtime", "shared", "prefix", "program", "same wine"} {
		t.Run(change, func(t *testing.T) {
			a, _ := protocolFixture(now)
			other := a.Processes["pid"]
			other.ID, other.PID = "second", 4201
			a.Rows[1].Owners = []string{other.ID}
			switch change {
			case "uid":
				other.UID++
			case "revision":
				other.Application.Revision = "different"
			case "key":
				other.Application.Key = "different"
			case "runtime":
				other.Application.Runtime = "different"
			case "shared":
				a.Rows[1].Owners = []string{"pid", other.ID}
			default:
				for i := range a.Rows {
					app := identity.Application{Name: "Test", Kind: "wine", Executable: "/opt/tests/first.exe", Prefix: "/p1", Revision: "v1"}
					if i == 1 && change == "prefix" {
						app.Prefix = "/p2"
					}
					if i == 1 && change == "program" {
						app.Executable = "/opt/tests/second.exe"
					}
					app.Key = identity.ApplicationKey(1000, app)
					r := &a.Rows[i]
					r.RuntimeApplication = &identity.RuntimeApplication{UID: 1000, Application: app, Evidence: identity.TableEvidence{
						Generation: "G", Prefix: app.Prefix, UID: 1000, BrokerPID: 4200 + i, BrokerStart: "10", SocketCookie: r.Socket.Cookie,
						Owners: []identity.WindowsOwner{{PID: 95, Created: 900}}}}
				}
			}
			a.Processes[other.ID] = other
			var meter meter
			rows := meter.apps(&a)
			if change == "same wine" {
				if len(rows) != 1 || len(rows[0].protocols) != 2 || !slices.Equal(rows[0].pids, []string{"95"}) {
					t.Fatalf("expected one verified Wine application: %+v", rows)
				}
			} else if len(rows) != 2 || rows[0].id == rows[1].id || rows[0].expandable() || rows[1].expandable() {
				t.Fatalf("merged distinct evidence: %+v", rows)
			}
		})
	}
}

func TestProtocolBranchesSearchAndMouse(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	sync := m.sourceApps[1]
	extra := sync
	extra.proto = "UDP"
	m.sourceApps[1] = joinProtocols(sync, extra)
	m.filterApps()
	click := func(id string) {
		t.Helper()
		s, _ := m.render(140, 38, now)
		for _, h := range s.hits {
			if h.kind == "branch" && h.id == id {
				m.mouse(s, fmt.Sprintf("0;%d;%d", h.x+1, h.y+1), now)
				return
			}
		}
		t.Fatal("missing fold marker", id)
	}
	click("web")
	if m.appExpanded(&m.apps[1]) || m.tree.appCount != 5 {
		t.Fatal("another app opened or child counted as app")
	}
	click("sync")
	click("web")
	if !m.appExpanded(&m.apps[1]) || m.appExpanded(&m.apps[0]) {
		t.Fatal("folds are not independent")
	}
	runEditKeys(t, &m, now, "/", "5", "0", "8", "0", "3", "enter")
	if m.tree.appCount != 1 || !slices.ContainsFunc(m.tree.rows, func(r *appRow) bool { return r.kind == protocolRow && r.proto == "UDP" }) ||
		slices.ContainsFunc(m.tree.rows, func(r *appRow) bool { return r.kind == protocolRow && r.proto == "TCP" }) {
		t.Fatal("search must reveal just the matching transport")
	}
	runEditKeys(t, &m, now, "esc", " ")
	if !m.appExpanded(&m.apps[0]) || !m.appExpanded(&m.apps[1]) {
		t.Fatal("search lost previous expansion state")
	}
	runEditKeys(t, &m, now, "down", "down", "down")
	if m.currentRow().id != "sync" || m.currentRow().appNumber != 2 {
		t.Fatal("wrong ordinal after expanded rows")
	}
}

func TestCompactProtocolRowsStayTogether(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	for _, k := range []string{"enter", "down", "down", "up", "up"} {
		m.key(k, now, false)
		s, _ := m.render(minWidth, minHeight, now)
		screen := plain(s)
		for _, label := range []string{"Applications  1/5", "[-] Browser", "├─ TCP Active", "╰─ UDP Open"} {
			if !strings.Contains(screen, label) {
				t.Fatal("missing", label, screen)
			}
		}
	}
}

func TestProtocolRatesAndFiltering(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	runEditKeys(t, &m, now, " ", "a")
	for _, row := range m.tree.rows {
		if row.kind == protocolRow && row.state != "Active" {
			t.Fatal("idle transport appeared under active-only")
		}
	}
	m.search[activityTab] = "udp"
	m.filterApps()
	if len(m.apps) != 0 {
		t.Fatal("active TCP matched a query for idle UDP")
	}

	a, _ := protocolFixture(now)
	tcp, _ := accounting.ActivityEntry(a, a.Rows[0])
	udp, _ := accounting.ActivityEntry(a, a.Rows[1])
	traffic := meter{rates: map[string]rate{tcp.ID: {1024, 33, true}}}
	row := traffic.apps(&a)[0]
	if !row.partialRate() || !strings.HasSuffix(row.rateText(row.rate.down, 8), "+") || row.protocols[1].rate.known {
		t.Fatal("an unavailable rate was treated as measured")
	}
	// A recently closed UDP socket can contribute bytes, but cannot provide
	// a target or turn a listening TCP socket into an active connection.
	a.Rows = a.Rows[:1]
	a.Rows[0].Socket.State = 10
	traffic.rates = map[string]rate{udp.ID: {1000, 0, true}}
	traffic.previous = &accounting.Snapshot{Entries: []accounting.Entry{udp}}
	row = traffic.apps(&a)[0]
	if row.sockets != 1 || row.state != "Listening" || row.protocols[1].state != "Sampled" || row.target.RowID != "row" {
		t.Fatalf("incorrect sampled state or target: %+v", row)
	}
	if combinedUsage(&tcp, nil) != nil {
		t.Fatal("incomplete counters reported as totals")
	}
	tcp.Downloaded, udp.Downloaded = "18446744073709551615", "1"
	tcp.Uploaded, udp.Uploaded = "42", "1"
	if got := combinedUsage(&tcp, &udp); got.Downloaded != "" || got.Uploaded != "43" {
		t.Fatal("wrong overflow handling", got)
	}
}
