package tui

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

func liveFixture(now time.Time, uid uint32) (identity.ActivitySnapshot, policy.Rule) {
	app := identity.Application{Name: "Writer", Kind: "native", Executable: "/opt/writer", Revision: "v2"}
	app.Key = identity.ApplicationKey(uid, app)
	p := identity.ActivityProcess{ID: "pid", PID: 4200, Start: "10", UID: uid, Application: app, Executable: app.Executable, ExecutableRevision: "v2", BootID: "b", NetNS: "n"}
	s := identity.Socket{Protocol: "tcp", NetNS: "n", UID: uid, State: 1, Cookie: "abc", Local: netip.MustParseAddrPort("192.0.2.10:42001"), Remote: netip.MustParseAddrPort("198.51.100.10:80")}
	a := identity.ActivitySnapshot{Collected: now, Complete: true, Sequence: 1, Processes: map[string]identity.ActivityProcess{p.ID: p},
		Rows: []identity.ActivityRow{{ID: "row", OwnershipCategory: "visible-holder", Owners: []string{p.ID}, Socket: s, State: "Established"}}}
	r := policy.Rule{Schema: 2, ID: "base", Version: 1, Action: "allow", Filter: policy.Filter{
		Application: app.Key, Revision: "v2", UID: uid, Protocol: "*", Direction: "outgoing"}}
	return a, r
}

// The daemon's policy-view is what the desktop uses. Compare it to the
// projection built from the terminal's ordinary list, on the same socket.
func TestDesktopRuleParity(t *testing.T) {
	now := time.Now()
	a, allow := liveFixture(now, uint32(os.Getuid()))
	block := allow
	block.ID, block.Filter.Direction, block.Action = "deny", "incoming", "block"
	local := allow
	local.ID, local.Filter.RemotePort, local.Filter.Protocol, local.Action = "port", 443, "tcp", "ask"
	zone := allow
	zone.ID, zone.Schema, zone.Filter.NetworkZone, zone.Action = "local", 4, "local", "block"
	engine := daemon.New(30 * time.Second)
	engine.Mode = "isolated-lab"
	engine.Activity = func() identity.ActivitySnapshot { return a }
	if err := engine.SetRules([]policy.Rule{allow, block, local, zone}); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "tui-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "c")
	l, err := daemon.Serve(path, engine, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	list, err := daemon.Call(path, daemon.Request{Version: 1, Operation: "list"})
	if err != nil {
		t.Fatal(err)
	}
	view, err := daemon.Call(path, daemon.Request{Version: 1, Operation: "policy-view", Generation: list.Generation})
	if err != nil || view.PolicyView == nil || len(view.PolicyView.Applications) != 1 {
		t.Fatalf("policy lookup %v / %v", err, view.PolicyView)
	}
	var m model
	m.update(list, now)
	if len(m.apps) != 1 || m.apps[0].saved == nil {
		t.Fatalf("policy metadata missing: %+v", m.apps)
	}
	got := m.apps[0].saved
	want := view.PolicyView.Applications[0]
	for _, d := range [][2]daemon.DirectionPolicy{{got.in, want.Incoming}, {got.out, want.Outgoing}} {
		if !reflect.DeepEqual(d[0].ApplicationRule, d[1].ApplicationRule) || d[0].ScopedRules != d[1].ScopedRules || !reflect.DeepEqual(d[0].Rules, d[1].Rules) {
			t.Fatalf("inventory mismatch: %+v vs %+v", d[0], d[1])
		}
	}
	m.key("tab", now, false)
	s, _ := m.render(130, 46, now)
	for _, v := range []string{"IN RULE", "OUT RULE", "Block", "Allow+2", "Allow +2 scoped", "remote port 443", "local (legacy)", "/opt/writer", "4200", "198.51.100.10:80"} {
		if !strings.Contains(plain(s), v) {
			t.Fatalf("missing %s in\n%s", v, plain(s))
		}
	}
}

func TestRuleStatusFollowsSnapshots(t *testing.T) {
	now := time.Now()
	a, allow := liveFixture(now, 1000)
	r := daemon.Response{Generation: "g", ServerTime: now, SnapshotRevision: "1", Activity: &a}
	var m model
	check := func(want string, rules ...policy.Rule) {
		t.Helper()
		r.Rules = rules
		m.update(r, now)
		if got, _ := m.apps[0].saved.label(false, false); got != want {
			t.Fatalf("want %q got %q", want, got)
		}
	}
	check("Not set")
	check("Allow", allow)
	m.key("tab", now, false)
	older := allow
	older.Filter.Revision = "older"
	check("Not set", older)
	older.Executable = "/opt/writer"
	check("Allow", older)
	newer := older
	newer.ID = "replace"
	newer.Action = "block"
	newer.Created = now
	check("Block", newer, older)
	newer.Expires = now.Add(time.Second)
	r.ServerTime = newer.Expires
	check("Allow", newer, older)
	check("Expired", newer)
	off := allow
	off.Disabled = true
	check("Disabled", off)
	scoped := allow
	scoped.ID, scoped.Filter.Protocol = "tcp", "tcp"
	check("Not set +1 scoped", scoped)
	check("Allow +1 scoped", allow, scoped)
	for _, fn := range []func(*policy.Rule){
		func(p *policy.Rule) { p.Filter.UID++ }, func(p *policy.Rule) { p.Filter.Process.PID = 4200 },
		func(p *policy.Rule) { p.Filter.Direction = "incoming" }, func(p *policy.Rule) { p.Filter.AllPrograms = true },
		func(p *policy.Rule) { p.NetworkEndpoint = true }, func(p *policy.Rule) { p.Filter.Application = "another" },
	} {
		other := allow
		fn(&other)
		check("Not set", other)
	}
	if !m.paneFocus || m.selected != m.apps[0].id {
		t.Fatal("refresh lost selected app")
	}
	r.Mode = "host-monitor"
	check("Unavailable", allow)
	r.Mode = ""
	r.ServerTime = time.Time{}
	check("Unavailable", allow)
	r.ServerTime = now
	a.Rows[0].DisplayApplication = &identity.Application{Name: "Writer", Key: allow.Filter.Application}
	a.Rows[0].Owners = append(a.Rows[0].Owners, "second")
	check("Unavailable", allow)
	if m.paneFocus || len(m.apps[0].pids) != 0 || m.apps[0].app.Key != "" {
		t.Fatal("shared row retained application context")
	}
}

func TestWineInspectorIdentity(t *testing.T) {
	now := time.Now()
	a, rule := liveFixture(now, 1000)
	app := identity.Application{Name: "Test", Kind: "wine", Executable: "/opt/tests/first.exe", Prefix: "/p1", Revision: "v1"}
	app.Key = identity.ApplicationKey(1000, app)
	rule.Executable = app.Executable
	rule.Filter.Application, rule.Filter.Revision, rule.Filter.WineReportedPrefix = app.Key, app.Revision, app.Prefix
	rule.Filter.Protocol, rule.Filter.RemotePort = "tcp", 443
	row := &a.Rows[0]
	w := &identity.RuntimeApplication{UID: 1000, Application: app, Evidence: identity.TableEvidence{Generation: "G", Prefix: app.Prefix, UID: 1000, BrokerPID: 4200, BrokerStart: "10", SocketCookie: row.Socket.Cookie, Owners: []identity.WindowsOwner{{PID: 95, Created: 900}}}}
	row.RuntimeApplication = w
	var m model
	show := func(want string) {
		t.Helper()
		m.update(daemon.Response{Generation: "one", ServerTime: now, Rules: []policy.Rule{rule}, Activity: &a}, now)
		got, _ := m.apps[0].saved.label(false, true)
		if got != want {
			t.Fatalf("got %s for %v, want %s", got, w.Application, want)
		}
	}
	show("Scoped")
	s, _ := m.render(130, 40, now)
	if txt := plain(s); !strings.Contains(txt, "Windows PID") || !strings.Contains(txt, "95") || strings.Contains(txt, "4200 ") || !strings.Contains(txt, "/p1") {
		t.Fatal(txt)
	}
	for _, change := range []func(*identity.Application){
		func(v *identity.Application) { v.Prefix = "/p2" },
		func(v *identity.Application) { v.Executable = "/opt/tests/second.exe" },
	} {
		w.Application = app
		change(&w.Application)
		w.Application.Key = identity.ApplicationKey(1000, w.Application)
		w.Evidence.Prefix = w.Application.Prefix
		show("Not set")
	}
	w.Application = app
	w.Evidence.Prefix = app.Prefix
	w.DisplaySource = "last-verified-snapshot"
	show("?")
	w.DisplaySource = ""
	w.Evidence.SocketCookie = "different"
	show("?")
}

func TestRootScopeNeedsExplicitSharing(t *testing.T) {
	now := time.Now()
	activity, rule := liveFixture(now, 1000)
	app := activity.Processes["pid"].Application
	rule.Executable = app.Executable
	app.Key = identity.ApplicationKey(0, app)
	rule.RootApplication = app.Key
	row := appRow{uid: 0, app: app}
	for _, share := range []bool{false, true, false} {
		rule.ShareWithRoot = share
		savedRules(daemon.Response{Rules: []policy.Rule{rule}, ServerTime: now}).describe(&row)
		if got := row.saved.out.ApplicationRule; (got != nil) != share {
			t.Fatalf("shared %t, displayed %+v", share, got)
		} else if share && ruleScope(*got) != "TCP + UDP · all networks · follows updates" {
			t.Fatalf("incomplete scope %q", ruleScope(*got))
		}
	}
}
