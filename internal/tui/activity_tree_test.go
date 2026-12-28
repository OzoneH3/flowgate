package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

func TestActivityGroupsAndSelection(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	keys := func(pressed ...string) {
		t.Helper()
		if runEditKeys(t, &m, now, pressed...) != nil || m.editor != nil || m.card != nil {
			t.Fatal("group navigation submitted a change or opened an editor")
		}
	}
	screenText := func() string { s, _ := m.render(132, 34, now); return plain(s) }
	v := screenText()
	_, table, found := strings.Cut(v, "[-] Computer")
	if !found {
		t.Fatal(v)
	}
	last := -1
	for _, label := range []string{" · 5 apps", "Internet · 3 sockets", "Local Network · 2 sockets", "Browser  ", "[+] Unidentified", "1 socket", "[+] Kernel TCP lifecycle · 1 socket", "[+] Not running · 1 app"} {
		// The right pane also carries the selected application's name.
		next := strings.Index(table, label)
		if next <= last {
			t.Fatalf("missing or misplaced %q\n%s", label, v)
		}
		last = next
	}
	if strings.Contains(v, "Archive") || m.currentRow().name != "Browser" {
		t.Fatal(v)
	}
	keys("end", "right", "enter", "down", "right")
	if m.column != rowField || m.currentRow().name != "Archive" || !strings.Contains(screenText(), "Archive-outgoing") {
		t.Fatal(screenText())
	}
	keys("enter", "tab")
	m.tickDemo(now.Add(time.Second))
	if m.paneFocus || m.currentRow().name != "Archive" {
		t.Fatal(screenText())
	}
	keys("home", " ")
	if strings.Contains(screenText(), "Browser") || m.currentRow().kind != computerGroup {
		t.Fatal(screenText())
	}
	keys("down", "enter", "down", "enter")
	if !strings.Contains(screenText(), "127.0.0.1:51001") {
		t.Fatal(screenText())
	}
	keys("esc", "down", "enter", "down", "enter")
	if !strings.Contains(screenText(), "TIME_WAIT") {
		t.Fatal(screenText())
	}
	keys("esc", "home", "enter", "down", "enter")
	if !strings.Contains(screenText(), "203.0.113.11:443") {
		t.Fatal(screenText())
	}
	keys("esc", "a")
	if strings.Contains(screenText(), "Not running") || strings.Contains(screenText(), "Kernel TCP") || !strings.Contains(screenText(), "Browser") {
		t.Fatal(screenText())
	}
}

func TestGroupClicksAndSearch(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	click := func(id string) {
		t.Helper()
		s, _ := m.render(132, 34, now)
		i := slices.IndexFunc(s.hits, func(h target) bool { return h.kind == "branch" && h.id == id })
		if i < 0 {
			t.Fatal(plain(s))
		}
		h := s.hits[i]
		m.mouse(s, fmt.Sprintf("0;%d;%d", h.x+1, h.y+1), now)
	}
	click("group:inactive")
	if !m.expanded(inactiveGroup) || m.currentRow().kind != inactiveGroup {
		t.Fatal("inactive click")
	}
	click("group:inactive")
	click("group:computer")
	runEditKeys(t, &m, now, "/", "A", "r", "c", "h", "i", "v", "e", "enter")
	if m.currentRow().name != "Archive" || m.currentRow().kind != inactiveRow {
		t.Fatal("search did not reveal the saved entry")
	}
	m.key("esc", now, false)
	if m.expanded(computerGroup) || m.expanded(inactiveGroup) {
		t.Fatal("search modified expansion preferences")
	}
}

func TestInactiveUsesExactUserAndKeyAndRetainsScopes(t *testing.T) {
	now := time.Now()
	a, live := liveFixture(now, 1000)
	old := live
	old.ID = "earlier"
	old.Filter.Revision = "old"
	program := live
	program.ID = "stored"
	program.Filter.Application = "another"
	program.Filter.WineReportedPrefix = "/prefix-a"
	oldStored := program
	oldStored.ID = "old-stored"
	oldStored.Filter.Revision = "prev"
	oldStored.Action = "block"
	otherUser := program
	otherUser.ID = "other-user"
	otherUser.Filter.UID++
	otherPrefix := program
	otherPrefix.ID = "other-prefix"
	otherPrefix.Filter.Application = "different-key"
	otherPrefix.Filter.WineReportedPrefix = "/prefix-b"
	all := program
	all.ID = "all"
	all.Filter.Application = "all"
	all.Filter.AllPrograms = true
	var m model
	m.update(daemon.Response{Generation: "g", ServerTime: now, Activity: &a, Rules: []policy.Rule{live, old, program, oldStored, otherUser, otherPrefix, all}}, now)
	idle := m.inactiveApps("")
	if len(idle) != 3 {
		t.Fatalf("want two users and separate identities, got %d", len(idle))
	}
	original := m.activity
	complete := *original
	complete.Complete = true
	m.activity = &complete
	if m.inactiveLabel() != "Not running" {
		t.Fatal("complete inventory lost the inactive group label")
	}
	for _, issue := range []string{"Activity truncated at 3 MiB snapshot budget", "socket diagnostic capacity exceeded", "Process row limit reached", "interrupted dump"} {
		partial := *original
		partial.Complete = false
		partial.Issues = []string{issue}
		m.activity = &partial
		if m.inactiveLabel() != "Not observed" || len(m.inactiveApps("not observed")) != len(idle) {
			t.Fatalf("inferred inactive applications despite %q", issue)
		}
	}
	m.activity = original
	for _, a := range idle {
		if a.app.Key != "" || a.target.RowID != "" || a.sockets != 0 || a.kind != inactiveRow {
			t.Fatal("a stored rule became a live target")
		}
	}
	rows := m.inactiveApps("/prefix-a")
	if len(rows) != 2 {
		t.Fatal("prefix search", len(rows))
	}
	var same *appRow
	for _, a := range rows {
		if a.uid == 1000 {
			same = a
		}
	}
	if same == nil || len(same.saved.out.Rules) != 2 || same.saved.out.ApplicationRule != nil {
		t.Fatal("distinct saved revisions shown as an effective app rule")
	}
	m.search[activityTab] = "stored"
	m.filterApps()
	m.selected = same.id
	m.key("tab", now, false)
	a.Processes["seen"] = identity.ActivityProcess{UID: 1000, Application: identity.Application{Key: "another", Revision: "new"}}
	m.filterApps()
	if m.selected != "" || m.paneFocus || len(m.inactiveApps("")) != 2 {
		t.Fatal("stored selection transferred to another user or process")
	}
}

func TestZoneAndKernelGroupEvidence(t *testing.T) {
	var m model
	m.resetDemo(time.Now())
	a := m.activity
	_, internet, local, closing := m.overviews()
	if !internet.rate.known || internet.sockets != 3 || local.rate.known || local.sockets != 2 || closing.sockets != 1 {
		t.Fatal("incorrect zone or lifecycle count")
	}
	a.Rows[2].NetworkScope.State = "unavailable"
	a.Rows[3].Traffic.Partial = true
	_, internet, _, _ = m.overviews()
	if internet.sockets != 2 || internet.rate.known {
		t.Fatal("stale zone or incomplete sample shown as measured")
	}
	r := a.Rows[1]
	for _, change := range []func(*identity.ActivityRow){
		func(r *identity.ActivityRow) { r.Socket.Protocol = "udp" },
		func(r *identity.ActivityRow) { r.Socket.State = 2 },
		func(r *identity.ActivityRow) { r.Socket.Inode = 42 },
		func(r *identity.ActivityRow) { r.Owners = []string{"visible"} },
		func(r *identity.ActivityRow) { r.OwnershipCategory = "unknown" },
		func(r *identity.ActivityRow) { r.DisplayApplication = &identity.Application{} },
		func(r *identity.ActivityRow) { r.RuntimeApplication = &identity.RuntimeApplication{} },
	} {
		c := r
		change(&c)
		if kernelLifecycle(c) {
			t.Fatal("ambiguous record labeled kernel lifecycle")
		}
	}
	r.Socket.State = 2
	rows := m.meter.apps(&identity.ActivitySnapshot{Rows: []identity.ActivityRow{r}})
	if len(rows) != 1 || rows[0].app.Key != "" {
		t.Fatal("unidentified handshake lost or attributed")
	}
}
