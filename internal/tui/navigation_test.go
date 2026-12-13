package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
	"flowgate/internal/decisionlog"
)

func TestTabsSearchFilterAndSelection(t *testing.T) {
	var m model
	now := time.Now()
	m.resetDemo(now)
	keys := func(k ...string) {
		t.Helper()
		if got := runEditKeys(t, &m, now, k...); got != nil {
			t.Fatalf("unexpected submission %s", got.request.Operation)
		}
	}
	keys("down", "s")
	if m.order != sortName || m.apps[0].name != "Atlas" || m.apps[m.appIndex()].name != "Sync" {
		t.Fatal("sort lost selection")
	}
	keys("S", "a")
	if !m.reverse || len(m.apps) != 2 || m.apps[0].name != "Sync" {
		t.Fatal("reverse/active filter")
	}
	keys("/", "B", "r", "o", "w", "s", "e", "r", "enter")
	if len(m.apps) != 1 || m.apps[0].name != "Browser" || m.searching {
		t.Fatal("hidden shortcut in search")
	}
	keys("/", "clear", "j", "k", "l", "q", "/", "3", "p", "?", "t")
	if got := m.search[activityTab]; got != "jklq/3p?t" || m.tab != activityTab || m.theme != 0 || m.card != nil {
		t.Fatal(got)
	}
	keys("esc")
	if m.search[0] != "Browser" || len(m.apps) != 1 {
		t.Fatal("cancel")
	}
	keys("esc", "a", "/", "4", "4", "3", "enter")
	if len(m.apps) != 2 {
		t.Fatal("endpoint search", len(m.apps))
	}
	keys("2", "/", "S", "Y", "N", "C", "enter")
	if p := m.buildPage(now); len(p.items) != 1 || p.items[0].id != "Sync-outgoing" {
		t.Fatal("rule search")
	}
	keys("3", "down", "enter")
	if m.card == nil || m.card.ID != "42" || m.choice != 0 {
		t.Fatal("wrong request")
	}
	keys("esc", "4")
	if m.tab != logTab || len(m.buildPage(now).items) != 2 {
		t.Fatal("log")
	}
	keys("5", "right", "u")
	if m.window != 1 || !m.udp {
		t.Fatal("range")
	}
	keys("6", "right", "down", "enter", "1")
	if m.theme != 1 || !m.active || m.search[activityTab] != "443" {
		t.Fatal("settings lost")
	}
}

func TestMouseHitsUsePaintedIDsAndNoSubmission(t *testing.T) {
	var m model
	now := time.Now()
	m.resetDemo(now)
	s, _ := m.render(129, 31, now)
	click := func(kind string, value int, id string) {
		t.Helper()
		i := slices.IndexFunc(s.hits, func(h target) bool { return h.kind == kind && h.value == value && h.id == id })
		if i < 0 {
			t.Fatal(kind, value, id)
		}
		h := s.hits[i]
		m.mouse(s, fmt.Sprintf("0;%d;%d", h.x+1, h.y+1), now)
	}
	slices.Reverse(m.apps)
	click("app", int(downloadField), "sync")
	if m.selected != "sync" || m.column != downloadField || m.editor != nil {
		t.Fatal("click followed position")
	}
	click("sort", int(sortUp), "")
	if m.order != sortUp {
		t.Fatal(m.order)
	}
	click("tab", int(rulesTab), "")
	s, _ = m.render(130, 26, now)
	click("list", int(rulesTab), "Updater-outgoing")
	if m.cursor[rulesTab] != "Updater-outgoing" || m.editor != nil {
		t.Fatal("row click")
	}
	m.mouse(s, "64;10;12", now)
	if m.cursor[rulesTab] == "Updater-outgoing" {
		t.Fatal("wheel ignored")
	}
	m.noMouse = true
	click("tab", int(pendingTab), "")
	if m.tab != rulesTab {
		t.Fatal("no-mouse ignored")
	}
	m.noMouse = false
	click("tab", int(pendingTab), "")
	m.openCard(0)
	m.choice = 1
	click("tab", int(settingsTab), "")
	if m.sending != nil || m.card == nil || m.tab != pendingTab {
		t.Fatal("clicked through a permission")
	}
	var k keyboard
	var out []string
	for _, part := range []string{"\x1b[<0;1", "2;7M\x1b[<0;12;7m", "\x1b[200~y\x1b[<0;5;4M\r\x1b[201~", "\xc3", "\xa4"} {
		out = append(out, k.feed([]byte(part), now)...)
	}
	if !slices.Equal(out, []string{"mouse:0;12;7", "ä"}) {
		t.Fatal(out)
	}
}

func TestPageLayoutsAndThemes(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	for w := 60; w <= 165; w++ {
		for _, h := range []int{15, 24, 49} {
			for tab := activityTab; tab < tabCount; tab++ {
				m.switchTo(tab)
				s, can := m.render(w, h, now)
				if can || len(s.cells) != w*h || len(s.hits) < int(tabCount) || !strings.Contains(plain(s), fmt.Sprintf("[%d ", tab+1)) {
					t.Fatal(w, h, tab)
				}
				for _, hit := range s.hits {
					if hit.x < 0 || hit.x+hit.w > w || hit.y < 0 || hit.y+hit.h > h {
						t.Fatal(w, h, hit)
					}
				}
				if tab != activityTab {
					for y := 3; y < h-3; y++ {
						if s.cells[y*w+w-1].ch != '│' {
							t.Fatal(w, h, tab, y)
						}
					}
				}
			}
		}
	}
	m.switchTo(activityTab)
	a, _ := m.render(100, 27, now)
	for i := 1; i < len(themes); i++ {
		m.key("t", now, false)
		b, _ := m.render(100, 27, now)
		if b.theme != i || !strings.Contains(b.draw(a, true), themes[i].colors[bg]) {
			t.Fatal("palette did not repaint", i)
		}
		a = b
	}
	m.noColor = true
	m.key("t", now, false)
	if m.theme != len(themes)-1 {
		t.Fatal("disabled color override")
	}
}

func TestLogPageOverPrivateSocket(t *testing.T) {
	e := daemon.New(time.Minute)
	e.Mode = "isolated-lab"
	db := filepath.Join(t.TempDir(), "log.sqlite")
	l, err := decisionlog.Open(db, e.Generation, e.Mode, true)
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid())
	for i := 0; i <= decisionlog.DefaultPage; i++ {
		l.Record(decisionlog.Record{ID: decisionlog.NewRecordID(), Time: time.Now(), Kind: decisionlog.KindFinal, Mode: e.Mode, Generation: e.Generation,
			PrincipalUID: &uid, Application: &decisionlog.Application{Name: "Demo", Key: fmt.Sprintf("%064x", uid)},
			Flow:     &decisionlog.Flow{Protocol: "udp", Direction: "outgoing"},
			Decision: &decisionlog.Decision{Action: "allow", Source: "rule"},
			Verdict:  &decisionlog.Verdict{State: "drop_submitted"}, Delivery: "not_observed"})
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	e.Decisions, err = decisionlog.Open(db, e.Generation, e.Mode, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Decisions.Close() })
	c := newClient(testSocket(t, e))
	now := time.Now()
	list, err := c.call(daemon.Request{Operation: "list", Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	var m model
	m.update(list, now)
	m.switchTo(logTab)
	read := func() {
		t.Helper()
		c.syncPage(&m, now)
		c.syncPage(&m, now)
		select {
		case v := <-c.results:
			c.apply(&m, v, now)
			if v.err != nil || m.log == nil || c.readingPage {
				t.Fatal(v.err, m.pageErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no page")
		}
	}
	read()
	p := m.buildPage(now)
	if len(p.items) != decisionlog.DefaultPage || !m.log.HasMore || p.items[0].value != "allow / drop" || p.items[0].ink != red {
		t.Fatal("first page", len(p.items))
	}
	m.key("right", now, false)
	read()
	if len(m.log.Records) != 1 || m.log.Records[0].Sequence != "1" {
		t.Fatal("cursor failed")
	}
	m.key("left", now, false)
	read()
	if m.log.Records[0].ID != p.items[0].id {
		t.Fatal("wrong page")
	}
}

func TestStatisticsRequestScopeAndStaleResults(t *testing.T) {
	var m model
	now := time.Now()
	m.update(daemon.Response{Generation: "g", Capabilities: []string{accounting.HistoryCapability}}, now)
	m.switchTo(statsTab)
	m.key("right", now, false)
	q := m.pageRequest()
	if q.HistoryQuery == nil || q.HistoryQuery.Source != accounting.TCP || q.HistoryQuery.Range != "1h" || q.Operation != "usage-history" {
		t.Fatal(q)
	}
	v := result{query: q, started: now, reply: daemon.Response{Version: 1, Generation: "g", UsageHistory: &accounting.HistorySnapshot{Version: 1, Source: accounting.TCP, State: "recording", Partial: true, Entries: sample(now, "1024", "400").Entries}}}
	m.key("u", now, false)
	m.acceptPage(v)
	if m.history != nil {
		t.Fatal("wrong protocol")
	}
	m.key("u", now, false)
	m.acceptPage(v)
	if p := m.buildPage(now); len(p.items) != 1 || !strings.Contains(p.status, "partial") {
		t.Fatal(p)
	}
	m.disconnect("test")
	m.acceptPage(v)
	if m.history != nil || m.log != nil || m.inventory != nil {
		t.Fatal("history crossed disconnect")
	}
}

func TestMouseDoubleClickOnlyOpensDraft(t *testing.T) {
	var m model
	now := time.Now()
	m.resetDemo(now)
	click := func(kind string, value int, id string) {
		t.Helper()
		s, _ := m.render(116, 28, now)
		for _, h := range s.hits {
			if h.kind == kind && h.value == value && h.id == id {
				m.mouse(s, fmt.Sprintf("0;%d;%d", h.x+1, h.y+1), now)
				return
			}
		}
		t.Fatal("missing hit area", kind, value)
	}
	click("app", int(priorityField), "web")
	now = now.Add(50 * time.Millisecond)
	click("app", int(priorityField), "web")
	click("choice", 0, "")
	if m.editor == nil || m.editor.stage != drafting || m.editor.next() != "low" || m.sending != nil {
		t.Fatal("mouse did not select the draft")
	}
	m.key("esc", now, false)
	m.key("3", now, false)
	click("list", int(pendingTab), "42")
	click("list", int(pendingTab), "42")
	if m.sending != nil || m.card == nil || m.card.ID != "42" || m.choice != 0 {
		t.Fatal("mouse confirmed a pending request")
	}
}

func TestReadOnlyAndOfflineDemo(t *testing.T) {
	now := time.Now()
	m := model{readOnly: true}
	m.resetDemo(now)
	for col := priorityField; col <= outgoingField; col++ {
		m.editApp(m.apps[0], col, now)
		if m.editor != nil {
			t.Fatal(col)
		}
	}
	m.editSaved(m.inventory[0].ID, now)
	if m.editor != nil {
		t.Fatal("read-only rule edit")
	}
	m.readOnly = false
	m.resetDemo(now)
	q := runEditKeys(t, &m, now, "right", "right", "enter", "3", "enter", "y")
	m.demoEdit(q.request, now)
	m.tickDemo(now.Add(20 * time.Second))
	if l, _ := m.limits.lookup(&m.apps[0], m.updated); l == nil || l.all.BitsPerSecond != 3_000_000 {
		t.Fatal("demo settings expired")
	}
}
