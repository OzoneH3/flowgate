package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"flowgate/internal/identity"
)

func TestResponsiveRuleColumns(t *testing.T) {
	var m model
	now := time.Now()
	m.resetDemo(now)
	for w := minWidth; w <= 240; w++ {
		for _, h := range []int{minHeight, 24, 40} {
			s, allowed := m.render(w, h, now)
			v := plain(s)
			if allowed || strings.Contains(v, "App details") != (w >= splitWidth) {
				t.Fatalf("incorrect split at %dx%d", w, h)
			}
			x := w
			if w >= splitWidth {
				x = w - min(60, max(30, w/3))
				for i := 3; i < h-4; i++ {
					if s.cells[i*w+x].ch != '│' || s.cells[i*w+w-1].ch != '│' {
						t.Fatalf("panel border overwritten at %dx%d on row %d\n%s", w, h, i, v)
					}
				}
			}
			lines := strings.Split(v, "\n")
			header := max(4, min(9, h/4)) + 3
			line := func(i int) string {
				return strings.Join(strings.Fields(string([]rune(lines[header+i])[:x])), " ")
			}
			first := slices.IndexFunc(s.hits, func(h target) bool { return h.kind == "app" && h.id == "web" })
			if first < 0 {
				t.Fatal("selected application scrolled off screen", v)
			}
			browser := s.hits[first].y - header
			if !strings.Contains(line(0), " P UL DL IR OR DOWN/s UP/s") ||
				!strings.Contains(line(browser), " H 8M 75M Bl") || !strings.Contains(line(browser+1), " L 2.5M Zone ") ||
				!(strings.Contains(line(browser+1), "Scoped") || strings.Contains(line(browser+1), "Scp")) {
				t.Fatalf("traffic status layout %dx%d\n%s", w, h, v)
			}
		}
	}
}

func TestActivityPaneFocusBorders(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	check := func(apps, details color) *screen {
		t.Helper()
		s, _ := m.render(120, 24, now)
		left, right := s.cells[15*s.w], s.cells[16*s.w-1]
		if left.ch != '│' || right.ch != '│' || left.fg != apps || right.fg != details {
			t.Fatalf("Applications / App details borders %v / %v, want colors %d / %d", left, right, apps, details)
		}
		return s
	}
	check(cyan, border)
	m.key("tab", now, false)
	s := check(border, cyan)
	m.mouse(s, "0;5;11", now)
	s = check(cyan, border)
	m.mouse(s, "0;100;5", now)
	check(border, cyan)
	m.key("esc", now, false)
	check(cyan, border)
}

func TestInspectorKeepsRulesTogetherAndShowsSocketFacts(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	s, _ := m.render(144, 38, now)
	var detail strings.Builder
	for _, line := range strings.Split(plain(s), "\n") {
		if width(line) == s.w {
			detail.WriteString(string([]rune(line)[96:]) + "\n")
		}
	}
	v := detail.String()
	for _, label := range []string{"Saved rules", "Incoming", "Outgoing", "Block", "Allow", "Sockets · 2", "Established · outgoing · Internet", "Connected · Internet"} {
		if strings.Count(v, label) != 1 {
			t.Fatalf("expected one %q in inspector\n%s", label, v)
		}
	}
	if strings.Contains(v, "Rule scopes") || strings.Count(v, "follows updates") != 2 {
		t.Fatal(v)
	}
	r := m.activity.Rows[2]
	r.Initiation.State = "ambiguous"
	r.NetworkScope.State = "unknown"
	if got := socketSummary(r); strings.Contains(got, "outgoing") || strings.Contains(got, "Internet") {
		t.Fatal("inferred ambiguous socket details", got)
	}
	r.Initiation.State = "known"
	r.Socket.Protocol = "udp"
	if got := socketSummary(r); strings.Contains(got, "outgoing") {
		t.Fatal("TCP direction shown on UDP", got)
	}
}

func TestActivityArrowsStayInColumns(t *testing.T) {
	now := time.Now()
	for _, w := range []int{60, 120} {
		var m model
		m.resetDemo(now)
		for _, hidden := range []bool{false, true} {
			m.hidePane = hidden
			check := func(key string, want field) {
				t.Helper()
				m.key(key, now, false)
				s, _ := m.render(w, 24, now)
				if m.column != want || m.paneFocus || m.hidePane != hidden {
					t.Fatalf("width %d hidden %t after %s wanted %s in Applications\n%s", w, hidden, key, fieldNames[want], plain(s))
				}
			}
			check("left", rowField)
			check("right", priorityField)
			for col := uploadField; col <= outgoingField; col++ {
				check("right", col)
			}
			check("right", outgoingField)
			for col := incomingField; col >= rowField; col-- {
				check("left", col)
			}
			check("h", rowField)
			check("l", priorityField)
			check("esc", rowField)
		}
	}
}

func TestTabReturnsToSelectedCell(t *testing.T) {
	now := time.Now()
	for _, w := range []int{60, 120} {
		var m model
		m.resetDemo(now)
		m.key("down", now, false)
		for col := priorityField; col <= outgoingField; col++ {
			m.key("right", now, false)
			m.key("tab", now, false)
			s, _ := m.render(w, 24, now)
			if !m.paneFocus || !strings.Contains(plain(s), "App details") {
				t.Fatal(plain(s))
			}
			slices.Reverse(m.apps)
			m.key("pgdn", now, false)
			m.key("home", now, false)
			m.key("tab", now, false)
			s, _ = m.render(w, 24, now)
			if m.paneFocus || m.column != col || m.selected != "sync" || !strings.Contains(plain(s), "Enter edit "+fieldNames[col]) {
				t.Fatalf("lost Sync / %s after Tab at width %d\n%s", fieldNames[col], w, plain(s))
			}
		}
		m.key("tab", now, false)
		m.key("enter", now, false)
		if m.editor != nil || !m.details {
			t.Fatal("Enter in details should open sockets, never the saved column editor")
		}
	}
}

func TestInspectorNavigation(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	key := func(k string) {
		t.Helper()
		if m.key(k, now, true) != nil {
			t.Fatalf("inspecting submitted a decision on %q", k)
		}
	}
	page := func(w int) string {
		t.Helper()
		s, allowed := m.render(w, 22, now)
		if allowed {
			t.Fatal("dashboard accepted a decision")
		}
		return plain(s)
	}
	if v := page(120); !strings.Contains(v, "/opt/demo/Browser") || !strings.Contains(v, "4102, 4140") || !strings.Contains(v, "389 MiB") {
		t.Fatal(v)
	}
	key("down")
	if v := page(120); !strings.Contains(v, "/opt/demo/Sync") || strings.Contains(v, "/opt/demo/Browser") || !strings.Contains(v, "12 Mbit/s") {
		t.Fatal(v)
	}
	key("tab")
	slices.Reverse(m.apps)
	key("pgdn")
	if v := page(120); !strings.Contains(v, "remote port 443") || !strings.Contains(v, "198.51.100.6:443") || m.currentRow().name != "Sync" || m.paneScroll == 0 {
		t.Fatal(v)
	}
	key("pgup")
	if m.paneScroll != 0 {
		t.Fatal("page up missed start")
	}
	key("esc")
	key("v")
	if strings.Contains(page(120), "App details") {
		t.Fatal("v did not hide pane")
	}
	key("tab")
	if v := page(60); !strings.Contains(v, "App details") || strings.Contains(v, "Applications") || !strings.Contains(v, "/opt/demo/Sync") {
		t.Fatal(v)
	}
	key("esc")
	if strings.Contains(page(60), "App details") {
		t.Fatal("compact inspector didn't close")
	}
	key("i")
	key("down")
	key("esc")
	key("up")
	if v := page(124); m.paneScroll != 0 || !strings.Contains(v, "/opt/demo/Updater") {
		t.Fatal(v)
	}
	key("enter")
	if v := page(124); !strings.Contains(v, "No open sockets") {
		t.Fatal(v)
	}
	key("esc")
	if v := page(124); !strings.Contains(v, "/opt/demo/Updater") {
		t.Fatal(v)
	}
	if len(m.pending) != 2 || m.sending != nil {
		t.Fatal("inspection touched pending requests")
	}
}

func TestFastPathNeedsFreshEvidence(t *testing.T) {
	now := time.Now()
	obs := func(state string) *identity.FastPathPresentation {
		return &identity.FastPathPresentation{State: state, SampledAt: now}
	}
	stale, future := obs("in_use"), obs("in_use")
	stale.SampledAt = now.Add(-4 * time.Second)
	future.SampledAt = now.Add(2 * time.Second)
	for _, tc := range []struct {
		want  string
		marks []*identity.FastPathPresentation
	}{
		{"Unknown", nil},
		{"Unknown", []*identity.FastPathPresentation{nil, stale, future}},
		{"Unknown", []*identity.FastPathPresentation{obs("inactive"), stale}},
		{"Unsupported", []*identity.FastPathPresentation{obs("unsupported")}},
		{"Normal path", []*identity.FastPathPresentation{obs("inactive")}},
		{"Grant idle", []*identity.FastPathPresentation{stale, obs("authorized")}},
		{"In use", []*identity.FastPathPresentation{nil, obs("authorized"), obs("in_use")}},
	} {
		row := appRow{proto: "UDP", state: "Allowed", fast: tc.marks}
		if got, _ := row.fastPath(now); got != tc.want {
			t.Fatalf("%s, wanted %s", got, tc.want)
		}
	}
}

func TestInspectorEscapesActivityText(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	row := &m.apps[0]
	row.name = "App\x1b[2J"
	row.app.Executable = "/opt/test\r\nprogram"
	row.app.Prefix = "/prefix\u202eX"
	row.endpoints = []string{"peer\x07name"}
	s, _ := m.render(124, 44, now)
	v := plain(s)
	if strings.ContainsAny(v, "\x1b\r\u202e\x07") {
		t.Fatal("terminal control or bidi override reached app details")
	}
	for _, want := range []string{"App?[2J", "/opt/test??program", "/prefix?X", "peer?name"} {
		if !strings.Contains(v, want) {
			t.Fatalf("missing sanitized %q in\n%s", want, v)
		}
	}
}
