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
				for i := 2; i < h-4; i++ {
					if s.cells[i*w+x].ch != '│' || s.cells[i*w+w-1].ch != '│' {
						t.Fatalf("panel border overwritten at %dx%d on row %d\n%s", w, h, i, v)
					}
				}
			}
			lines := strings.Split(v, "\n")
			header := max(4, min(9, h/4)) + 2
			line := func(i int) string {
				return strings.Join(strings.Fields(string([]rune(lines[header+i])[:x])), " ")
			}
			if !strings.Contains(line(0), " P UL DL IR OR DOWN/s UP/s") ||
				!strings.Contains(line(1), " H 8M 75M Bl") || !strings.Contains(line(2), " L 2.5M Zone ") ||
				!(strings.Contains(line(2), "Scoped") || strings.Contains(line(2), "Scp")) {
				t.Fatalf("traffic status layout %dx%d\n%s", w, h, v)
			}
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
	if v := page(120); !strings.Contains(v, "remote port 443") || !strings.Contains(v, "198.51.100.6:443") || m.apps[m.appIndex()].name != "Sync" || m.paneScroll == 0 {
		t.Fatal(v)
	}
	key("pgup")
	if m.paneScroll != 0 {
		t.Fatal("page up missed start")
	}
	key("esc")
	key("left")
	if strings.Contains(page(120), "App details") {
		t.Fatal("left did not hide pane")
	}
	key("right")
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
