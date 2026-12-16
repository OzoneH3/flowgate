package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNetworkMirrorsPairedSamples(t *testing.T) {
	// At 60 columns the plot has 40 cells. A missing interval between
	// two observations must stay blank, even with an odd sample count.
	var m model
	m.meter.history = rateHistory{{rate: rate{4, 400, true}}, {}, {rate: rate{1, 100, true}}}
	s := newScreen(60, 5)
	s.graphs(60, 4, &m)
	for _, tc := range []struct {
		y    int
		last rune
		ink  color
	}{{2, 0x2880, cyan}, {3, 0x2808, lime}} {
		line := s.cells[tc.y*s.w:]
		if line[38].ch != ' ' || line[39].ch != 0x28b8 || line[40].ch != tc.last || line[40].fg != tc.ink || line[41].ch != '│' {
			t.Fatalf("bad paired dots at row %d\n%s", tc.y, plain(s))
		}
	}
	m.meter.history.add(rateSample{rate: rate{4, 400, true}})
	s.graphs(60, 4, &m)
	if s.cells[2*s.w+40].ch != 0x28f8 || s.cells[3*s.w+40].ch != 0x28b9 {
		t.Fatal("late sample did not shift the pair", plain(s))
	}
}

func TestSampleShareUsesMatchingCurrentRates(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	row := m.currentRow()
	row.rate = rate{1, 150, true}
	m.meter.history.add(rateSample{rate: rate{4, 200, true}})
	render := func() string {
		t.Helper()
		s, _ := m.render(140, 38, now)
		_, detail, ok := strings.Cut(plain(s), "Share of sampled traffic")
		if !ok {
			t.Fatal("missing share section")
		}
		return strings.Join(strings.Split(detail, "\n")[1:3], "\n")
	}
	if v := render(); !strings.Contains(v, "25%") || !strings.Contains(v, "75%") || !strings.Contains(v, "■") {
		t.Fatal(v)
	}
	for _, tc := range []struct {
		total   rate
		partial bool
	}{{rate{}, false}, {rate{0, 0, true}, false}, {rate{4, 200, true}, true}} {
		m.meter.history.add(rateSample{rate: tc.total})
		row.protocols[1].rate.known = !tc.partial
		if v := render(); strings.ContainsAny(v, "%■") {
			t.Fatal("fabricated a share for unknown, idle or partial traffic", v)
		}
	}
}

func TestDashboardBorderControls(t *testing.T) {
	now := time.Date(2026, 12, 15, 13, 23, 55, 0, time.UTC)
	var m model
	m.resetDemo(now)
	click := func(id string) {
		t.Helper()
		s, _ := m.render(140, 35, now)
		for _, h := range s.hits {
			if h.kind == "key" && h.id == id {
				m.mouse(s, fmt.Sprintf("0;%d;%d", h.x+2, h.y+1), now)
				if m.editor != nil || m.sending != nil || m.card != nil {
					t.Fatal("panel control opened an editor or decision", id)
				}
				return
			}
		}
		t.Fatalf("no visible shortcut for %q\n%s", id, plain(s))
	}
	click("s")
	click("a")
	click("v")
	if m.order != sortName || !m.active || !m.hidePane {
		t.Fatal("dashboard controls did not follow keyboard actions")
	}
	click("v")
	click("g")
	click("]")
	if !m.syncScale || m.links.current() == nil {
		t.Fatal("graph controls did not switch scale and source")
	}
	click("[")
	if m.links.current() != nil {
		t.Fatal("previous interface did not return to all interfaces")
	}
	click("t")
	click("/")
	if m.hidePane || m.theme != 1 || !m.searching {
		t.Fatal("restore, theme or filter failed")
	}
	m.key("esc", now, false)
	click("?")
	if !m.help {
		t.Fatal("missing keyboard help")
	}
	click("?")
	if m.help {
		t.Fatal("help button did not return to the dashboard")
	}
}

func TestNetworkScaleAndFullWidth(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	initial, _ := m.render(144, 36, now)
	if v := plain(initial); !strings.Contains(v, "2m 22s") || !strings.Contains(v, "g Auto") {
		t.Fatal(v)
	}
	selected := m.currentRow().id
	m.key("v", now, false)
	wide, _ := m.render(144, 36, now)
	if v := plain(wide); !strings.Contains(v, "3m 56s") || strings.Contains(v, "App details") || !strings.Contains(v, "v split") {
		t.Fatal(v)
	}
	m.key("v", now, false)
	if m.hidePane || m.currentRow().id != selected {
		t.Fatal("toggling width lost selection")
	}
	m.meter.history = rateHistory{{rate: rate{1024, 1, true}}}
	s := newScreen(60, 10)
	s.graphs(60, 9, &m)
	if s.cells[8*s.w+40].ch != 0x28b8 {
		t.Fatal("Auto did not independently scale the slower side")
	}
	m.key("g", now, false)
	s.graphs(60, 9, &m)
	if v := plain(s); !strings.Contains(v, "g Sync") || !strings.Contains(v, "Below graph resolution") ||
		strings.Count(v, "1 B/s") != 3 || s.cells[8*s.w+40].ch != ' ' || s.cells[2*s.w+40].ch != 0x28b8 {
		t.Fatal(v)
	}
	m.meter.history[0].rate = rate{1, 4, true}
	s.graphs(60, 4, &m)
	if s.cells[2*s.w+40].ch != 0x2880 || s.cells[3*s.w+40].ch != 0x28b8 {
		t.Fatal("Sync ignored the larger upload", plain(s))
	}
}

func TestCompactDashboardStatus(t *testing.T) {
	now := time.Date(2026, 12, 15, 13, 23, 55, 0, time.UTC)
	m := model{readOnly: true}
	m.resetDemo(now)
	s, _ := m.render(minWidth, minHeight, now)
	lines := strings.Split(plain(s), "\n")
	if !strings.Contains(lines[0], "OFFLINE DEMO · read-only") || !strings.Contains(lines[0], "PENDING 4") ||
		!strings.Contains(lines[minHeight-3], m.pending[0].Flow.Remote.String()) || !strings.Contains(lines[minHeight-3], "90s") {
		t.Fatal(plain(s))
	}
	if timeLeft(now, now) != "0s" || timeLeft(now.Add(time.Millisecond), now) != "1s" || timeLeft(now.Add(-time.Millisecond), now) != "0s" {
		t.Fatal("incorrect deadline rounding")
	}
	if strings.Contains(lines[0], "13:23:55") {
		t.Fatal("no room for clock at minimum width")
	}
	s, _ = m.render(140, 30, now)
	header := strings.SplitN(plain(s), "\n", 2)[0]
	if !strings.Contains(header, "13:23:55") {
		t.Fatal(header)
	}
	x := width(strings.SplitN(header, "PENDING", 2)[0])
	m.mouse(s, fmt.Sprintf("0;%d;1", x+1), now)
	if m.tab != activityTab || m.sending != nil || m.card == nil || m.card.ID != m.pending[0].ID || m.choice != 0 {
		t.Fatal("pending heading did not open the earliest request")
	}
}

func TestNetworkStatsFollowVisibleSamples(t *testing.T) {
	var m model
	for range historyLimit + 1 {
		m.meter.history.add(rateSample{rate: rate{1 << 30, 1 << 30, true}})
	}
	// The narrower viewport must exclude the older spikes. Only two
	// observations are usable, including one measured zero.
	for range 78 {
		m.meter.history.add(rateSample{rate: rate{}})
	}
	m.meter.history.add(rateSample{rate: rate{0, 0, true}})
	m.meter.history.add(rateSample{rate: rate{12, 200, true}})
	if len(m.meter.history) != historyLimit {
		t.Fatal("unbounded sample history", len(m.meter.history))
	}
	s := newScreen(60, 10)
	s.graphs(60, 9, &m)
	lines := strings.Split(plain(s), "\n")
	for y, want := range map[int]string{1: "2 samples", 2: "12 B/s", 3: "12 B/s", 4: "6 B/s", 6: "100 B/s", 7: "200 B/s", 8: "200 B/s"} {
		if !strings.Contains(lines[y], want) {
			t.Fatalf("missing %s on row %d\n%s", want, y, plain(s))
		}
	}
	if s.cells[2*s.w+40].fg != cyan || s.cells[4*s.w+40].fg != downLow || s.cells[6*s.w+40].fg != upLow || s.cells[8*s.w+40].fg != lime {
		t.Fatal("missing independent peak gradients", plain(s))
	}
	m.meter.history.add(rateSample{rate: rate{}})
	s.graphs(60, 9, &m)
	lines = strings.Split(plain(s), "\n")
	if !strings.Contains(lines[2], "—") || !strings.Contains(lines[8], "—") || !strings.Contains(lines[3], "12 B/s") {
		t.Fatal("unknown sample reused a previous rate", plain(s))
	}
	for _, history := range []rateHistory{nil, {{}}} {
		s.graphs(60, 9, &model{meter: meter{history: history}})
		if v := plain(s); !strings.Contains(v, "Waiting for samples") || strings.Contains(v, "B/s") {
			t.Fatal("missing observations looked like measured traffic", v)
		}
	}
}

func TestNetworkWindowUsesObservationIntervals(t *testing.T) {
	var m meter
	start := time.Now()
	for _, seconds := range []int{0, 3, 5, 5, 10} {
		at := start.Add(time.Duration(seconds) * time.Second)
		m.sample(sample(at, "1000", "100"), at.Add(300*time.Millisecond))
	}
	if len(m.history) != 3 || m.history.window(1).span != "7s" || m.history.window(2).span != "10s" {
		t.Fatal("incorrect range for uneven and repeated observations", m.history)
	}
	m.history[1].start = m.history[1].start.Add(time.Second)
	if got := m.history.window(2).span; got != "3 samples" {
		t.Fatal("reported continuous time across a discontinuity", got)
	}
}
