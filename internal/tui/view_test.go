package tui

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFullIPv6TupleAndScope(t *testing.T) {
	now := time.Now()
	r := requests(now)
	e := &r.Events[0]
	e.Flow.Local = netip.MustParseAddrPort("[2001:db8:1:2:3:4:5:6]:61926")
	e.Flow.Remote = netip.MustParseAddrPort("[2001:db8:2:3:4:5:6:7]:65021")
	e.ScopePreviews["once"] = "Allow Once permits later datagrams on this UDP tuple for 30 seconds. Already queued datagrams will be discarded."
	var m model
	m.update(r, now)
	m.openCard(0)
	s, ok := m.render(65, 20, now)
	if !strings.Contains(plain(s), e.Flow.Remote.String()) || !strings.Contains(plain(s), e.Flow.Local.String()) {
		t.Fatal(plain(s))
	}
	if !ok {
		m.key("pgdn", now, false)
		s, ok = m.render(65, 20, now)
	}
	if !ok || !strings.Contains(plain(s), "discarded.") {
		t.Fatal(plain(s))
	}
}

func plain(s *screen) string {
	var b strings.Builder
	for i, c := range s.cells {
		b.WriteRune(c.ch)
		if (i+1)%s.w == 0 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func TestReviewLayoutAndSizeGuard(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	for _, wh := range [][2]int{{0, 0}, {26, 6}, {59, 18}, {62, 14}, {60, 15}, {65, 17}, {80, 24}, {99, 32}, {200, 40}, {65535, 65535}} {
		w, h := wh[0], wh[1]
		m.closeCard()
		s, can := m.render(w, h, now)
		if can || len(s.cells) > 240*100 {
			t.Fatal("invalid dashboard size")
		}
		m.openCard(0)
		m.choice = 1
		s, can = m.render(w, h, now)
		txt := plain(s)
		if w < minWidth || h < minHeight {
			if can || strings.Contains(txt, "[Allow]") {
				t.Fatal("unsafe small display")
			}
			continue
		}
		for i := 0; !can && i < 4; i++ {
			if !strings.Contains(plain(s), "PgDn") || m.key("enter", now, can) != nil {
				t.Fatal("incomplete scope must be paged before submission", plain(s))
			}
			m.key("pgdn", now, false)
			s, can = m.render(w, h, now)
			txt += plain(s)
		}
		if !can {
			t.Fatalf("could not read complete scope at %dx%d:\n%s", w, h, txt)
		}
		for _, key := range []string{"OFFLINE DEMO", "OUTGOING", "UDP", "Atlas", "/demo/prefix-A", "192.0.2.10:52318", "203.0.113.7:4040", "[Allow]", "Block", "Future only"} {
			if !strings.Contains(txt, key) {
				t.Fatalf("missing %q at %dx%d:\n%s", key, w, h, txt)
			}
		}
		if s.draw(s, true) != "" {
			t.Fatal("redrew unchanged frame")
		}
	}
	m.card.Attribution.Application.Prefix = strings.Repeat("x", 1300)
	s, can := m.render(80, 24, now)
	if can || !strings.Contains(plain(s), "PgDn") || m.key("enter", now, can) != nil {
		t.Fatal("allowed a clipped scope")
	}
}

func TestTerminalSafety(t *testing.T) {
	var m model
	m.resetDemo(time.Now())
	m.apps[0].name = "bad\033]0;owned\a\r\n\u202e"
	m.note = "\033[2J\u009b\u202eother"
	s, _ := m.render(80, 24, time.Now())
	txt := plain(s)
	if strings.ContainsAny(txt, "\x1b\a\r\u009b\u202e") || strings.Count(txt, "\n") != 24 {
		t.Fatalf("control in dashboard: %q", txt)
	}
	if strings.Contains(s.draw(nil, false), "38;2;") {
		t.Fatal("color in no-color mode")
	}
}

func TestSplitArrowsPasteAndEscape(t *testing.T) {
	var k keyboard
	now := time.Now()
	var keys []string
	for _, chunk := range []string{"p\x1b", "[", "C", "\x1b[20", "0~q\n", "\x1b[C\rp", "\x1b[201~", "\x1bOD", "\t", "\x1b"} {
		keys = append(keys, k.feed([]byte(chunk), now)...)
	}
	keys = append(keys, k.feed(nil, now.Add(time.Second))...)
	if !slices.Equal(keys, []string{"p", "right", "left", "tab", "esc"}) {
		t.Fatal(keys)
	}
}

func TestIncomingReviewAndInspect(t *testing.T) {
	var m model
	now := time.Now()
	m.resetDemo(now)
	m.key("enter", now, false)
	m.key("down", now, false)
	m.key("enter", now, false)
	s, _ := m.render(80, 24, now)
	if !m.details || !strings.Contains(plain(s), "203.0.113.11:443") || strings.Contains(plain(s), "198.51.100.9:443") {
		t.Fatal(plain(s))
	}
	m.key("p", now, false)
	m.key("right", now, false)
	m.key("tab", now, false)
	s, can := m.render(80, 24, now)
	if !can || !strings.Contains(plain(s), "INCOMING TCP") || !strings.Contains(plain(s), "[Later]") {
		t.Fatal(plain(s))
	}
}
