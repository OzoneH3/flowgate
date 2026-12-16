package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
)

func TestOnceFooterFollowsSelectedEffect(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		protocol, key, mode, want string
	}{
		{"udp", "right", daemon.QueueFutureOnly, "Future sends only · 1m 13s · retry required"},
		{"udp", "left", daemon.QueueReprompt, "Block held packets only · may prompt again"},
		{"udp", "right", daemon.QueueRecheck, "Allow 1 UDP flow for 1m 13s"},
		{"udp", "left", daemon.QueueDiscard, "Block 1 UDP flow for 1m 13s"},
		{"tcp", "right", daemon.QueueRecheck, "Allow 1 TCP connection · 1m 13s to admit"},
		{"tcp", "left", daemon.QueueDiscard, "Block 1 TCP connection for 1m 13s"},
		{"udp", "right", daemon.QueueDiscard, "See request scope"},
		{"udp", "right", "unknown", "See request scope"},
		{"udp", "left", "", "See request scope"},
	} {
		for _, size := range [][2]int{{60, 15}, {80, 24}, {120, 30}, {144, 36}, {216, 46}} {
			var m model
			m.resetDemo(now)
			m.demo = false
			e := &m.pending[0]
			e.Flow.Protocol = tc.protocol
			if tc.mode == daemon.QueueReprompt {
				e.Flow.Direction = "incoming"
			}
			e.DecisionEffects.OnceWindowSeconds = 73
			e.ScopePreviews["once"] = "Example description: 818 seconds"
			switch {
			case tc.mode == "":
				e.DecisionEffects = nil
			case tc.key == "left":
				e.DecisionEffects.BlockOnce = tc.mode
			default:
				e.DecisionEffects.AllowOnce = tc.mode
			}
			m.openCard(0)
			m.key(tc.key, now, false)
			for pages := 0; ; pages++ {
				s, ready := m.render(size[0], size[1], now)
				lines := strings.Split(plain(s), "\n")
				note, hint := strings.TrimSpace(lines[s.h-2]), lines[s.h-1]
				if ready {
					if !strings.HasPrefix(note, tc.want+" · no saved rule") || !strings.Contains(hint, "Enter confirm") ||
						strings.Contains(note, "this request only") || (tc.key == "left" && strings.Contains(note, "delivery")) {
						t.Fatalf("%v %v got %q / %q", tc, size, note, hint)
					}
					break
				}
				if pages > 10 || !strings.Contains(note, "PgDn") || strings.Contains(hint, "Enter confirm") {
					t.Fatalf("%v %v unread scope: %q / %q", tc, size, note, hint)
				}
				m.key("pgdn", now, false)
			}
		}
	}
}

func TestPendingCountTargetsAndThemes(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	for theme := range themes {
		m.theme = theme
		for _, size := range [][2]int{{80, 24}, {120, 30}, {144, 36}, {216, 46}} {
			for _, tc := range []struct{ name, count, id string }{
				{"Atlas", "2", "41"}, {"Beacon", "1", "42"}, {"Unidentified", "1", "44"},
			} {
				m.selected = "sync"
				s, _ := m.render(size[0], size[1], now)
				if !strings.Contains(plain(s), "PENDING 4") || strings.Contains(s.draw(nil, false), "38;2") {
					t.Fatal("counter or monochrome mode")
				}
				label := "Pending (" + tc.count + ")"
				if size[0] == 80 {
					label = "!" + tc.count
				}
				for y, line := range strings.Split(plain(s), "\n") {
					head, _, ok := strings.Cut(line, label)
					if !ok || !strings.Contains(head, tc.name) {
						continue
					}
					x := width(head)
					for i := x; i < x+width(label); i++ {
						if s.cells[y*s.w+i].fg != amber || s.at(i, y).kind != "review" || s.at(i, y).id != tc.id {
							t.Fatalf("wrong color or click target %dx%d %s", size[0], size[1], line)
						}
					}
					m.mouse(s, fmt.Sprintf("0;%d;%d", x+1, y+1), now)
					break
				}
				if m.card == nil || m.card.ID != tc.id || m.choice != 0 || m.selected != "sync" {
					t.Fatalf("could not open %s at %v\n%s", tc.name, size, plain(s))
				}
				m.key("esc", now, false)
			}
		}
	}
}

func TestPendingCountIdentityAndActivity(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	// No sockets in the demo's Atlas row. Arbitrary activity counters
	// must not affect the pending count or group its two destinations twice.
	app := m.sourceApps[3]
	app.sockets = 711
	tcp, udp := app, app
	tcp.proto, udp.proto = "TCP", "UDP"
	group := joinProtocols(tcp, udp)
	m.sourceApps[3] = group
	m.filterApps()
	check := func(row *appRow, want int) {
		t.Helper()
		if _, n := m.pendingCount(row); n != want {
			t.Fatalf("%s %s got %d pending, want %d", row.name, row.proto, n, want)
		}
	}
	check(&group, 2)
	check(group.protocols[0], 0)
	check(group.protocols[1], 2)
	m.toggleGroup(&group)
	check(&group, 2)
	m.toggleGroup(m.tree.rows[0])
	check(m.tree.rows[0], 3)
	m.toggleGroup(m.tree.rows[0])
	for _, mutate := range []func(*appRow){
		func(r *appRow) { r.uid++ },
		func(r *appRow) { r.app.Prefix += "-B" },
		func(r *appRow) { r.app.Key = "other" },
		func(r *appRow) { r.app.Revision += "-new" },
		func(r *appRow) { r.app.Executable += "-other" },
	} {
		r := app
		mutate(&r)
		check(&r, 0)
	}
	unverified := m.pending[0]
	unverified.Attribution.Status = "multiple-candidates"
	if pendingMatches(&app, unverified) || !pendingMatches(&appRow{kind: unidentifiedGroup}, unverified) {
		t.Fatal("ambiguous request guessed from its candidate")
	}
	m.tickDemo(now.Add(46 * time.Second))
	check(&group, 1)
	m.tickDemo(now.Add(91 * time.Second))
	m.expire(now.Add(91 * time.Second))
	check(&group, 0)
	if len(m.pending) != 2 {
		t.Fatal("global pending count lost sync", len(m.pending))
	}
}

func TestPendingRowsWithoutActivity(t *testing.T) {
	now := time.Now()
	var demo, m model
	demo.resetDemo(now)
	update := func(events []daemon.Event) {
		m.update(daemon.Response{Version: 1, Generation: "test", Events: events}, now)
	}
	update(demo.pending)
	if len(m.apps) != 2 || m.apps[0].kind != pendingRow || m.apps[0].sockets != 0 || m.apps[0].target.RowID != "" {
		t.Fatal("missing or editable request-only row", len(m.apps))
	}
	s, _ := m.render(144, 36, now)
	if !strings.Contains(plain(s), "Unidentified") || !strings.Contains(plain(s), "Pending (2)") {
		t.Fatal(plain(s))
	}
	update(demo.pending[1:2])
	if len(m.apps) != 1 || m.apps[0].name != "Beacon" || len(m.pending) != 1 {
		t.Fatal("withdrawn requests still counted")
	}
	m.updated = now.Add(121 * time.Second)
	m.expire(m.updated)
	if len(m.tree.rows) != 0 || len(m.pending) != 0 {
		t.Fatal("expired request-only rows still displayed")
	}
}

func TestDecisionEffectsStructuredAndUnavailable(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	d := m.pending[0].DecisionEffects
	d.OnceWindowSeconds = 73
	d.OnceScope = "Only this flow and version."
	m.pending[0].ScopePreviews["once"] = "Legacy explanation for both actions"
	m.openCard(0)
	screen := func(want ...string) string {
		t.Helper()
		s, _ := m.render(216, 46, now)
		got := plain(s)
		for _, tag := range want {
			if !strings.Contains(got, tag) {
				t.Fatalf("missing %q\n%s", tag, got)
			}
		}
		return got
	}
	if got := screen("Decision effects", "Decision deadline", "1m 30s", "If allowed", "Permission duration", "1m 13s", "Future sends only", "Discarded", "Required", "[Later]", "Only this flow and version."); strings.Contains(got, "Legacy explanation") {
		t.Fatal("mixed legacy and structured explanations")
	}
	m.key("left", now, false)
	got := screen("[Block]", "Block duration", "1m 13s", "Discarded")
	if strings.Contains(got, "Future sends") || strings.Contains(got, "Required") {
		t.Fatal("allow effect leaked into block")
	}
	m.key("m", now, false)
	screen("Temporary rule", "1 hour", "Discarded")
	for range 7 {
		m.key("d", now, false)
	}
	screen("Persistent rule", "Persistent", "Discarded")
	m.key("left", now, false)
	screen("[Allow]", "Persistent rule", "May proceed")
	m.openCard(1)
	screen("Admission window", "1 connection")
	d.OnceWindowSeconds = 0
	d.AllowOnce = "unknown-future-mode"
	m.openCard(0)
	screen("Unavailable", "Legacy explanation for both actions")
	m.pending[0].DecisionEffects = nil
	m.pending[0].ScopePreviews["once"] = "Example text: 818 seconds. Discarded."
	m.openCard(0)
	got = screen("Example text:", "818 seconds", "No rule")
	if strings.Count(got, "Unavailable") < 2 || strings.Contains(got, "Required") {
		t.Fatal("invented a structured effect from legacy scope prose", got)
	}
	m.pending[0].DecisionEffects = d
	m.reconcileReview("Effects changed")
	if m.card != nil {
		t.Fatal("changed effect terms retained a selection")
	}
}

func TestRememberImpactRequiresNewConfirmation(t *testing.T) {
	now := time.Now()
	m, tx := demoReview(t, now)
	m.demoPreview(tx, now)
	check := func(n int, phrase string) {
		t.Helper()
		if p := m.review.preview; p == nil || p.MatchingPending != n {
			t.Fatal("bad preview", p, m.note)
		}
		s, _ := m.render(144, 36, now)
		if !strings.Contains(plain(s), phrase) || !strings.Contains(plain(s), "Includes this") || !strings.Contains(plain(s), "Decision effects") {
			t.Fatal(plain(s))
		}
	}
	check(1, "1 pending request matches")
	m.key("o", now, false)
	preview := func() *submission {
		t.Helper()
		s, ok := m.render(216, 46, now)
		q := m.key("enter", now, ok)
		if q == nil || !q.request.ReviewImpact || q.request.Operation != "decision-preview" || q.request.PreviewToken != "" || m.sending != nil {
			t.Fatal("expected a fresh preview only", m.note, plain(s))
		}
		return q
	}
	m.demoPreview(preview(), now)
	check(2, "2 pending requests match")
	slices.Reverse(m.pending)
	m.reconcileReview("reordered")
	check(2, "2 pending requests match")
	slices.Reverse(m.pending)
	// A replacement with the same count invalidates the first preview.
	m.pending[2].ID = "another"
	m.reconcileReview("changed")
	if m.choice != 0 || !m.review.remember || m.review.preview != nil || m.key("enter", now, true) != nil {
		t.Fatal("replaced request transferred the reviewed impact")
	}
	m.openCard(0)
	m.key("right", now, false)
	m.key("m", now, false)
	m.key("o", now, false)
	inFlight := preview()
	other := m.pending[2]
	m.pending = slices.Delete(m.pending, 2, 3)
	m.reconcileReview("answered")
	m.demoPreview(inFlight, now)
	if m.review.waiting != nil || m.review.preview != nil || m.choice != 0 {
		t.Fatal("late preview armed after the sibling was answered")
	}
	m.key("right", now, false)
	m.demoPreview(preview(), now)
	check(1, "1 pending request matches")
	other.Deadline = now.Add(500 * time.Millisecond)
	m.pending = append(m.pending, other)
	m.reconcileReview("arrived")
	if m.choice != 0 || m.review.preview != nil {
		t.Fatal("arrival did not disarm preview")
	}
	m.key("right", now, false)
	m.demoPreview(preview(), now)
	check(2, "2 pending requests match")
	m.expire(now.Add(time.Second))
	if m.choice != 0 || m.review.preview != nil || m.card.ID != "41" {
		t.Fatal("expiration did not disarm preview")
	}
	m.key("right", now, false)
	m.demoPreview(preview(), now)
	check(1, "1 pending request matches")
	_, ready := m.render(216, 46, now)
	if q := m.key("enter", now, ready); q == nil || q.request.Operation != "decide" {
		t.Fatal("explicit confirmation did not submit")
	}
	m.finish(daemon.Response{Version: 1, Generation: m.generation, ErrorCode: "impact_changed", Error: "Recheck"}, nil)
	if m.sent["41"] || m.card == nil || m.choice != 0 || m.review.preview != nil || !m.review.remember || m.review.fields.Port {
		t.Fatal("refusal must keep the user's scope unarmed", m.note)
	}
	m.key("right", now, false)
	preview()
}

func TestRememberLegacyAndMissingImpact(t *testing.T) {
	now := time.Now()
	for _, capable := range []bool{false, true} {
		var m model
		m.resetDemo(now)
		if !capable {
			m.caps = []string{daemon.DecisionRememberFieldsCapability, daemon.DecisionZoneCapability}
		}
		m.openCard(0)
		m.key("right", now, false)
		m.key("m", now, false)
		tx := m.key("enter", now, true)
		if tx == nil || tx.request.ReviewImpact != capable {
			t.Fatal("incorrect capability negotiation")
		}
		tx.request.ReviewImpact = false // simulate a reply omitting the count
		m.demoPreview(tx, now)
		if capable {
			if m.review.preview != nil || m.sending != nil {
				t.Fatal("accepted a missing negotiated impact")
			}
			continue
		}
		s, ok := m.render(216, 46, now)
		if m.review.preview == nil || !ok || !strings.Contains(plain(s), "Match count unavailable") || strings.Contains(plain(s), "pending requests match") {
			t.Fatal("older daemon shown a made-up count", m.note, plain(s))
		}
		if tx := m.key("enter", now, ok); tx == nil || tx.request.Operation != "decide" || tx.request.ReviewImpact {
			t.Fatal("legacy confirmation unavailable")
		}
	}
}

func TestImpactChangesOnlyAfterFreshPreview(t *testing.T) {
	now := time.Now()
	for _, key := range []string{"d", "z", "a", "o", "t", "right"} {
		t.Run(key, func(t *testing.T) {
			m, tx := demoReview(t, now)
			m.demoPreview(tx, now)
			original := m.review.preview
			// A request to a different service is outside the initial exact scope.
			m.pending[2].ID = "unrelated"
			m.reconcileReview("reordered")
			if original == nil || m.review.preview != original || original.MatchingPending != 1 {
				t.Fatal("unrelated change cleared exact scope")
			}
			m.key(key, now, false)
			if m.review.preview != nil || m.sending != nil {
				t.Fatal("editing retained a stale confirmation")
			}
			_, ok := m.render(216, 46, now)
			q := m.key("enter", now, ok)
			if q == nil || q.request.Operation != "decision-preview" || q.request.PreviewToken != "" {
				t.Fatal("scope edit submitted instead of previewing")
			}
			m.demoPreview(q, now)
			want := 1
			if key == "o" {
				want = 2
			}
			if m.review.preview == nil || m.review.preview.MatchingPending != want {
				t.Fatal("missing recalculated impact", m.note)
			}
		})
	}
}
