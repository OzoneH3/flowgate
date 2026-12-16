package tui

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

// One private Unix API per test. It has no enforcement engine or network
// fixture, and its simulated persistent storage never writes a rule to disk.
func TestPendingRememberControlSocket(t *testing.T) {
	for _, tc := range []struct {
		dir, action, scope string
		keys               []string
	}{
		{"outgoing", "allow", "application", []string{"right", "m", "d"}},
		{"outgoing", "block", "application", []string{"left", "m"}},
		{"incoming", "block", "persistent", []string{"left", "m", "d", "d", "d", "d", "d", "d", "d", "z", "a", "t"}},
	} {
		t.Run(tc.scope+"-"+tc.action, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "tui-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			path := filepath.Join(dir, "c")
			e := daemon.New(60 * time.Second)
			e.LocalPeer = nil
			e.Mode = "isolated-lab"
			var writes atomic.Int32
			e.SaveRules = func([]policy.Rule) error { writes.Add(1); return nil }
			e.Resolve = func(f identity.Flow) identity.Attribution {
				app := identity.Application{Name: "Example", Kind: "native", Executable: "/opt/example", Key: "native:example", Revision: "v1"}
				p := identity.Process{UID: uint32(os.Getuid()), PID: 3450, Start: "4", Executable: app.Executable, Application: app}
				return identity.Attribution{Status: "directly-associated", VisibilityComplete: true, Application: &app, Owners: []identity.Process{p}, Fingerprint: f.Key()}
			}
			for i := 0; i < 2; i++ {
				f, err := identity.ParseFlow("tcp", tc.dir, fmt.Sprintf("192.0.2.10:%d", 55000+i), "203.0.113.8:443")
				if err != nil {
					t.Fatal(err)
				}
				if v := e.Observe(f, fmt.Sprint(i)); v.State != "awaiting-decision" {
					t.Fatal(v.State)
				}
			}
			l, err := daemon.Serve(path, e, false)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			c := newClient(path)
			var m model
			snapshot, err := c.call(daemon.Request{Version: 1, Operation: "list"})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			m.update(snapshot, now)
			m.key("p", now, false)
			if m.card == nil || !m.rememberAvailable() {
				t.Fatal("missing Remember capability", m.decisionAccess())
			}
			if d := m.card.DecisionEffects; d == nil || d.AllowOnce != daemon.QueueRecheck || d.BlockOnce != daemon.QueueDiscard {
				t.Fatal("missing packet effects on list", d)
			}
			for _, k := range tc.keys {
				if m.key(k, now, false) != nil {
					t.Fatal("sent a request on selection")
				}
			}
			_, ok := m.render(180, 52, now)
			if !ok {
				t.Fatal("draft not visible")
			}
			tx := m.key("enter", now, ok)
			if tx == nil || !tx.request.ReviewImpact || tx.request.Operation != "decision-preview" || tx.request.Scope != tc.scope ||
				tx.request.Action != tc.action || tx.request.PreviewToken != "" || tx.request.Remember == nil || m.sending != nil {
				t.Fatal("expected explicit preview")
			}
			if m.key("enter", now, true) != nil {
				t.Fatal("duplicate preview")
			}
			q := tx.request
			res, err := c.call(q)
			if err != nil || res.DecisionPreview == nil {
				t.Fatal("decision preview", err, res.Error)
			}
			want := map[string]int{"outgoing": 2, "incoming": 1}[tc.dir]
			if res.DecisionPreview.MatchingPending != want {
				t.Fatalf("scope matched %d, want %d", res.DecisionPreview.MatchingPending, want)
			}
			c.apply(&m, result{query: q, reply: res, started: now, draft: tx}, time.Now())
			if m.review.preview == nil || m.sending != nil || writes.Load() != 0 {
				t.Fatal("preview not accepted or already committed", m.note)
			}
			s, ok := m.render(180, 52, time.Now())
			if !ok || !strings.Contains(plain(s), "Daemon preview") || m.key("enter", now, false) != nil {
				t.Fatal(plain(s))
			}
			confirm := m.key("enter", time.Now(), ok)
			if confirm == nil || confirm.request.Operation != "decide" || confirm.request.PreviewToken != res.DecisionPreview.Token ||
				confirm.request.ZoneRevision != q.ZoneRevision || confirm.request.NetworkZone != q.NetworkZone ||
				confirm.request.Scope != q.Scope || confirm.request.DurationSeconds != q.DurationSeconds ||
				*confirm.request.Remember != *q.Remember || confirm.request.ID != q.ID {
				t.Fatal("commit differs from review")
			}
			if m.key("enter", now, true) != nil {
				t.Fatal("duplicate decision")
			}
			if tc.dir == "outgoing" && tc.action == "block" {
				// The daemon sees a third matching request before the TUI's
				// next list refresh. The previously reviewed token must fail.
				f, err := identity.ParseFlow("tcp", tc.dir, "192.0.2.10:55002", "203.0.113.8:443")
				if err != nil || e.Observe(f, "new").State != "awaiting-decision" {
					t.Fatal("missing third request", err)
				}
				refusal, err := c.call(confirm.request)
				m.finish(refusal, err)
				if refusal.ErrorCode != "impact_changed" || writes.Load() != 0 || m.sent[q.ID] ||
					m.card == nil || m.choice != 0 || !m.review.remember || m.review.preview != nil {
					t.Fatal("stale confirmation not disarmed", refusal.ErrorCode, err, m.note)
				}
				fresh, err := c.call(daemon.Request{Version: 1, Operation: "list"})
				if err != nil {
					t.Fatal(err)
				}
				m.update(fresh, time.Now())
				m.key("left", time.Now(), false)
				_, ready := m.render(180, 52, time.Now())
				again := m.key("enter", time.Now(), ready)
				if again == nil || again.request.Operation != "decision-preview" || again.request.PreviewToken != "" {
					t.Fatal("expected a new preview", m.note)
				}
				v, err := c.call(again.request)
				m.acceptDecisionPreview(result{query: again.request, reply: v, err: err, draft: again}, time.Now())
				s, ready := m.render(180, 52, time.Now())
				if !strings.Contains(plain(s), "3 pending requests match") || !ready || writes.Load() != 0 {
					t.Fatal("new impact not visible before confirmation", err, plain(s))
				}
				confirm = m.key("enter", time.Now(), ready)
				if confirm == nil || confirm.request.Operation != "decide" || confirm.request.PreviewToken == res.DecisionPreview.Token {
					t.Fatal("did not confirm the revised impact")
				}
				want++
			}
			reply, err := c.call(confirm.request)
			if tc.scope == "persistent" {
				// Lose the write reply. The actual API receipt must be the
				// only follow-up call before the next list refresh.
				c.reading = true
				c.apply(&m, result{query: confirm.request, err: io.EOF}, time.Now())
				select {
				case v := <-c.results:
					if v.query.Operation != "decision-status" || v.query.PreviewToken != confirm.request.PreviewToken {
						t.Fatal("expected a token-bound status lookup")
					}
					c.apply(&m, v, time.Now())
				case <-time.After(4 * time.Second):
					t.Fatal("no decision status")
				}
			} else {
				m.finish(reply, err)
			}
			if err != nil || !strings.Contains(m.note, "remembered") || writes.Load() != 1 {
				t.Fatal("bad receipt", err, reply.Error, m.note, writes.Load())
			}
			if tc.dir == "outgoing" {
				if len(reply.Settled) != want-1 || m.card != nil || len(m.pending) != 0 {
					t.Fatal("matching sibling not reconciled")
				}
			} else if m.card == nil || m.card.ID == q.ID || len(m.pending) != 1 || m.choice != 0 || m.review.remember {
				t.Fatal("other local service did not retain an independent decision")
			}
		})
	}
}

func clickWord(t *testing.T, m *model, s *screen, word string, now time.Time) {
	t.Helper()
	for y, row := range strings.Split(plain(s), "\n") {
		if before, _, ok := strings.Cut(row, word); ok {
			m.mouse(s, fmt.Sprintf("0;%d;%d", width(before)+1, y+1), now)
			return
		}
	}
	t.Fatalf("no click target %q\n%s", word, plain(s))
}

func TestPendingInspectorNavigation(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	m.selected, m.column = "sync", uploadField
	render := func() *screen {
		s, _ := m.render(144, 36, now)
		return s
	}
	for _, opener := range []string{"p Review", "PENDING 4", "Pending (4)", "Atlas", "Beacon"} {
		s := render()
		clickWord(t, &m, s, opener, now)
		want := "41"
		if opener == "Beacon" {
			want = "42"
		}
		if m.card == nil || m.card.ID != want || m.tab != activityTab || m.choice != 0 || m.editor != nil || m.sending != nil {
			t.Fatal("wrong request", opener)
		}
		s = render()
		if strings.Contains(plain(s), "p Review") || !strings.Contains(plain(s), "[Pending (4)]") {
			t.Fatal(plain(s))
		}
		clickWord(t, &m, s, "App details", now)
		if m.card != nil || m.selected != "sync" || m.column != uploadField || m.hidePane || m.sending != nil {
			t.Fatal("lost activity selection", opener)
		}
	}
	m.selected = "42"
	m.key("o", now, false)
	if m.card == nil || m.card.ID != "42" {
		t.Fatal("wrong selected application")
	}
	clickWord(t, &m, render(), "Next ›", now)
	if m.card.ID != "43" {
		t.Fatal(m.card.ID)
	}
	old := render()
	clickWord(t, &m, old, "‹ Prev", now)
	if m.card.ID != "42" {
		t.Fatal(m.card.ID)
	}
	// An old click cannot select a decision for a newly opened request.
	for _, hit := range old.hits {
		if hit.kind == "action" && hit.value == 1 {
			m.mouse(old, fmt.Sprintf("0;%d;%d", hit.x+1, hit.y+1), now)
		}
	}
	if m.choice != 0 {
		t.Fatal("stale selection transferred")
	}
	m.key("esc", now, false)
	m.key("v", now, false)
	m.key("P", now, false)
	if !m.hidePane || m.card.ID != "41" || !strings.Contains(plain(render()), "[Pending (4)]") {
		t.Fatal("missing temporary split")
	}
	m.key("esc", now, false)
	if !m.hidePane || strings.Contains(plain(render()), "App details") || m.selected != "42" {
		t.Fatal("did not restore full-width")
	}
}

func TestPendingInspectorActionsAndQueueDrain(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	render := func() *screen { s, _ := m.render(144, 38, now); return s }
	m.key("p", now, false)
	for _, choice := range []int{1, 2, 0, 1} {
		s := render()
		found := false
		for _, h := range s.hits {
			if h.kind == "action" && h.value == choice {
				for range 2 {
					m.mouse(s, fmt.Sprintf("0;%d;%d", h.x+1, h.y+1), now)
				}
				found = true
				break
			}
		}
		if !found || m.choice != choice || m.sending != nil {
			t.Fatal("mouse must select without committing", choice)
		}
		if m.key("enter", now, false) != nil {
			t.Fatal("unpainted selection committed")
		}
	}
	// The one Enter on Later moved to #42. Only an explicit Enter on the
	// freshly painted action can decide it.
	if m.card.ID != "42" {
		t.Fatal(m.card.ID)
	}
	_, ok := m.render(144, 38, now)
	tx := m.key("enter", now, ok)
	if tx == nil || tx.request.ID != "42" || tx.request.Scope != "once" || m.key("enter", now, true) != nil {
		t.Fatal("one explicit commit expected")
	}
	m.demoAnswer()
	if m.card == nil || m.card.ID != "43" || m.choice != 0 || len(m.pending) != 3 {
		t.Fatal("expected next independent sibling")
	}
	m.key("right", now, false)
	m.tickDemo(now.Add(46 * time.Second))
	if m.card == nil || m.card.ID != "44" || m.choice != 0 {
		t.Fatal("external resolution kept an action")
	}
	m.tickDemo(now.Add(181 * time.Second))
	m.expire(now.Add(181 * time.Second))
	if m.card != nil || len(m.pending) != 0 || !strings.Contains(plain(render()), "[App details]") {
		t.Fatal("queue empty without returning to details")
	}
}

func TestReviewKeepsGraphAndShowsCompleteScope(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	m.key("p", now, false)
	for i := range themes {
		m.theme = i
		for _, size := range [][2]int{{80, 24}, {120, 30}, {144, 36}, {220, 44}} {
			s, allowed := m.render(size[0], size[1], now)
			txt := plain(s)
			if !allowed {
				t.Fatalf("%v:\n%s", size, txt)
			}
			for _, label := range []string{"Network", "Applications", "App details", "[Pending (4)]", "1:30", "OUTGOING UDP", "PID 6729", "UID 1000", "Verified", "Ethernet", "relay.example", "Atlas-outgoing", "/demo/prefix-A", "Allow", "Block", "[Later]", "Remember"} {
				if !strings.Contains(txt, label) {
					t.Fatalf("%v missing %q:\n%s", size, label, txt)
				}
			}
			if strings.Contains(s.draw(nil, false), "38;2") || strings.Contains(txt, "p Review") {
				t.Fatal("unexpected color or banner")
			}
		}
	}
	m.closeCard()
	m.pending[0].ScopePreviews["once"] = strings.Repeat("scoped detail ", 100) + "final warning"
	m.openCard(0)
	m.key("right", now, false)
	s, allowed := m.render(80, 24, now)
	if allowed || !strings.Contains(plain(s), "Connection permission") || m.key("enter", now, allowed) != nil {
		t.Fatal(plain(s))
	}
	for range 10 {
		m.key("end", now, false)
	}
	s, allowed = m.render(80, 24, now)
	if allowed || strings.Contains(plain(s), "final warning") {
		t.Fatal("jump skipped a page")
	}
	for i := 0; !allowed && i < 10; i++ {
		m.key("pgdn", now, false)
		s, allowed = m.render(80, 24, now)
	}
	if !allowed || !strings.Contains(plain(s), "final warning") || m.key("enter", now, allowed) == nil {
		t.Fatal("long text inaccessible", plain(s))
	}
}

func demoReview(t *testing.T, now time.Time) (*model, *submission) {
	t.Helper()
	m := new(model)
	m.resetDemo(now)
	m.openCard(0)
	m.key("right", now, false)
	m.key("m", now, false)
	_, allowed := m.render(180, 48, now)
	q := m.key("enter", now, allowed)
	if q == nil || q.request.Operation != "decision-preview" || m.sending != nil {
		t.Fatal("no preview")
	}
	return m, q
}

func TestRememberCannotTransferOrFallBack(t *testing.T) {
	now := time.Now()
	for _, key := range []string{"d", "z", "a", "o", "t", "m", "left", "tab", "esc", "?"} {
		t.Run(key, func(t *testing.T) {
			m, q := demoReview(t, now)
			m.key(key, now, false)
			if m.help {
				m.key("esc", now, false)
			}
			// Even an identical new draft has a separate local request.
			m.openCard(0)
			m.key("right", now, false)
			m.key("m", now, false)
			other := m.key("enter", now, true)
			if other == nil || other.request.Operation != "decision-preview" {
				t.Fatal("no second preview")
			}
			m.demoPreview(q, now)
			if m.review.preview != nil || m.review.waiting != other || m.sending != nil {
				t.Fatal("obsolete preview applied")
			}
			m.demoPreview(other, now)
			if m.review.preview == nil || m.sending != nil {
				t.Fatal("fresh preview not available")
			}
			m.key(key, now, false)
			if m.review.preview != nil || m.sending != nil {
				t.Fatal("stale authorization after edit", key)
			}
		})
	}
	for _, mutate := range []func(*model){
		func(m *model) { m.canDecide = false },
		func(m *model) { m.readOnly = true },
		func(m *model) { m.caps = nil },
		func(m *model) { m.zoneRevision = "changed" },
		func(m *model) { m.generation = "changed" },
		func(m *model) { m.pending[0].Attribution.Owners[0].PID++ },
		func(m *model) { m.pending[0].Attribution.Application.Prefix += "-different" },
		func(m *model) { m.pending[0].ScopePreviews["application"] = "changed" },
		func(m *model) { m.pending[0].AskRule.Version++ },
		func(m *model) { m.pending = m.pending[1:] },
		func(m *model) { m.disconnect("unavailable") },
	} {
		m, q := demoReview(t, now)
		m.demoPreview(q, now)
		mutate(m)
		if tx := m.key("enter", now, true); tx != nil || m.sending != nil {
			t.Fatal("changed preview became a decision")
		}
	}
	m, q := demoReview(t, now)
	m.demoPreview(q, now)
	later := now.Add(31 * time.Second)
	m.tickDemo(later)
	m.expire(later)
	if m.choice != 0 || m.review.preview != nil || m.key("enter", later, true) != nil {
		t.Fatal("expired preview")
	}
}

func TestRememberRejectsDivergentRules(t *testing.T) {
	now := time.Now()
	for name, mutate := range map[string]func(*daemon.DecisionPreview){
		"action":              func(v *daemon.DecisionPreview) { v.Rule.Action = "block" },
		"application":         func(v *daemon.DecisionPreview) { v.Rule.Filter.Application = "other" },
		"revision":            func(v *daemon.DecisionPreview) { v.Rule.Filter.Revision = "other" },
		"broad UID":           func(v *daemon.DecisionPreview) { v.Rule.Filter.AllUIDs = true },
		"wrong UID":           func(v *daemon.DecisionPreview) { v.Rule.Filter.UID++ },
		"network":             func(v *daemon.DecisionPreview) { v.Rule.Filter.NetworkZone = "" },
		"port":                func(v *daemon.DecisionPreview) { v.Rule.Filter.RemotePort = 0 },
		"address":             func(v *daemon.DecisionPreview) { v.Rule.Filter.RemoteAddress = "*" },
		"protocol":            func(v *daemon.DecisionPreview) { v.Rule.Filter.Protocol = "*" },
		"direction":           func(v *daemon.DecisionPreview) { v.Rule.Filter.Direction = "incoming" },
		"lifetime":            func(v *daemon.DecisionPreview) { v.Rule.Expires = now.Add(2 * time.Hour) },
		"token":               func(v *daemon.DecisionPreview) { v.Token = "" },
		"expired":             func(v *daemon.DecisionPreview) { v.ExpiresAt = now },
		"missing summary":     func(v *daemon.DecisionPreview) { v.Summary = "" },
		"missing scope":       func(v *daemon.DecisionPreview) { v.ScopePreview = "" },
		"unknown replacement": func(v *daemon.DecisionPreview) { v.Replaces = &daemon.RuleVersionRef{ID: "other", Version: 1} },
	} {
		t.Run(name, func(t *testing.T) {
			m, q := demoReview(t, now)
			m.demoPreview(q, now)
			if m.review.preview == nil {
				t.Fatal(m.note)
			}
			mutate(m.review.preview)
			if tx := m.key("enter", now, true); tx != nil || m.sending != nil {
				t.Fatal("unreviewed rule accepted")
			}
		})
	}
}

func TestUnidentifiedInspectorIsDisplayOnly(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	m.openCard(3)
	s, ok := m.render(144, 36, now)
	for _, label := range []string{"Unidentified", "Multiple socket holders", "Machine-wide", "First packet", "up to 15s", "Future sends", "2 min", "Remember unavailable"} {
		if ok || !strings.Contains(plain(s), label) {
			t.Fatal(plain(s))
		}
	}
	for _, hit := range s.hits {
		if hit.kind == "action" && hit.value != 0 || hit.kind == "review-key" && hit.id == "m" {
			t.Fatal("unexpected permission control")
		}
	}
	m.key("right", now, false)
	if m.key("enter", now, true) != nil || m.sending != nil {
		t.Fatal("unidentified decision")
	}
	s, _ = m.render(144, 36, now.Add(16*time.Second))
	if !strings.Contains(plain(s), "First packet window ended") || !strings.Contains(plain(s), "2:44 left") {
		t.Fatal("conflated review and packet clocks")
	}
	live := new(model)
	live.update(daemon.Response{Version: 1, Generation: "other", Events: m.pending, Permissions: &daemon.Permissions{CanDecide: true}}, now)
	live.openCard(3)
	s, _ = live.render(144, 36, now)
	if strings.Contains(plain(s), "Machine-wide") || strings.Contains(plain(s), "relay.example") || !strings.Contains(plain(s), "Multiple socket holders") {
		t.Fatal("demo facts leaked into daemon view")
	}
}

func TestRememberUsesAdvertisedCapabilities(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name            string
		caps            []string
		enabled, fields bool
		zone            string
	}{
		{"neither", nil, false, false, ""},
		{"legacy", []string{daemon.DecisionZoneCapability}, true, false, "internet"},
		{"fields", []string{daemon.DecisionRememberFieldsCapability}, true, true, "any"},
		{"both", []string{daemon.DecisionZoneCapability, daemon.DecisionRememberFieldsCapability}, true, true, "internet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m model
			m.resetDemo(now)
			m.caps = tc.caps
			m.openCard(0)
			m.key("right", now, false)
			m.key("m", now, false)
			if m.review.remember != tc.enabled {
				t.Fatal("wrong capability")
			}
			if !tc.enabled {
				if m.key("enter", now, true) != nil || m.sending != nil {
					t.Fatal("unsupported Remember fell back to Once")
				}
				return
			}
			s, allowed := m.render(144, 44, now)
			if !allowed || strings.Contains(plain(s), "a Remote address") != tc.fields {
				t.Fatal(plain(s))
			}
			tx := m.key("enter", now, allowed)
			if tx == nil || tx.request.NetworkZone != tc.zone || (tx.request.Remember != nil) != tc.fields || tx.request.Scope != "application" {
				t.Fatal("wrong preview request")
			}
			if tc.fields {
				want := daemon.RememberFields{Address: true, Port: true, Protocol: true}
				if *tx.request.Remember != want || tx.request.DurationSeconds != 3600 {
					t.Fatal("wrong defaults")
				}
			} else if tx.request.DurationSeconds != 0 {
				t.Fatal("unsupported duration sent")
			}
			m.demoPreview(tx, now)
			if m.review.preview == nil || m.sending != nil {
				t.Fatal("unreviewable preview", m.note)
			}
			if !tc.fields {
				m.review.preview.Remember = daemon.RememberFields{}
				m.review.preview.DurationSeconds = 0
				m.review.preview.Summary = ""
			}
			_, allowed = m.render(144, 44, now)
			confirm := m.key("enter", now, allowed)
			if confirm == nil || confirm.request.PreviewToken == "" || confirm.request.Operation != "decide" || (confirm.request.Remember != nil) != tc.fields {
				t.Fatal("commit differs from advertised capabilities")
			}
		})
	}
}

func TestRefusedPreviewStaysNonActionable(t *testing.T) {
	now := time.Now()
	m, tx := demoReview(t, now)
	m.acceptDecisionPreview(result{query: tx.request, draft: tx, reply: daemon.Response{Version: 1, Generation: m.generation, ErrorCode: "identity_changed", Error: "Identity changed"}}, now)
	if m.choice != 0 || m.sending != nil || m.rememberAvailable() {
		t.Fatal("refusal stayed actionable")
	}
	r := daemon.Response{Version: 1, Generation: m.generation, Permissions: &daemon.Permissions{CanDecide: true, CanManageRules: true},
		NetworkZones: &identity.NetworkZones{Revision: m.zoneRevision}, Capabilities: m.caps, Events: m.pending}
	m.update(r, now)
	m.openCard(0)
	m.key("right", now, false)
	if m.key("enter", now, true) != nil || !strings.Contains(m.restriction(), "identity_changed") {
		t.Fatal("stale list revived refused request")
	}
	m.openCard(1)
	if why := m.restriction(); why != "" {
		t.Fatal("other request affected", why)
	}
	r.Generation = "replacement"
	m.update(r, now)
	if m.card != nil || m.choice != 0 {
		t.Fatal("review crossed generations")
	}
	m.openCard(0)
	if why := m.restriction(); why != "" {
		t.Fatal("new generation inherited old refusal", why)
	}
}

func TestRefreshDoesNotStealFocusAndReviewIsIndependent(t *testing.T) {
	now := time.Now()
	var m model
	r := requests(now)
	events := r.Events
	r.Events = nil
	m.update(r, now)
	m.switchTo(rulesTab)
	m.searching = true
	m.search[rulesTab] = "keep"
	r.Events = events
	m.update(r, now)
	if m.card != nil || !m.searching || m.search[rulesTab] != "keep" || m.tab != rulesTab {
		t.Fatal("new request stole keyboard focus")
	}
	m.resetDemo(now)
	m.selected = "sync"
	m.paneFocus = true
	m.paneScroll = 2
	m.column = outgoingField
	m.key("p", now, false)
	m.key("right", now, false)
	m.key("tab", now, false)
	if m.choice != 0 || m.card.ID != "42" {
		t.Fatal("choice crossed requests")
	}
	m.key("esc", now, false)
	if m.selected != "sync" || !m.paneFocus || m.paneScroll != 2 || m.column != outgoingField || m.editor != nil {
		t.Fatal("changed activity editor/position")
	}
	row := m.sourceApps[3]
	if m.pendingFor(&row) != 0 {
		t.Fatal("expected earliest for the selected application")
	}
	row.app.Prefix += "-other"
	if m.pendingFor(&row) != -1 {
		t.Fatal("matched independent prefix")
	}
	row = m.sourceApps[3]
	row.uid++
	if m.pendingFor(&row) != -1 {
		t.Fatal("matched another account")
	}
}

func TestReviewAdvancesAfterSeveralRequestsEnd(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	m.openCard(1)
	m.key("right", now, false)
	m.pending = m.pending[2:]
	m.reconcileReview("External answers")
	if m.card == nil || m.card.ID != "43" || m.choice != 0 {
		t.Fatal("skipped the next live request")
	}
	m.key("left", now, false)
	m.pending[0].Flow.Interface++
	m.reconcileReview("Replacement")
	if m.card != nil || m.choice != 0 || m.sending != nil {
		t.Fatal("replacement inherited pending choice")
	}
}

func TestReviewPanesHaveSameGeometry(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	for _, n := range []int{80, 90, 100, 120, 144, 180, 216, 240} {
		m.closeCard()
		details, _ := m.render(n, 36, now)
		m.openCard(0)
		review, _ := m.render(n, 36, now)
		for y := 3; y < 10; y++ {
			from := y * n
			to := from + n - inspectorWidth(n) - 1
			for i := from; i < to; i++ {
				if review.cells[i] != details.cells[i] {
					t.Fatalf("graph shifted at width %d, row %d, column %d", n, y, i-from)
				}
			}
		}
	}
}

func TestRememberProcessDoesNotBroadenZoneOrReusePID(t *testing.T) {
	now := time.Now()
	var m model
	m.resetDemo(now)
	m.caps = append(m.caps, daemon.ProcessRuleCapability)
	owner := &m.pending[1].Attribution.Owners[0]
	owner.ThreadGroup = owner.PID
	owner.Executable = owner.Application.Executable
	owner.ExecutableRevision = owner.Application.Revision
	owner.BootID, owner.Start, owner.PIDNS, owner.NetNS, owner.MountNS = "boot", "1", "pid", "net", "mnt"
	m.openCard(1)
	m.key("m", now, false)
	m.key("i", now, false)
	if m.review.fields.Process || m.review.zone != "internet" || !m.processOption() {
		t.Fatal("process choice silently widened network")
	}
	m.key("z", now, false)
	m.key("i", now, false)
	m.key("right", now, false)
	tx := m.key("enter", now, true)
	if tx == nil || !tx.request.Remember.Process || tx.request.NetworkZone != "any" || tx.request.Operation != "decision-preview" {
		t.Fatal("missing process preview")
	}
	instance, err := identity.BindInstance(m.generation, *owner)
	if err != nil {
		t.Fatal(err)
	}
	instance.ID = "example"
	filter := *m.card.RememberedFilter
	filter.Process = instance
	p := &daemon.DecisionPreview{
		EventID: m.card.ID, Generation: m.generation, Token: "test", ExpiresAt: now.Add(30 * time.Second),
		Action: "allow", Scope: "application", ZoneRevision: m.zoneRevision, NetworkZone: "any", ConnectionNetwork: m.card.Flow.NetworkScope,
		Summary: "Instance", ScopePreview: "This process, until exit or expiry.", Remember: *tx.request.Remember, DurationSeconds: 3600, MatchingPending: 1,
		Rule: policy.Rule{ID: "one", Version: 1, Schema: 3, Executable: owner.Executable, Action: "allow", Created: now, Expires: now.Add(time.Hour), Filter: filter},
	}
	m.acceptDecisionPreview(result{draft: tx, query: tx.request, reply: daemon.Response{Version: 1, Generation: m.generation, DecisionPreview: p}}, now)
	if m.review.preview == nil {
		t.Fatal("valid process preview rejected", m.note)
	}
	owner.Start = "2"
	if m.key("enter", now, true) != nil || m.sending != nil {
		t.Fatal("process identity transferred after PID reuse")
	}
}
