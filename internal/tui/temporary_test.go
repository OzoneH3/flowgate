package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	udp "flowgate/internal/temporaryudp"
)

func udpRecord(t *testing.T, name string) *udp.Response {
	t.Helper()
	buf, err := os.ReadFile("../../electron/test/fixtures/temporary-udp-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var states map[string]*udp.Response
	if err = json.Unmarshal(buf, &states); err != nil || states[name] == nil {
		t.Fatal(name, err)
	}
	return states[name]
}
func udpAdmin() daemon.Response {
	return daemon.Response{Version: 1, Generation: "one", Capabilities: []string{udp.Capability, udp.AutoCapability, udp.InteractiveCapability, udp.WakeCapability},
		Permissions: &daemon.Permissions{Role: "administrator", CanManageMachineRules: true, CanControlProtection: true}}
}
func udpModel(t *testing.T, now time.Time) *model {
	m := &model{}
	m.resetDemo(now)
	m.pending = nil
	m.temporary.bind("/fixture", udpAdmin(), false)
	m.temporary.update(udpRecord(t, "idle"), now)
	return m
}
func recordedReply(t *testing.T, u *temporaryPanel, op string, s *udp.Response, token string, now time.Time) {
	t.Helper()
	a := u.action
	if a == nil {
		a = &udpCommand{link: u.link, op: op}
	}
	if a.op != op {
		t.Fatalf("expected %s, got %s", op, a.op)
	}
	u.reading = a
	u.receive(result{started: now, temporary: a, reply: daemon.Response{Version: 1, Generation: "one", TemporaryUDP: s, PreviewToken: token}}, now)
}

func TestTemporaryUDPPendingInActivity(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	m.selected = "sync"
	recordedReply(t, u, "review", udpRecord(t, "pending"), "", now)
	m.filterApps()
	if u.open || m.card != nil || len(m.pending) != 0 || m.totalPending(now) != 1 {
		t.Fatal("new question took focus or entered ordinary queue")
	}
	s, _ := m.render(144, 36, now)
	if !strings.Contains(plain(s), "Unidentified") || !strings.Contains(plain(s), "PENDING 1") || len(m.pendingPage(now).items) != 1 {
		t.Fatal(plain(s))
	}
	m.key("P", now, false)
	if !u.open || u.page != "review" || u.focus != "block" || u.input.duration != "120" || u.input.target != "exact" || u.input.peer != "10.77.1.2" {
		t.Fatal(u.page, u.focus, u.input)
	}
	for theme := range themes {
		m.theme = theme
		for _, size := range [][2]int{{60, 15}, {80, 24}, {104, 24}, {120, 30}, {144, 36}, {216, 46}} {
			s, _ := m.render(size[0], size[1], now)
			output := plain(s)
			if !strings.Contains(output, "[Block]") || !strings.Contains(output, "Enter Block") || strings.Contains(output, "p Review") || strings.Contains(s.draw(nil, false), "38;2") {
				t.Fatalf("%v\n%s", size, output)
			}
			if size[0] >= 104 && (!strings.Contains(output, "Applications") || !strings.Contains(output, "Network")) {
				t.Fatal(output)
			}
		}
	}
	m.key("esc", now, false)
	if u.open || u.action != nil || m.selected != "sync" {
		t.Fatal("dismissal changed selection or answered")
	}
	s, _ = m.render(144, 36, now)
	for _, hit := range s.hits {
		if hit.kind == "udp-open" && hit.id == "review" {
			m.mouse(s, fmt.Sprintf("0;%d;%d", hit.x+1, hit.y+1), now)
			break
		}
	}
	if !u.open || u.action != nil {
		t.Fatal("click did not open a review safely")
	}
	s, allowed := m.render(144, 36, now)
	m.key("enter", now, allowed)
	if u.action == nil || u.action.op != "decline" || u.action.q.ReviewID != u.state.Review.ID || m.sending != nil {
		t.Fatal("wrong Block")
	}
	recordedReply(t, u, "decline", udpRecord(t, "declined"), "", now)
	if u.hasQuestion() || m.totalPending(now) != 0 || u.token != "" {
		t.Fatal("decline not reflected")
	}
}

func TestTemporaryUDPFreshConfirmationAndRecovery(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	recordedReply(t, u, "review", udpRecord(t, "retry_only"), "", now)
	m.openUDP("")
	u.prepare(now)
	if u.action == nil || !u.action.q.Interactive || u.action.q.Reply != "same-socket" || u.action.q.DurationMS != 120000 || u.action.q.Consent != (udp.Consent{}) {
		t.Fatal("preview was not a clean selection")
	}
	recordedReply(t, u, "preview", udpRecord(t, "retry_preview"), "first", now)
	if u.preview == nil || u.consent != (udp.Consent{}) || u.focus != "block" {
		t.Fatal(u.message)
	}
	s, _ := m.render(158, 44, now)
	if !strings.Contains(plain(s), "future sends only") || !strings.Contains(plain(s), "[ ]") || strings.Contains(plain(s), "first-token") {
		t.Fatal(plain(s))
	}
	u.focus = "confirm"
	s, _ = m.render(158, 44, now)
	if !strings.Contains(plain(s), "Check required boxes") || strings.Contains(plain(s), "Enter confirm") {
		t.Fatal(plain(s))
	}
	u.approve(now)
	if u.action != nil {
		t.Fatal("confirmed without consent")
	}
	for _, key := range u.preview.Requires {
		u.focus = key
		s, _ = m.render(158, 44, now)
		if !strings.Contains(plain(s), "Space toggle") {
			t.Fatal(plain(s))
		}
		u.key(" ", now, true)
	}
	checks := u.consent
	if !checks.MachineAcknowledged || !checks.HiddenRiskAcknowledged || !checks.FutureAcknowledged || checks.DurationChosen || checks.ChangingAcknowledged {
		t.Fatal(checks)
	}
	later := now.Add(4 * time.Second)
	current := udpRecord(t, "retry_only")
	current.AtNS = "1152386759107"
	current.Features = udp.Capabilities()
	recordedReply(t, u, "status", current, "", later)
	u.focus = "confirm"
	s, allowed := m.render(158, 44, later)
	if !strings.Contains(plain(s), "Refresh preview") || !strings.Contains(plain(s), "[x]") ||
		!strings.Contains(plain(s), "Enter refresh preview") || strings.Contains(plain(s), "Enter confirm") {
		t.Fatal(plain(s))
	}
	m.key("enter", later, allowed)
	if u.action == nil || u.action.op != "preview" || u.action.token != "" {
		t.Fatal("expiry submitted a decision")
	}
	renewed := udpRecord(t, "retry_preview")
	renewed.AtNS = current.AtNS
	renewed.Preview.ExpiresNS = "1182386759107"
	recordedReply(t, u, "preview", renewed, "second", later)
	if u.action != nil || u.consent != checks || u.validPreview(later) < 29*time.Second {
		t.Fatal("unchanged scope lost choices or auto-submitted", u.message)
	}
	s, allowed = m.render(158, 44, later)
	if !strings.Contains(plain(s), "Enter confirm") || strings.Contains(plain(s), "Enter refresh preview") {
		t.Fatal(plain(s))
	}
	m.key("enter", later, allowed)
	a := u.action
	if a == nil || a.op != "confirm" || a.token != "second" || a.q.Consent != checks || u.token != "" {
		t.Fatal("missing explicit confirmation", u.message)
	}
	m.key("enter", later, true)
	if u.action != a {
		t.Fatal("duplicate send")
	}
	u.reading = a
	u.receive(result{temporary: a, err: errors.New("connection closed")}, later)
	if u.action == nil || u.action.op != "receipt" || u.action.token != "second" {
		t.Fatal("lost response retried")
	}
	recordedReply(t, u, "receipt", udpRecord(t, "refused"), "", later)
	if u.action != nil || len(u.state.Permissions) != 0 || !strings.Contains(u.message, "refused") {
		t.Fatal(u.message)
	}
}

func TestTemporaryUDPNoTransfer(t *testing.T) {
	now := time.Now()
	for _, change := range []string{"effect", "replacement", "session", "external", "generation", "attachment", "permission"} {
		t.Run(change, func(t *testing.T) {
			m := udpModel(t, now)
			u := &m.temporary
			recordedReply(t, u, "review", udpRecord(t, "pending"), "", now)
			m.openUDP("")
			u.prepare(now)
			old := u.action
			recordedReply(t, u, "preview", udpRecord(t, "preview"), "private", now)
			if u.preview == nil {
				t.Fatal(u.message)
			}
			u.consent.MachineAcknowledged = true
			u.focus = "confirm"
			next := udpRecord(t, "pending")
			switch change {
			case "effect":
				u.prepare(now)
				next = udpRecord(t, "preview")
				next.Preview.Warnings = append(next.Preview.Warnings, "original_not_assured")
				recordedReply(t, u, "preview", next, "new", now)
			case "generation", "permission":
				list := udpAdmin()
				if change == "generation" {
					list.Generation = "two"
				} else {
					list.Permissions.CanControlProtection = false
				}
				u.bind("/fixture", list, false)
				u.receive(result{temporary: old, reply: daemon.Response{Generation: "one", TemporaryUDP: udpRecord(t, "preview"), PreviewToken: "late"}}, now)
			default:
				switch change {
				case "replacement":
					next.Review.ID = "123"
				case "session":
					next.Session = "123"
				case "external":
					next = udpRecord(t, "closed")
				case "attachment":
					next.Attachments[0].Attachment = "123"
				}
				recordedReply(t, u, "review", next, "", now)
			}
			if u.token == "private" || u.token == "late" || u.action != nil || u.consent != (udp.Consent{}) || u.focus == "confirm" {
				t.Fatal("stale authorization")
			}
			if change == "external" && u.state.Review != nil {
				t.Fatal("inspection reused as a live question")
			}
		})
	}
}

func TestTemporaryUDPEndBindsEpochEvenWhenStale(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	recordedReply(t, u, "permissions", udpRecord(t, "active"), "", now)
	m.openUDP("")
	if u.page != "active" || len(m.pending) != 0 {
		t.Fatal("inventory inaccessible")
	}
	later := now.Add(6 * time.Second)
	m.updated = later // primary is still connected, only the UDP clock aged out
	p := u.state.Permissions[0]
	m.render(144, 36, later)
	if !slices.Contains(u.fields, endKey(p)) {
		t.Fatal("End was gated on freshness")
	}
	u.focus = endKey(p)
	s, allowed := m.render(144, 36, later)
	if !strings.Contains(plain(s), "Enter end permission") || strings.Contains(plain(s), "Enter confirm") {
		t.Fatal(plain(s))
	}
	m.key("enter", later, allowed)
	if a := u.action; a == nil || a.op != "end" || a.q.Epoch != p.Epoch || a.q.PermissionID != p.ID {
		t.Fatal("wrong epoch")
	}
	renewed := udpRecord(t, "active")
	renewed.Permissions[0].Epoch = "456"
	recordedReply(t, u, "end", renewed, "", later)
	u.focus = endKey(p)
	m.render(144, 36, later)
	if u.focus == endKey(renewed.Permissions[0]) {
		t.Fatal("selected replacement")
	}
	m.key("enter", later, true)
	if u.action != nil {
		t.Fatal("ended a different permission")
	}
}

func TestTemporaryUDPFeatureChecks(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	for _, mode := range []string{"readonly", "observer", "unavailable", "no admin"} {
		access := udpAdmin()
		switch mode {
		case "observer":
			access.ReadOnly = true
		case "unavailable":
			access.Capabilities = nil
		case "no admin":
			access.Permissions.Role = "user"
		}
		u.bind("/fixture", access, mode == "readonly")
		m.openUDP("watch")
		u.prepare(now)
		if u.link != nil || u.action != nil || u.problem == "" {
			t.Fatal("gate", mode)
		}
	}
	access := udpAdmin()
	access.Capabilities = []string{udp.Capability}
	u.bind("/fixture", access, false)
	u.update(udpRecord(t, "idle"), now)
	u.show("advance")
	u.input.port, u.input.peer = "37001", "10.77.1.2"
	u.prepare(now)
	if u.action == nil || u.action.q.Interactive || u.action.q.Target != "exact" || u.action.q.Policy != "positive-clearance" {
		t.Fatal("legacy preview")
	}
	u.action = nil
	u.show("auto")
	u.prepare(now)
	if u.action != nil {
		t.Fatal("enabled unsupported auto")
	}
	u.show("watch")
	u.prepare(now)
	if u.action == nil || u.action.op != "watch" || !u.action.q.FirstObservedPort || u.action.q.Port != 0 {
		t.Fatal("wrong watch")
	}
	u.action = nil
	u.bind("/fixture", udpAdmin(), false)
	next := udpRecord(t, "idle")
	next.Actions = append(next.Actions, "auto-review")
	u.update(next, now)
	u.show("auto")
	u.prepare(now)
	if u.action == nil || u.action.op != "auto-review" || u.action.q.FirstObservedPort || u.action.q.Port != 0 || u.action.q.Consent != (udp.Consent{}) {
		t.Fatal("auto became a grant")
	}
	u.action = nil
	u.show("advance")
	u.input.target, u.input.port, u.input.duration = "one-port", "37001", "61"
	u.input.peer = "10.77.1.2"
	u.prepare(now)
	if a := u.action; a == nil || a.q.Kind != "advance" || a.q.Peer != "" || a.q.DurationMS != 61000 || !a.q.Interactive {
		t.Fatal("wrong changing scope")
	}
}

func TestTemporaryUDPNavigationFollowsAvailableActions(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	m.openUDP("home")
	for _, action := range []string{"disabled", "network", "history"} {
		s := udpRecord(t, "idle")
		switch action {
		case "disabled":
			s.Available, s.Reason = false, "disabled"
		case "network":
			s.Attachments = nil
		case "history":
			s.Actions = []string{"status", "outcomes"}
		}
		u.update(s, now)
		u.show("home")
		view, _ := m.render(144, 36, now)
		body := plain(view)
		for _, label := range []string{"w watch", "a advance", "Watch for traffic", "Authorize in advance", "Set up automatic reviews"} {
			if strings.Contains(body, label) {
				t.Fatalf("%s offered %q", action, label)
			}
		}
		if !strings.Contains(body, "t history") || strings.Contains(body, "n active") != (action != "history") {
			t.Fatal(body)
		}
		for _, hit := range view.hits {
			if hit.kind == "udp-tab" && hit.id == "active" && action == "history" {
				t.Fatal("inactive inventory still clickable")
			}
		}
		u.key("w", now, true)
		u.key("a", now, true)
		if u.page != "home" || u.action != nil {
			t.Fatal("keyboard opened an unavailable operation")
		}
	}
	u.key("t", now, true)
	if u.page != "history" || u.action == nil || u.action.op != "outcomes" {
		t.Fatal("lost access to permitted history")
	}
}

func TestTemporaryUDPClocksAndPagination(t *testing.T) {
	now := time.Now()
	if udpLeft("2000000000", "1000000000", now, now.Add(time.Second)) != 0 || udpLeft("invalid", "0", now, now) != 0 {
		t.Fatal("invalid deadline")
	}
	m := udpModel(t, now)
	u := &m.temporary
	m.openUDP("home")
	u.navigate("history")
	first := udpRecord(t, "outcomes")
	recordedReply(t, u, "outcomes", first, "", now)
	m.render(120, 30, now)
	if !u.more || len(u.history) != len(first.Outcomes) || !slices.Contains(u.fields, "more") {
		t.Fatal("incomplete page")
	}
	u.focus = "more"
	u.key("enter", now, true)
	if u.action == nil || u.action.q.After != first.Next || u.action.q.After == first.Sequence {
		t.Fatal("wrong cursor")
	}
	last := udpRecord(t, "outcomes_next")
	recordedReply(t, u, "outcomes", last, "", now)
	n := len(u.history)
	if n == 0 || u.history[n-1].Sequence != last.Outcomes[len(last.Outcomes)-1].Sequence {
		t.Fatal("last outcome")
	}
	for i := 1; i < n; i++ {
		a, _ := strconv.Atoi(u.history[i-1].Sequence)
		b, _ := strconv.Atoi(u.history[i].Sequence)
		if b <= a {
			t.Fatal("repeated outcome")
		}
	}
}

func TestTemporaryUDPEndPreemptsStatusAndOldWaitIsCancelled(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	recordedReply(t, u, "permissions", udpRecord(t, "active"), "", now)
	p := u.state.Permissions[0]
	old := &udpCommand{link: u.link, op: "status"}
	u.reading = old
	u.queue("end", udp.Request{PermissionID: p.ID, Epoch: p.Epoch}, "")
	u.wake = true
	u.link.api = daemon.TemporaryUDPClient{} // no socket access
	// The disposable fixture has no controller socket. Only the end request
	// can reach the result channel and its synthetic response is supplied below.
	c := &client{results: make(chan result, 2)}
	u.sync(c, now)
	resultEnd := <-c.results
	if resultEnd.temporary == nil || resultEnd.temporary.op != "end" {
		t.Fatal("End waited for status")
	}
	recordedReply(t, u, "end", udpRecord(t, "ended"), "", now)
	u.receive(result{temporary: old, reply: daemon.Response{Generation: "one", TemporaryUDP: udpRecord(t, "active")}}, now)
	if len(u.state.Permissions) > 0 {
		t.Fatal("late status restored permission")
	}
	m.disconnect("offline")
	select {
	case <-old.link.ctx.Done():
	default:
		t.Fatal("subscription leaked")
	}
}

func TestTemporaryUDPReviewRequiresReadingAllPages(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	recordedReply(t, u, "review", udpRecord(t, "retry_only"), "", now)
	m.openUDP("")
	u.prepare(now)
	recordedReply(t, u, "preview", udpRecord(t, "retry_preview"), "token", now)
	for _, key := range u.preview.Requires {
		*u.flag(key) = true
	}
	m.render(60, 15, now)
	u.focus = "confirm"
	u.offset = u.last
	s, allowed := m.render(60, 15, now)
	if strings.Contains(plain(s), "Enter confirm") || !strings.Contains(plain(s), "Enter read") {
		t.Fatal(plain(s))
	}
	m.key("enter", now, allowed)
	if u.action != nil || !strings.Contains(u.message, "full preview") {
		t.Fatal("skipped critical effects", u.message)
	}
	for i := 0; i <= u.last; i++ {
		u.offset = i
		m.render(60, 15, now)
	}
	_, allowed = m.render(60, 15, now)
	m.key("enter", now, allowed)
	if u.action == nil || u.action.op != "confirm" {
		t.Fatal("full preview not actionable", u.message)
	}
}

func TestTemporaryUDPReviewDisclosures(t *testing.T) {
	now := time.Now()
	m := udpModel(t, now)
	u := &m.temporary
	recordedReply(t, u, "review", udpRecord(t, "retry_only"), "", now)
	m.openUDP("")
	u.prepare(now)
	r := udpRecord(t, "retry_preview")
	r.Preview.Warnings = append(r.Preview.Warnings, "new_warning")
	recordedReply(t, u, "preview", r, "token", now)
	for _, width := range []int{36, 46, 74, 300} {
		p := u.sheet(width, now)
		var headers, summary, checks []string
		for _, line := range p.lines {
			if line.heading {
				headers = append(headers, line.left)
			}
			summary = append(summary, line.left, line.right)
		}
		for _, id := range p.fields {
			if _, ok := udpFlags[id]; ok {
				checks = append(checks, id)
			}
		}
		if !slices.Equal(headers, []string{"Permission scope", "Packet effects", "Important restrictions", "Required acknowledgements"}) ||
			!slices.Equal(checks, r.Preview.Requires) {
			t.Fatalf("width %d: %v %v", width, headers, checks)
		}
		text := strings.Join(strings.Fields(strings.Join(summary, " ")), " ")
		for _, phrase := range []string{r.Preview.Notice, "All on this computer", "Sending socket only", "The app must retry", "No automatic resend or delivery guarantee", udpReason("new_warning")} {
			if strings.Count(text, phrase) != 1 {
				t.Fatalf("width %d: missing or repeated %q in %s", width, phrase, text)
			}
		}
		if strings.Contains(text, "current attachment only") || strings.Contains(text, "gate authorizations ·") {
			t.Fatalf("coded warnings repeated: %s", text)
		}
	}
}
