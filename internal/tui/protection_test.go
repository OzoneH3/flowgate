package tui

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
)

func protectionList(state, profile, desired, cleanup string) daemon.Response {
	return daemon.Response{
		Version: 1, Generation: "one", Mode: "host-monitor", BackendMode: "daemon-monitor",
		ReadOnly: true, Capabilities: []string{daemon.ProtectionCapability},
		Protection:  &daemon.ProtectionStatus{State: state, Profile: profile, DesiredMode: desired, Cleanup: cleanup},
		Enforcement: &daemon.EnforcementStatus{State: state, Profile: profile},
	}
}

func TestProtectionHeaderAndSettings(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		state, profile, desired, cleanup, want string
	}{
		{"active", "both", "both", "pending", "Active · both ways"},
		{"active", "incoming", "incoming", "pending", "Active · incoming only"},
		{"active", "", "both", "pending", unconfirmed},
		{"active", "other", "both", "pending", unconfirmed},
		{"active", "both", "both", "unconfirmed", unconfirmed},
		{"active", "both", "both", "", unconfirmed},
		{"starting", "both", "both", "pending", "Protection starting"},
		{"stopping", "both", "monitoring", "pending", "Protection stopping"},
		{"failed", "both", "monitoring", "confirmed", "Protection failed"},
		{"degraded", "both", "both", "unconfirmed", "Protection degraded"},
		{"stopped", "incoming", "monitoring", "confirmed", "Monitoring only"},
		{"stopped", "both", "monitoring", "not_needed", "Monitoring only"},
		{"stopped", "both", "both", "confirmed", "Protection stopped"},
		{"stopped", "both", "monitoring", "unconfirmed", "Cleanup incomplete"},
		{"stopped", "both", "monitoring", "pending", "Cleanup incomplete"},
		{"stopped", "both", "monitoring", "", unconfirmed},
		{"other", "both", "both", "confirmed", unconfirmed},
	} {
		t.Run(tt.state+"-"+tt.profile+"-"+tt.cleanup, func(t *testing.T) {
			r := protectionList(tt.state, tt.profile, tt.desired, tt.cleanup)
			r.Protection.ReasonCode = "fixture"
			var m model
			m.update(r, now)
			for _, size := range [][2]int{{minWidth, minHeight}, {100, 25}} {
				s, _ := m.render(size[0], size[1], now)
				if header := strings.SplitN(plain(s), "\n", 2)[0]; !strings.Contains(header, tt.want) {
					t.Fatalf("want %q in %q", tt.want, header)
				}
			}
			m.key("6", now, false)
			items := m.buildPage(now).items
			i := slices.IndexFunc(items, func(v item) bool { return v.id == "daemon" })
			if i < 0 || items[i].value != tt.want || !slices.Contains(items[i].lines, tt.want) {
				t.Fatalf("Settings protection entry differs from header: %v", items)
			}
			if tt.state == "degraded" && !slices.Contains(items[i].lines, "Cleanup incomplete · Reason fixture") {
				t.Fatal(items[i].lines)
			}
		})
	}
}

func TestProtectionIncompleteAndLegacy(t *testing.T) {
	now := time.Now()
	check := func(r daemon.Response, want string) {
		t.Helper()
		if got := protection(r, now).mode; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	r := protectionList("active", "both", "both", "pending")
	r.Enforcement.Profile = "incoming"
	check(r, unconfirmed)
	r.Enforcement.State = "degraded"
	check(r, unconfirmed)
	r.Protection = nil
	r.Enforcement.State = "active"
	check(r, unconfirmed)
	r.Capabilities = nil
	check(r, "Active · incoming only")
	r.Enforcement.Profile = ""
	check(r, "Active · scope unknown")
	r.Enforcement.StopsAt = now
	check(r, unconfirmed)
	r.Enforcement = nil
	check(r, "Status unsupported")
	r.Mode = "daemon-monitor"
	check(r, "Status unsupported")
}

func TestBoundedProtectionCannotOutliveEvaluation(t *testing.T) {
	now := time.Now()
	r := protectionList("stopped", "incoming", "monitoring", "pending")
	r.Protection.ReasonCode = "evaluation_active"
	r.Enforcement.State = "active"
	if got := protection(r, now).mode; got != unconfirmed {
		t.Fatal(got)
	}
	r.Evaluation = &daemon.EvaluationStatus{State: "active", Profile: "incoming", Cleanup: "pending"}
	if got := protection(r, now).mode; got != unconfirmed {
		t.Fatal(got)
	}
	r.Evaluation.StopsAt = now.Add(time.Second)
	r.Enforcement.StopsAt = r.Evaluation.StopsAt
	var m model
	m.update(r, now)
	if m.mode != "Active · incoming only" {
		t.Fatal(m.mode)
	}
	m.expire(r.Evaluation.StopsAt)
	if !m.live || m.mode != unconfirmed {
		t.Fatal("an elapsed deadline confirms neither protection nor monitoring")
	}
}

func TestProtectionSnapshotAge(t *testing.T) {
	now := time.Now()
	for _, delay := range []string{"request", "snapshot"} {
		t.Run(delay, func(t *testing.T) {
			r := protectionList("active", "both", "both", "pending")
			v := result{query: daemon.Request{Operation: "list"}, reply: r, started: now}
			if delay == "request" {
				v.started = now.Add(-3 * time.Second)
			} else {
				v.reply.SnapshotAt = now.Add(-3 * time.Second)
			}
			var m model
			var c client
			c.apply(&m, v, now)
			if m.mode != "Active · both ways" {
				t.Fatal(m.mode)
			}
			m.expire(now.Add(1100 * time.Millisecond))
			if m.mode != unconfirmed {
				t.Fatal("late list extended status freshness", m.mode)
			}
		})
	}
}

func TestProtectionDisconnectAndGenerationConflict(t *testing.T) {
	now := time.Now()
	r := protectionList("active", "both", "both", "pending")
	pending := requests(now)
	r.Mode, r.ReadOnly, r.Permissions, r.Events = "daemon-monitor", false, pending.Permissions, pending.Events
	var m model
	var c client
	list := result{query: daemon.Request{Operation: "list"}, reply: r, started: now}
	offline := result{query: list.query, err: errors.New("unavailable"), started: now}
	checkOffline := func() {
		t.Helper()
		s, _ := m.render(minWidth, minHeight, now)
		if m.live || m.mode != "" || m.card != nil || len(m.pending) != 0 || !strings.Contains(plain(s), "DISCONNECTED") {
			t.Fatal(plain(s))
		}
	}
	c.apply(&m, offline, now)
	checkOffline()
	c.apply(&m, list, now)
	m.openCard(0)
	c.apply(&m, offline, now)
	checkOffline()
	c.apply(&m, list, now)
	m.openCard(0)
	if m.mode != "Active · both ways" || m.card == nil {
		t.Fatal("no current review")
	}
	conflict := result{query: daemon.Request{Operation: "decision-preview", Generation: "one", ID: m.card.ID},
		reply: daemon.Response{Version: 1, Generation: "two", ErrorCode: "generation_conflict", Error: "Daemon changed"}}
	hint := conflict
	hint.query.Operation = "pending-wait"
	c.apply(&m, hint, now)
	if !m.live || m.card == nil {
		t.Fatal("a wake hint invalidated the current list")
	}
	c.reading = true
	c.apply(&m, conflict, now)
	checkOffline()
	c.apply(&m, list, now) // Older list already in flight.
	checkOffline()
	list.reply = protectionList("stopped", "incoming", "monitoring", "confirmed")
	list.reply.Generation = "two"
	c.apply(&m, list, now)
	c.apply(&m, conflict, now) // Late response to a previous generation.
	if !m.live || m.mode != "Monitoring only" || m.card != nil {
		t.Fatal("fresh generation did not replace the old review and status")
	}
	list.reply = protectionList("active", "incoming", "incoming", "pending")
	list.reply.Generation = "two"
	c.apply(&m, list, now)
	if m.mode != "Active · incoming only" {
		t.Fatal(m.mode)
	}
}
