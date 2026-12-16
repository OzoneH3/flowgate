package tui

import (
	"errors"
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
)

func requests(now time.Time) daemon.Response {
	var d model
	d.resetDemo(now)
	return daemon.Response{Version: 1, Generation: "one", ServerTime: now, Events: d.pending[:2:2],
		Permissions: &daemon.Permissions{CanDecide: true}}
}

func TestReviewPinsOneRequest(t *testing.T) {
	now := time.Now()
	for _, key := range []string{"left", "right"} {
		var m model
		r := requests(now)
		m.update(r, now)
		m.key("p", now, false)
		m.key(key, now, false)
		if m.key("enter", now, false) != nil {
			t.Fatal("unpainted choice submitted")
		}
		r.Events[1].Deadline = now.Add(time.Minute)
		m.update(r, now)
		if m.card == nil || m.card.ID != "41" || m.cardIndex() != 1 {
			t.Fatal("reordered card retargeted")
		}
		tx := m.key("enter", now, true)
		if tx == nil {
			t.Fatal("no decision")
		}
		want, final := "allow", "allowed"
		if key == "left" {
			want, final = "block", "blocked"
		}
		q := tx.request
		if q.ID != "41" || q.Generation != "one" || q.Action != want || q.Scope != "once" || q.Operation != "decide" ||
			q.Remember != nil || len(q.EventIDs) != 0 || q.Rule != nil {
			t.Fatalf("unexpected scope: %#v", q)
		}
		if m.key("enter", now, true) != nil {
			t.Fatal("double submit")
		}
		e := tx.event
		e.State = final
		e.Rule = "once:" + q.ID
		m.finish(daemon.Response{Version: 1, Generation: q.Generation, Decision: &e}, nil)
		if !strings.Contains(m.note, "once") || len(m.pending) != 1 || m.pending[0].ID != "42" {
			t.Fatal(m.note)
		}
	}
}

func TestReviewRevocation(t *testing.T) {
	now := time.Now()
	for name, change := range map[string]func(*daemon.Response){
		"restart":             func(r *daemon.Response) { r.Generation = "two" },
		"removed":             func(r *daemon.Response) { r.Events = r.Events[1:] },
		"expired":             func(r *daemon.Response) { r.Events[0].Deadline = now },
		"changed owner":       func(r *daemon.Response) { r.Events[0].Attribution.Owners[0].UID++ },
		"new prefix":          func(r *daemon.Response) { r.Events[0].Attribution.Application.Prefix += "-other" },
		"changed image":       func(r *daemon.Response) { r.Events[0].Attribution.Application.Revision = "new" },
		"changed socket":      func(r *daemon.Response) { r.Events[0].Attribution.Fingerprint = "new" },
		"new endpoint":        func(r *daemon.Response) { r.Events[0].Flow.Local = r.Events[1].Flow.Local },
		"changed scope":       func(r *daemon.Response) { r.Events[0].ScopePreviews["once"] = "different" },
		"repeated ID":         func(r *daemon.Response) { r.Events = append(r.Events, r.Events[0]) },
		"read only":           func(r *daemon.Response) { r.ReadOnly = true },
		"revoked":             func(r *daemon.Response) { r.Permissions.CanDecide = false },
		"missing permissions": func(r *daemon.Response) { r.Permissions = nil },
		"decided elsewhere":   func(r *daemon.Response) { r.Events[0].State = "allowed" },
	} {
		t.Run(name, func(t *testing.T) {
			var m model
			m.update(requests(now), now)
			m.key("p", now, false)
			m.key("right", now, false)
			r := requests(now)
			change(&r)
			m.update(r, now)
			if m.key("enter", now, true) != nil || m.sending != nil {
				t.Fatal("stale answer sent")
			}
		})
	}
}

func TestUncertainReplyDoesNotResubmit(t *testing.T) {
	now := time.Now()
	for _, scenario := range []string{"lost", "generation", "restart", "publication", "ID", "opposite", "other socket", "refused"} {
		t.Run(scenario, func(t *testing.T) {
			var m model
			r := requests(now)
			m.update(r, now)
			m.openCard(0)
			m.choice = 1
			s := m.submit(now)
			e := s.event
			e.Rule = "once:" + e.ID
			e.State = "allowed"
			reply := daemon.Response{Version: 1, Generation: s.request.Generation, Decision: &e}
			var err error
			switch scenario {
			case "lost":
				err = errors.New("EOF")
			case "generation":
				reply.Generation = "other"
			case "restart":
				m.generation = "restarted"
			case "publication":
				reply.ErrorCode, reply.Error = "snapshot_unavailable", "publication failed"
				err = errors.New(reply.Error)
			case "ID":
				e.ID = "42"
			case "opposite":
				e.State = "blocked"
			case "other socket":
				e.Flow.Remote = r.Events[1].Flow.Remote
			case "refused":
				reply.Decision = nil
				reply.Error = "stale"
				err = errors.New("stale")
			}
			m.finish(reply, err)
			if scenario == "refused" {
				if !strings.HasPrefix(m.note, "Not decided") {
					t.Fatal(m.note)
				}
			} else if m.note != "Result unknown · no retry sent" {
				t.Fatal(m.note)
			}
			if scenario == "restart" {
				return
			}
			m.update(r, now)
			m.key("p", now, false)
			m.key("right", now, false)
			if m.key("enter", now, true) != nil {
				t.Fatal("retried")
			}
		})
	}
}

func TestNoImplicitApproval(t *testing.T) {
	now := time.Now()
	for _, mode := range []string{"later", "escape", "read only", "offline", "elapsed", "wider wine", "missing app", "no scope", "switched card"} {
		t.Run(mode, func(t *testing.T) {
			r := requests(now)
			switch mode {
			case "wider wine":
				a := &r.Events[0].Attribution
				a.ReportedWine = &identity.WineConnectionReport{Application: *a.Application, UID: 1000, ExistingConsentOnly: true}
				r.Events[0].Permission = "Loaded image not verified"
				a.Application = nil
			case "missing app":
				r.Events[0].Attribution.Application = nil
			case "no scope":
				r.Events[0].ScopePreviews = nil
			case "elapsed":
				r.Events[0].Deadline = now.Add(time.Second)
			}
			m := model{readOnly: mode == "read only"}
			m.update(r, now)
			m.key("p", now, false)
			if mode != "later" {
				m.key("right", now, false)
			}
			at := now
			switch mode {
			case "elapsed":
				at = at.Add(time.Second)
			case "escape":
				m.key("esc", now, false)
			case "offline":
				m.disconnect("EOF")
			case "switched card":
				m.key("tab", now, false)
			}
			if m.key("enter", at, true) != nil || m.sending != nil {
				t.Fatal("unexpected submission")
			}
			if mode == "wider wine" {
				m.key("right", now, false)
				q := m.key("enter", now, true)
				if q == nil || q.request.Action != "block" {
					t.Fatal("explicit Deny once should remain available")
				}
			}
		})
	}
}
