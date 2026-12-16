package daemon

import (
	"testing"
	"time"
)

func TestRememberedHoldDuringEditorCommit(t *testing.T) {
	for _, op := range []string{"separate", "ask", "block", "same-save", "expired", "replaced", "discarded", "own-rule-removed", "once"} {
		t.Run(op, func(t *testing.T) {
			scope := "application"
			if op == "once" {
				scope = "once"
			}
			x, f, ev := answerUDP(t, scope)
			e := x.e
			var edited int
			if op == "once" {
				y, _, _ := answerUDP(t, "application")
				e.rules = y.e.rules
			}
			if op != "ask" && op != "block" && op != "same-save" {
				r := e.rules[0]
				r.ID = "user:second"
				r.Filter.Application = "other"
				r.Executable = "/opt/other"
				e.rules = append(e.rules, r)
				edited = 1
			}
			r := e.rules[edited]
			r.Action = "block"
			switch op {
			case "ask":
				r.Action = "ask"
			case "same-save":
				r.Action = "allow"
			case "expired":
				*x.now = ev.Deadline
			case "replaced":
				x.ended[f.Local.String()+">"+f.Remote.String()] = true
			case "discarded":
				e.events[f.Key()+"|udp"].discardHeldDatagrams = true
			case "own-rule-removed":
				e.rules = e.rules[1:]
			}
			if _, _, err := e.EditRule(r.ID, "", &r.Version, r, 1000, false, true); err != nil {
				t.Fatal(err)
			}
			want := "drop"
			if op == "separate" {
				want = "allow"
			}
			if s := e.RetainedState(ev.ID, ev.Attribution.Fingerprint); s != want {
				t.Fatalf("got %s, expected %s", s, want)
			}
			*x.now = ev.Deadline.Add(time.Nanosecond)
			if s := e.RetainedState(ev.ID, ev.Attribution.Fingerprint); s != "drop" {
				t.Fatal("old answer escaped", s)
			}
		})
	}
}
