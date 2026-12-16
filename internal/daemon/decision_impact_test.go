package daemon

import (
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

func TestDecisionImpactScopeAndSettlement(t *testing.T) {
	for _, action := range []string{"allow", "block"} {
		t.Run(action, func(t *testing.T) {
			x := newQueueFixture(t)
			e, p := x.e, x.proc(11, "10", 1000)
			_, current := x.flow(t, p, "udp", "10.0.0.1:50001", "192.0.2.1:443", "first")
			_, sibling := x.flow(t, p, "udp", "10.0.0.1:50002", "192.0.2.1:444", "second")
			_, other := x.flow(t, p, "udp", "10.0.0.1:50003", "192.0.2.2:443", "peer")
			_, tcp := x.flow(t, p, "tcp", "10.0.0.1:50004", "192.0.2.1:443", "tcp")
			_, foreign := x.flow(t, x.proc(12, "13", 1001), "udp", "10.0.0.1:50005", "192.0.2.1:443", "foreign")
			resolve := e.Resolve
			calls := 0
			e.Resolve = func(f identity.Flow) identity.Attribution {
				calls++
				return resolve(f)
			}
			preview := func(keep RememberFields, want int) DecisionPreview {
				t.Helper()
				calls = 0
				v, err := e.previewDecision(e.Generation, current.ID, action, "application", "any", e.Zones.Revision, 1000, false, true, RememberOptions{&keep, 600})
				if err != nil || v.MatchingPending != want || calls != 1 || len(e.rules) != 0 {
					t.Fatalf("matches=%d want=%d resolutions=%d err=%v", v.MatchingPending, want, calls, err)
				}
				return v
			}
			preview(RememberFields{Address: true, Protocol: true, Port: true}, 1)
			preview(RememberFields{Port: true}, 3)
			preview(RememberFields{}, 4)
			v := preview(RememberFields{Address: true, Protocol: true}, 2)
			commit := func() (bool, []SettledRequest, error) {
				_, _, replay, settled, err := e.DecideReviewedSettled(e.Generation, current.ID, action, v.Scope, "any", v.ZoneRevision, v.Token, 1000, false, RememberOptions{&v.Remember, 600})
				return replay, settled, err
			}
			replay, settled, err := commit()
			if err != nil || replay || len(settled) != 1 || settled[0].ID != sibling.ID || settled[0].State != stateOf(e, current.ID) {
				t.Fatal(replay, settled, err)
			}
			for _, req := range []Event{other, tcp, foreign} {
				if stateOf(e, req.ID) != "awaiting-decision" {
					t.Fatal("unrelated request lost", req.ID)
				}
			}
			if replay, settled, err = commit(); err != nil || !replay || len(settled) != 1 || len(e.rules) != 1 {
				t.Fatal("settlement changed on replay", replay, settled, err)
			}
		})
	}
}

func TestDecisionImpactChangedBeforeCommit(t *testing.T) {
	for _, change := range []string{"arrival", "answered", "expired", "replaced", "unrelated", "legacy"} {
		t.Run(change, func(t *testing.T) {
			x := newQueueFixture(t)
			e, p := x.e, x.proc(11, "10", 1000)
			writes := 0
			e.SaveRules = func([]policy.Rule) error { writes++; return nil }
			_, sibling := x.flow(t, p, "udp", "10.0.0.1:50002", "192.0.2.1:443", "second")
			*x.now = x.now.Add(e.Timeout - time.Second)
			_, current := x.flow(t, p, "udp", "10.0.0.1:50001", "192.0.2.1:443", "first")
			preview := func(want int) DecisionPreview {
				t.Helper()
				v, err := e.previewDecision(e.Generation, current.ID, "block", "persistent", "any", e.Zones.Revision, 1000, false, change != "legacy")
				if err != nil || v.MatchingPending != want {
					t.Fatalf("preview matched %d, want %d, err=%v", v.MatchingPending, want, err)
				}
				return v
			}
			commit := func(v DecisionPreview) error {
				_, _, _, err := e.DecideReviewed(e.Generation, current.ID, "block", v.Scope, "any", v.ZoneRevision, v.Token, 1000, false)
				return err
			}
			n := 2
			if change == "legacy" {
				n = 0
			}
			v := preview(n)
			switch change {
			case "expired":
				*x.now = x.now.Add(2 * time.Second)
				n--
			case "answered", "replaced":
				if _, err := e.Decide(sibling.ID, "block", "once", 1000, false); err != nil {
					t.Fatal(err)
				}
				n--
			}
			switch change {
			case "arrival", "replaced", "legacy":
				x.flow(t, p, "udp", "10.0.0.1:50003", "192.0.2.1:443", "third")
				n++
			case "unrelated":
				x.flow(t, p, "udp", "10.0.0.1:50003", "192.0.2.2:443", "third")
			}
			if change != "legacy" && change != "unrelated" {
				if err := commit(v); err == nil || errCode(err) != "impact_changed" || writes != 0 || stateOf(e, current.ID) != "awaiting-decision" {
					t.Fatal("stale preview allowed", err, writes)
				}
				if _, err := e.DecisionStatus(e.Generation, v.Token, 1000, false); err == nil {
					t.Fatal("stale token was retained")
				}
				v = preview(n)
			}
			if err := commit(v); err != nil || writes != 1 {
				t.Fatal(err, writes)
			}
		})
	}
}

func TestDecisionImpactDoesNotAuthorizeMatchingRequest(t *testing.T) {
	x := newQueueFixture(t)
	e, p := x.e, x.proc(11, "10", 1000)
	_, current := x.flow(t, p, "udp", "10.0.0.1:50001", "192.0.2.1:443", "first")
	f, sibling := x.flow(t, p, "udp", "10.0.0.1:50002", "192.0.2.1:443", "second")
	v, err := e.previewDecision(e.Generation, current.ID, "allow", "application", "any", e.Zones.Revision, 1000, false, true)
	if err != nil || v.MatchingPending != 2 {
		t.Fatal(v.MatchingPending, err)
	}
	x.ended[f.Local.String()+">"+f.Remote.String()] = true
	got, _, _, settled, err := e.DecideReviewedSettled(e.Generation, current.ID, "allow", v.Scope, "any", v.ZoneRevision, v.Token, 1000, false)
	if err != nil || got.State != "allowed" || len(settled) != 1 || settled[0].ID != sibling.ID || settled[0].State == "allowed" {
		t.Fatalf("scope match was used as authority: %s %+v %v", got.State, settled, err)
	}
}

func TestDecisionEffectsDescribeActualQueue(t *testing.T) {
	for _, tc := range []struct {
		direction, action, scope, effect, retained string
	}{
		{"outgoing", "allow", "once", QueueFutureOnly, "drop"},
		{"outgoing", "block", "once", QueueDiscard, "drop"},
		{"incoming", "allow", "once", QueueRecheck, "allow"},
		{"incoming", "block", "once", QueueReprompt, "drop"},
		{"outgoing", "allow", "application", QueueRecheck, "allow"},
		{"outgoing", "block", "persistent", QueueDiscard, "drop"},
	} {
		t.Run(tc.direction+"/"+tc.scope+"/"+tc.action, func(t *testing.T) {
			x := newQueueFixture(t)
			e, p := x.e, x.proc(11, "10", 1000)
			f, err := identity.ParseFlow("udp", tc.direction, "10.0.0.1:50001", "192.0.2.1:443")
			if err != nil {
				t.Fatal(err)
			}
			a := whileAttribution(p, "app", "rev", "/opt/app")
			x.owners[f.Local.String()+">"+f.Remote.String()] = a
			e.rules = []policy.Rule{{ID: "ask", Version: 1, Schema: 2, Action: "ask", Executable: "/opt/app",
				Filter: policy.Filter{Application: "app", Revision: "rev", UID: 1000, Direction: tc.direction, Protocol: "*", RemoteAddress: "*"}}}
			pending := e.Observe(f, "one")
			d := pending.DecisionEffects
			if d == nil || d.OnceWindowSeconds != int64(OnceWindow/time.Second) {
				t.Fatal("missing decision effects", d)
			}
			allow, block := d.AllowOnce, d.BlockOnce
			if tc.scope != "once" {
				allow, block = d.AllowRemember, d.BlockRemember
			}
			if tc.action == "allow" && allow != tc.effect || tc.action == "block" && block != tc.effect {
				t.Fatal("wrong effect", d)
			}
			out, err := e.Decide(pending.ID, tc.action, tc.scope, 1000, false)
			if err != nil || e.RetainedState(pending.ID, a.Fingerprint) != tc.retained {
				t.Fatal("retained packet disagrees with effect", err)
			}
			if tc.scope == "once" && !out.Deadline.Equal(x.now.Add(OnceWindow)) {
				t.Fatal("wrong window")
			}
		})
	}
}
