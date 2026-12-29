package daemon

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

// Return the published offer with its IDs in observation order. The fake clock
// only advances when a test explicitly moves it across a lifecycle boundary.
func pendingBlockGroup(t *testing.T, proto, direction string, n int, rules ...policy.Rule) (*Engine, Request, *time.Time) {
	t.Helper()
	e := New(time.Minute)
	now := time.Now()
	e.Now = func() time.Time { return now }
	e.Resolve, e.ResolveBlockGroup, e.LocalPeer = groupFixture, groupFixture, nil
	e.rules = rules
	q := Request{Version: 1, Operation: "block-group-once", Generation: e.Generation}
	for i := range n {
		v := e.Observe(groupFlow(proto, direction, i), "packet")
		if v.State != "awaiting-decision" {
			t.Fatal("not pending", v.State, v.Reason)
		}
		q.EventIDs = append(q.EventIDs, v.ID)
	}
	if err := e.listReads.publish(e); err != nil {
		t.Fatal(err)
	}
	view, err := e.listReads.read(123, false, now)
	if err != nil || len(view.Events) != n {
		t.Fatal(err, len(view.Events))
	}
	e.offerBlockGroups(e.listReads.published.Load(), view.Events, 123, false)
	for _, v := range view.Events {
		if v.BlockGroupCount != n || v.BlockGroup == "" || (q.BlockGroup != "" && q.BlockGroup != v.BlockGroup) {
			t.Fatal("no common offer", v.ID, v.BlockGroupCount)
		}
		q.BlockGroup = v.BlockGroup
	}
	return e, q, &now
}

func checkBlockMembers(t *testing.T, e *Engine, q Request, want ...string) {
	t.Helper()
	r, err := e.blockGroupOnce(q, 123, false)
	if err != nil || len(r.Members) != len(want) {
		t.Fatal("group submission", err, r)
	}
	applied := 0
	for i, status := range want {
		if status == "blocked" {
			applied++
		}
		if r.Members[i].ID != q.EventIDs[i] || r.Members[i].Status != status {
			t.Fatalf("member %d want %s, got %+v", i, status, r.Members)
		}
	}
	if r.Blocked != applied || r.Skipped != len(want)-applied {
		t.Fatal("wrong totals", r)
	}
}

func TestBlockGroupFreshEvidenceAndBudget(t *testing.T) {
	e, q, now := pendingBlockGroup(t, "udp", "outgoing", 5)
	e.Resolve = func(f identity.Flow) identity.Attribution {
		t.Fatal("packet resolver used for group")
		return identity.Attribution{}
	}
	var calls []string
	e.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
		calls = append(calls, f.Key())
		a := groupFixture(f)
		switch len(calls) {
		case 1:
			a.Fingerprint = "different binding"
		case 2:
			// Even a matching fingerprint cannot override incomplete evidence.
			a.VisibilityComplete = false
		case 3:
			*now = now.Add(2 * time.Second)
		}
		return a
	}
	checkBlockMembers(t, e, q, "changed", "changed", "blocked", "retry", "retry")
	var expected []string
	for i := range 3 {
		expected = append(expected, groupFlow("udp", "outgoing", i).Key())
	}
	if !slices.Equal(calls, expected) {
		t.Fatal("unexpected resolutions", calls)
	}
	for i, want := range []string{"expired", "awaiting-decision", "blocked", "awaiting-decision", "awaiting-decision"} {
		if state := stateOf(e, q.EventIDs[i]); state != want {
			t.Fatal(i, state)
		}
	}
}

func TestBlockGroupChangesDuringCensus(t *testing.T) {
	e, q, now := pendingBlockGroup(t, "tcp", "outgoing", 3)
	// Let the first member expire during the group's first resolver call.
	for _, v := range e.events {
		if v.ID == q.EventIDs[0] {
			v.Deadline = now.Add(time.Second)
		}
	}
	var late Event
	e.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
		if late.ID == "" {
			*now = now.Add(time.Second)
			late = e.Observe(groupFlow("tcp", "outgoing", 9), "packet")
		} else if f.Key() == groupFlow("tcp", "outgoing", 1).Key() {
			if _, err := e.Decide(q.EventIDs[1], "allow", "once", 123, false); err != nil {
				t.Fatal(err)
			}
		}
		return groupFixture(f)
	}
	checkBlockMembers(t, e, q, "expired", "unavailable", "blocked")
	if stateOf(e, q.EventIDs[1]) != "allowed" || stateOf(e, late.ID) != "awaiting-decision" {
		t.Fatal("overrode an independent decision or included a later request")
	}
}

func TestBlockGroupStaleEpochSurvivesSchedulingRefresh(t *testing.T) {
	e, q, _ := pendingBlockGroup(t, "tcp", "outgoing", 2)
	if err := e.SetRules(nil); err != nil {
		t.Fatal(err)
	}
	for i, id := range q.EventIDs {
		v := e.Observe(groupFlow("tcp", "outgoing", i), "packet")
		if v.ID != id || v.queuePolicyEpoch != e.QueuePolicyEpoch() || v.blockEpoch == v.queuePolicyEpoch {
			t.Fatal("cached packet did not exercise separate epochs")
		}
	}
	checkBlockMembers(t, e, q, "changed", "changed")
	for _, id := range q.EventIDs {
		if stateOf(e, id) != "awaiting-decision" {
			t.Fatal("consumed a stale decision")
		}
	}
}

func blockGroupAsk(dir string) policy.Rule {
	return policy.Rule{ID: "ask", Version: 1, Priority: 100, Schema: 2, Action: "ask", Executable: "/opt/app",
		Filter: policy.Filter{Application: "key", Revision: "rev", UID: 123, Direction: dir, Protocol: "*", RemoteAddress: "*"}}
}

func TestBlockGroupRechecksCurrentAsk(t *testing.T) {
	primary := blockGroupAsk("outgoing")
	lower := primary
	lower.ID, lower.Priority, lower.Filter.Protocol = "other", 1, "tcp"
	lower.Expires = time.Now().Add(10 * time.Second)
	e, q, now := pendingBlockGroup(t, "tcp", "outgoing", 2, primary, lower)
	for _, v := range e.events {
		if v.Rule != "ask" || !slices.Equal(v.Conflicts, []string{"ask", "other"}) {
			t.Fatal("expected overlapping rules", v.Rule, v.Conflicts)
		}
	}
	// A lower-priority match can expire without an edit or epoch change.
	*now = lower.Expires
	checkBlockMembers(t, e, q, "changed", "changed")
	e, q, _ = pendingBlockGroup(t, "tcp", "outgoing", 2, primary)
	e.rules[0].Version++
	checkBlockMembers(t, e, q, "changed", "changed")
}

func TestBlockGroupRetainedIncomingUDP(t *testing.T) {
	e, q, _ := pendingBlockGroup(t, "udp", "incoming", 2, blockGroupAsk("incoming"))
	checkBlockMembers(t, e, q, "blocked", "blocked")
	for i, id := range q.EventIDs {
		f := groupFlow("udp", "incoming", i)
		if e.RetainedState(id, f.Key()) != "drop" {
			t.Fatal("earlier datagram retained")
		}
		v := e.Observe(f, "packet")
		if v.ID == id || v.State != "awaiting-decision" || v.AskRule == nil || v.AskRule.ID != "ask" {
			t.Fatal("later datagram should prompt separately", v)
		}
		if _, err := e.Decide(v.ID, "allow", "once", 123, false); err != nil {
			t.Fatal(err)
		}
		if e.RetainedState(v.ID, f.Key()) != "allow" || e.RetainedState(id, f.Key()) != "drop" {
			t.Fatal("decisions crossed datagrams")
		}
	}
	checkBlockMembers(t, e, q, "unavailable", "unavailable")
}

func TestBlockGroupConcurrentReplayAndAudit(t *testing.T) {
	e, q, _ := pendingBlockGroup(t, "tcp", "incoming", 8)
	path := filepath.Join(t.TempDir(), "decisions.db")
	log, err := decisionlog.Open(path, e.Generation, e.Mode, true)
	if err != nil {
		t.Fatal(err)
	}
	e.Decisions = log
	for _, v := range e.List(123, false) {
		e.RecordPacketOutcome(v, VerdictHeld, nil)
	}
	start := make(chan struct{})
	type outcome struct {
		r   *BlockGroupResult
		err error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() { <-start; r, err := e.blockGroupOnce(q, 123, false); results <- outcome{r, err} }()
	}
	close(start)
	a, b := <-results, <-results
	rs := records(t, e, log, path)
	if a.err != nil || b.err != nil || a.r.Blocked+b.r.Blocked != 8 || a.r.Skipped+b.r.Skipped != 8 {
		t.Fatal(a, b)
	}
	pending, final := map[string]int{}, map[string]int{}
	for _, r := range rs {
		switch r.Kind {
		case "pending":
			pending[r.RequestID]++
		case "final":
			if r.Decision.Source != "user" || r.Decision.Action != "block" || r.Decision.Scope != "once" || r.Decision.DecidedByUID == nil || *r.Decision.DecidedByUID != 123 || r.Verdict.State != "deferred" {
				t.Fatal("incorrect audit", r)
			}
			final[r.RequestID]++
		}
	}
	for i, id := range q.EventIDs {
		if pending[id] != 1 || final[id] != 1 || e.RetainedState(id, groupFlow("tcp", "incoming", i).Key()) != "drop" {
			t.Fatal(id, pending, final)
		}
	}
}
