package daemon

import (
	"encoding/json"
	"errors"
	"flowgate/internal/policy"
	"flowgate/internal/store"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func waitMutation(t *testing.T, path string, q Request) *MutationReceipt {
	t.Helper()
	status := Request{Version: 1, Operation: "mutation-status", Generation: q.Generation, MutationID: q.MutationID}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		r := callResponse(path, status)
		if r.MutationReceipt != nil && r.MutationReceipt.State == "completed" {
			return r.MutationReceipt
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("missing completed receipt")
	return nil
}

func mutationResultFor(t *testing.T, receipt *MutationReceipt) mutationResult {
	t.Helper()
	if receipt == nil || receipt.State != "completed" {
		t.Fatal(receipt)
	}
	var result mutationResult
	if err := json.Unmarshal(receipt.Result, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestMutationReplyAfterRequestReadDeadline(t *testing.T) {
	t.Parallel()
	var writes atomic.Int32
	a, _, _, _ := observedAPI(t, func(e *Engine, s *store.Store) {
		e.SaveRules = func(rules []policy.Rule) error {
			writes.Add(1)
			if err := s.Replace(rules); err != nil {
				return err
			}
			// A committed save can finish after the request read budget.
			time.Sleep(apiIOTimeout + 50*time.Millisecond)
			return nil
		}
	})
	draft := observedDraft("outgoing")
	draft.Action = "ask"
	q := saveRequest(a, requirePreview(t, a, draft), draft)
	q.MutationID = "aba12345aba12345aba12345aba12345"
	reply, err := Call(a.path, q)
	receipt := waitMutation(t, a.path, q)
	saved := mutationResultFor(t, receipt).SavedRule
	if err != nil || saved == nil || reply.Replayed || !reflect.DeepEqual(reply.SavedRule, saved) {
		t.Fatalf("direct reply %v, error %v, receipt %s", reply.SavedRule, err, receipt.Result)
	}
	if rows, err := a.s.Load(); err != nil || len(rows) != 1 || rows[0].ID != saved.ID || writes.Load() != 1 {
		t.Fatalf("writes=%d rows=%v error=%v", writes.Load(), rows, err)
	}
}

func TestMutationReceiptReconcilesDisconnectedCreation(t *testing.T) {
	a, _, _, _ := observedAPI(t)
	draft := observedDraft("incoming")
	p := requirePreview(t, a, draft)
	if r := callResponse(a.path, saveRequest(a, p, draft)); r.SavedRule == nil {
		t.Fatal(r)
	}
	// Legacy creation from a saved basis has no preview token. Repeating the
	// same request without an id would allocate a second ID.
	candidate := p.Rule
	candidate.Filter.Direction = "outgoing"
	q := Request{Version: 1, Operation: "rule-save", Generation: a.e.Generation,
		MutationID: "11111111111111111111111111111111", BasisRuleID: p.Rule.ID, Rule: &candidate}
	c, err := net.Dial("unix", a.path)
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewEncoder(c).Encode(q)
	c.Close() // deliberately discard the reply
	if err != nil {
		t.Fatal(err)
	}
	receipt := waitMutation(t, a.path, q)
	got := mutationResultFor(t, receipt)
	if got.Error != "" || got.SavedRule == nil || got.SavedRule.Filter.Direction != "outgoing" {
		t.Fatal(string(receipt.Result))
	}
	replay := callResponse(a.path, q)
	if !replay.Replayed || replay.MutationReceipt == nil || !reflect.DeepEqual(receipt, replay.MutationReceipt) {
		t.Fatal(replay)
	}
	candidate.Action = "allow"
	assertCode(t, callResponse(a.path, q), "mutation_conflict")
	if rows, err := a.s.Load(); err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}

	ordinary := Response{PeerUID: uint32(os.Getuid()) + 1}
	_, _ = a.e.beginMutation(Request{Version: 1, Operation: "mutation-status", Generation: q.Generation, MutationID: q.MutationID}, &ordinary, false)
	if ordinary.ErrorCode != "not_found" || ordinary.MutationReceipt != nil {
		t.Fatal(ordinary)
	}
	q.Generation = "formerly-running"
	assertCode(t, callResponse(a.path, q), "generation_conflict")
}

func TestApplicationRuleDeleteByExactSnapshot(t *testing.T) {
	a := newDeleteAPI(t)
	first := a.rule
	second := first
	second.ID, second.Filter.Direction = "other-direction", "incoming"
	if first.Filter.Direction == "incoming" {
		second.Filter.Direction = "outgoing"
	}
	other := first
	other.ID, other.Filter.Application = "other-application", "other-app"
	forward := first
	forward.ID = "added-after-selection"
	rules := append(a.e.Rules(uint32(os.Getuid()), true), second, other, forward)
	if err := a.e.SetRules(rules); err != nil {
		t.Fatal(err)
	}
	if err := a.s.Replace(rules); err != nil {
		t.Fatal(err)
	}
	q := Request{Version: 1, Operation: "application-rule-delete", Generation: a.e.Generation,
		ApplicationRuleDelete: &ApplicationRuleDelete{Application: first.Filter.Application, UID: &first.Filter.UID,
			Rules: []ApplicationRuleRef{{first.ID, &first.Version}, {second.ID, nil}}}}
	assertCode(t, callResponse(a.path, q), "invalid_request")
	stale := second.Version + 1
	q.ApplicationRuleDelete.Rules[1].Version = &stale
	assertCode(t, callResponse(a.path, q), "version_conflict")
	q.ApplicationRuleDelete.Rules[1] = ApplicationRuleRef{other.ID, &other.Version}
	assertCode(t, callResponse(a.path, q), "invalid_target")
	roPath := a.path + ".ro"
	ro, err := Serve(roPath, a.e, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	q.ApplicationRuleDelete.Rules[1] = ApplicationRuleRef{second.ID, &second.Version}
	q.MutationID = "22222222222222222222222222222222"
	assertCode(t, callResponse(roPath, q), "read_only")
	if rows, err := a.s.Load(); err != nil || len(rows) != len(rules) {
		t.Fatal(rows, err)
	}
	want := []DeletedRule{{first.ID, first.Version}, {second.ID, second.Version}}
	r := callResponse(a.path, q)
	if r.Error != "" || !reflect.DeepEqual(r.DeletedRules, want) {
		t.Fatal(r)
	}
	if got := mutationResultFor(t, waitMutation(t, a.path, q)); !reflect.DeepEqual(got.DeletedRules, want) {
		t.Fatal(got)
	}
	r = callResponse(a.path, q)
	if !r.Replayed || r.Error != "" {
		t.Fatal(r)
	}
	if rows, err := a.s.Load(); err != nil || len(rows) != 2 || rows[0].ID != forward.ID || rows[1].ID != other.ID {
		t.Fatal(rows, err)
	}
}

func TestRuleToggleReturnsConditionalResult(t *testing.T) {
	a := newDeleteAPI(t)
	q := a.deleteRequest()
	q.Operation, q.Action = "rule", "disable"
	q.MutationID = "33333333333333333333333333333333"
	r := callResponse(a.path, q)
	if r.SavedRule == nil || r.SavedRule.ID != q.ID || !r.SavedRule.Disabled || r.SavedRule.Version != *q.ExpectedVersion+1 {
		t.Fatal(r)
	}
	if got := mutationResultFor(t, r.MutationReceipt); got.SavedRule == nil || got.SavedRule.Version != r.SavedRule.Version {
		t.Fatal(got)
	}
	q.Action = "enable"
	q.MutationID = ""
	assertCode(t, callResponse(a.path, q), "version_conflict")
	q.ExpectedVersion = &r.SavedRule.Version
	r = callResponse(a.path, q)
	if r.SavedRule == nil || r.SavedRule.Disabled {
		t.Fatal(r)
	}
}

func TestApplicationRuleDeleteStoreErrorIsAtomic(t *testing.T) {
	a := newDeleteAPI(t, func(e *Engine, _ *store.Store) {
		e.SaveRules = func([]policy.Rule) error { return errors.New("fixture storage failure") }
	})
	r := a.rule
	q := Request{Version: 1, Operation: "application-rule-delete", Generation: a.e.Generation,
		ApplicationRuleDelete: &ApplicationRuleDelete{Application: r.Filter.Application, UID: &r.Filter.UID,
			Rules: []ApplicationRuleRef{{r.ID, &r.Version}}}}
	assertCode(t, callResponse(a.path, q), "persistence_failed")
	if rows := a.e.Rules(uint32(os.Getuid()), true); len(rows) != 1 {
		t.Fatal(rows)
	}
}

func TestOnceReceiptScopeAndBoundedLifetime(t *testing.T) {
	x := newQueueFixture(t)
	owner := x.proc(42, "10", 1000)
	_, event := x.flow(t, owner, "tcp", "10.0.0.1:40001", "192.0.2.1:443", "seq")
	q := Request{Version: 1, Operation: "decide", Generation: x.e.Generation, ID: event.ID, Action: "allow", Scope: "once", MutationID: "once:" + event.ID + ":allow:" + randomID()}
	status := Request{Version: 1, Operation: "mutation-status", Generation: q.Generation, MutationID: q.MutationID}
	read := func(req Request, uid uint32, readonly bool) Response {
		t.Helper()
		r := Response{PeerUID: uid, ReadOnly: readonly}
		handled, _ := x.e.beginMutation(req, &r, false)
		if !handled {
			t.Fatal("expected lookup or refusal", req.Operation)
		}
		return r
	}
	if read(status, 1000, false).ErrorCode != "not_found" {
		t.Fatal("premature receipt")
	}
	r := Response{PeerUID: 1000}
	handled, entry := x.e.beginMutation(q, &r, false)
	if handled || entry == nil {
		t.Fatal(r)
	}
	decision, err := x.e.Decide(event.ID, "allow", "once", 1000, false)
	if err != nil {
		t.Fatal(err)
	}
	r.Decision = &decision
	x.e.completeMutation(entry, &r)
	if got := read(status, 1000, false); got.MutationReceipt == nil || string(got.MutationReceipt.Result) != `{"id":"`+event.ID+`","state":"allowed"}` {
		t.Fatal(got)
	}
	if !read(q, 1000, false).Replayed || read(status, 1001, false).ErrorCode != "not_found" || read(status, 1000, true).ErrorCode != "read_only" {
		t.Fatal("incorrect receipt authority")
	}
	for _, change := range []func(*Request){
		func(q *Request) { q.ID = randomID() },
		func(q *Request) { q.Action = "block" },
		func(q *Request) { q.Scope = "persistent" },
		func(q *Request) { q.Operation = "rule-save" },
	} {
		other := q
		change(&other)
		if read(other, 1000, false).ErrorCode != "mutation_conflict" {
			t.Fatal("retargeted receipt", other)
		}
	}
	stale := status
	stale.Generation = "old"
	if read(stale, 1000, false).ErrorCode != "generation_conflict" {
		t.Fatal("cross-generation lookup")
	}
	for range len(x.e.mutationReceipts.once) {
		other := q
		other.ID = randomID()
		other.MutationID = "once:" + other.ID + ":allow:" + randomID()
		r := Response{PeerUID: 1000}
		_, entry := x.e.beginMutation(other, &r, false)
		r.Decision = &Event{ID: other.ID, State: "allowed"}
		x.e.completeMutation(entry, &r)
	}
	if read(status, 1000, false).ErrorCode != "not_found" || len(x.e.mutationReceipts.entries) != 0 || x.e.mutationReceipts.bytes != 0 {
		t.Fatal("Once history not bounded independently")
	}
	if _, err = x.e.Decide(event.ID, "allow", "once", 1000, false); err == nil {
		t.Fatal("eviction rearmed spent event")
	}
}
