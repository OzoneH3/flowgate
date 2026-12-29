//go:build socketprototype && linux && cgo

package phasea

import (
	"testing"

	udp "flowgate/internal/temporaryudp"
)

func TestTemporaryUDPEvidenceRequiresExactConsumedTicket(t *testing.T) {
	key := binding{Flow: flow{Local: 3, Peer: 4, Iface: 7, Sport: 15, Dport: 16}, Epoch: 9}
	v := verification{item: 55, mark: 4, key: key}
	event := kernelEvent{Flow: key.Flow, Epoch: key.Epoch, Ticket: v.mark, Direction: 1, Trace: v.item}
	if !v.matches(event) {
		t.Fatal("missing matching outgoing sample")
	}
	for _, change := range []func(*kernelEvent){
		func(e *kernelEvent) { e.Trace = 0 },
		func(e *kernelEvent) { e.Trace++ },
		func(e *kernelEvent) { e.Direction = 2 },
		func(e *kernelEvent) { e.Ticket++ },
		func(e *kernelEvent) { e.Flow.Peer++ },
		func(e *kernelEvent) { e.Flow.Sport++ },
		func(e *kernelEvent) { e.Flow.Iface++ },
		func(e *kernelEvent) { e.Epoch++ },
	} {
		other := event
		change(&other)
		if v.matches(other) {
			t.Fatalf("unrelated sample %+v", other)
		}
	}
	v.reply = true
	if v.matches(event) {
		t.Fatal("outgoing is not a reply")
	}
	event.Direction = 2
	if !v.matches(event) {
		t.Fatal("missing matching reply sample")
	}
	v.item = 0
	event.Trace = 0
	if v.matches(event) {
		t.Fatal("unmarked packet cannot supply evidence")
	}
}

func TestTemporaryUDPConcurrentWaitAndBoundedHistory(t *testing.T) {
	g := &gate{temporary: true}
	read := func(op string, after string) udp.Result {
		var r udp.Result
		g.historyLocked(op, udp.Request{After: after}, &r)
		return r
	}
	a, b := read("wait", "0"), read("wait", "0")
	if a.Wait == nil || b.Wait == nil || a.Wait != b.Wait {
		t.Fatal("lost listener registration")
	}
	g.notifyLocked(udp.Outcome{Code: "review_created"})
	for _, signal := range []<-chan struct{}{a.Wait, b.Wait} {
		select {
		case <-signal:
		default:
			t.Fatal("listener was not notified")
		}
	}
	next := read("wait", "0")
	if next.Notification == nil || next.Notification.Code != "review_created" || next.Next != "1" || next.More || next.Gap {
		t.Fatal(next)
	}
	if r := read("wait", "2"); r.ErrorCode != "invalid_cursor" {
		t.Fatal(r)
	}
	for range udp.MaxOutcomes + 6 {
		g.notifyLocked(udp.Outcome{Code: "packet_refused"})
	}
	cursor := "0"
	n := 0
	for {
		r := read("outcomes", cursor)
		if r.Gap != (cursor == "0") || len(r.Outcomes) > udp.PageSize || len(r.Outcomes) == 0 {
			t.Fatal(r)
		}
		for _, v := range r.Outcomes {
			n++
			if v.Sequence != dec(uint64(n+7)) || v.Code != "packet_refused" {
				t.Fatal(v)
			}
		}
		cursor = r.Next
		if !r.More {
			break
		}
	}
	if n != udp.MaxOutcomes || cursor != dec(g.ui.seq) || read("wait", cursor).Wait == nil {
		t.Fatal(n, cursor)
	}
}

func TestTemporaryUDPReceiptSubjectAndOneShotFailure(t *testing.T) {
	user := udp.Principal{UID: 900, Generation: "go1", Ready: true}
	otherUID, otherGen := user, user
	otherUID.UID++
	otherGen.Generation = "go2"
	const token = "test"
	g := &gate{temporary: true}
	g.ui.previews = map[string]plan{token: {subject: user, until: now() + previewLife}}
	run := func(op string, p udp.Principal) udp.Result {
		var r udp.Result
		g.resolveLocked(op, udp.Request{}, token, p, "", &r)
		return r
	}
	for _, p := range []udp.Principal{otherUID, otherGen} {
		if r := run("confirm", p); r.ErrorCode != "preview_unavailable" || r.Receipt != nil {
			t.Fatal(r)
		}
	}
	if r := run("confirm", user); r.ErrorCode != "acknowledgement_required" || r.Receipt == nil || r.Receipt.Code != "permission_refused" || r.Replayed {
		t.Fatal(r)
	}
	if r := run("confirm", user); !r.Replayed || r.ErrorCode != "acknowledgement_required" || g.ui.seq != 1 {
		t.Fatal(r)
	}
	if r := run("receipt", user); r.ErrorCode != "" || r.Receipt.Reason != "acknowledgement_required" || r.Replayed {
		t.Fatal(r)
	}
	for _, p := range []udp.Principal{otherUID, otherGen} {
		if r := run("receipt", p); r.ErrorCode != "receipt_unknown" || r.Receipt != nil {
			t.Fatal(r)
		}
	}
	g.pruneLocked(g.ui.receipts[token].until)
	if r := run("receipt", user); r.ErrorCode != "receipt_unknown" {
		t.Fatal(r)
	}
}

func TestTemporaryUDPPeerWindowAndTerminalReview(t *testing.T) {
	w := &reviewWindow{Question: Question{ID: 5, Mode: "retained", Peers: []string{"192.0.2.1", "192.0.2.2"}, Held: 2, FirstCutoff: 70, End: 200}}
	g := &gate{temporary: true, interactive: interactive{window: w}}
	q := udp.Request{Kind: "answer", Target: "exact", Peer: w.Peers[1], DurationMS: udp.DefaultDurationMS}
	v := g.describeLocked(q, 35)
	if v.Original != "peer-window-unknown" || v.FirstCutoffNS != "0" || !v.RetryRequired {
		t.Fatal(v)
	}
	q.Target = "one-port"
	q.Peer = ""
	v = g.describeLocked(q, 35)
	if v.Original != "first-window-open" || v.FirstCutoffNS != "70" || v.RetryRequired {
		t.Fatal(v)
	}
	v = g.describeLocked(q, 70)
	if v.Original != "original-window-ended" || v.FirstCutoffNS != "0" || !v.RetryRequired {
		t.Fatal(v)
	}
	g.closeReviewLocked("declined", "operator_declined")
	if g.window != nil || g.ui.closed[0].view.Retained != 0 || len(g.ui.closed[0].view.Actions) != 0 || g.ui.events[0].Code != "permission_declined" {
		t.Fatal(g.ui.closed[0])
	}
	g.pruneLocked(g.ui.closed[0].until)
	if g.ui.closed[0].view.ID != "" {
		t.Fatal("expired inspection still available")
	}
}

func TestTemporaryUDPScopeSnapshot(t *testing.T) {
	g := &gate{}
	stored := udp.Scope{Target: "exact", Peer: "192.0.2.1", Port: 443, Protocol: "udp4"}
	pending := udp.Scope{Port: 53, Protocol: "udp4"}
	g.ui.previews = map[string]plan{"token": {preview: udp.Preview{Scope: pending}}}
	g.ui.permissions[1] = &udp.Permission{Scope: stored}
	active := g.TemporaryScopes("")
	preview := g.TemporaryScopes("token")
	if len(active) != 1 || active[0] != stored || len(preview) != 1 || preview[0] != pending || len(g.TemporaryScopes("missing")) != 0 {
		t.Fatal(active, preview)
	}
	active[0].Port = 8000
	preview[0].Peer = stored.Peer
	if g.TemporaryScopes("")[0] != stored || g.TemporaryScopes("token")[0] != pending {
		t.Fatal("exposed mutable gate state")
	}
	delete(g.ui.previews, "token")
	if len(g.TemporaryScopes("token")) != 0 {
		t.Fatal("consumed token remained installable")
	}
}
