package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPendingArrivalUsesPublishedListVisibility(t *testing.T) {
	e, flow, owner, now := fixture()
	e.LocalPeer = nil
	s := &e.listReads
	publish := func() *publishedList {
		t.Helper()
		if err := s.publish(e); err != nil {
			t.Fatal(err)
		}
		return s.published.Load()
	}
	check := func(p *publishedList, after uint64, uid uint32, admin, want bool) {
		t.Helper()
		got, _, err := p.pendingAfter(after, uid, admin, *now)
		if err != nil || got != want {
			t.Fatalf("snapshot %s after %d uid %d admin %t: got %t, %v", p.revision, after, uid, admin, got, err)
		}
	}
	initial := publish()
	e.Observe(flow, "one")
	one := publish()
	select {
	case <-initial.next:
	default:
		t.Fatal("snapshot replacement lost its wakeup")
	}
	check(one, 1, 1000, false, true)
	check(one, 1, 1001, false, false)
	check(one, 1, 1001, true, true)
	two := publish()
	check(two, 1, 1000, false, true)  // arrival just before subscribing
	check(two, 2, 1000, false, false) // same request on a new snapshot
	owner.Owners[0].UID = 1001
	e.Observe(flow, "two")
	three := publish()
	check(three, 3, 1001, false, true)
	check(three, 3, 1000, false, false)
	check(one, 1, 1000, false, true) // no mutable owner storage
	*now = now.Add(3 * time.Second)
	check(three, 1, 1001, true, false)
	check(publish(), 1, 1001, true, false)
}

func TestPendingWaitAPI(t *testing.T) {
	e, flow, owner, _ := fixture()
	e.LocalPeer = nil
	e.Now = time.Now
	e.Timeout = 10 * time.Second
	owner.Owners[0].UID = uint32(os.Getuid())
	dir, err := os.MkdirTemp("", "wake-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	serve := func(name string, readonly bool) string {
		t.Helper()
		path := filepath.Join(dir, name)
		l, err := Serve(path, e, readonly)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return path
	}
	path, observer := serve("c", false), serve("o", true)
	list := Request{Version: 1, Operation: "list"}
	r, err := Call(path, list)
	if err != nil || !slices.Contains(r.Capabilities, PendingWakeCapability) {
		t.Fatalf("missing capability: %v %v", r.Capabilities, err)
	}
	q := Request{Version: 1, Operation: "pending-wait", Generation: r.Generation, AfterSnapshot: r.SnapshotRevision}
	if r, _ := Call(observer, q); r.ErrorCode != "forbidden" || r.SnapshotRevision != "" {
		t.Fatal("read-only listener accepted wait", r.ErrorCode)
	}
	stale := q
	stale.Generation += "-old"
	if r, _ := Call(path, stale); r.ErrorCode != "invalid_request" {
		t.Fatal("mismatched daemon generation accepted")
	}
	results := make(chan Response, 4)
	for range 4 {
		go func() {
			reply, _ := Call(path, q)
			results <- reply
		}()
	}
	until := time.Now().Add(time.Second)
	for e.listReads.waiters.Load() != 4 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if r, _ := Call(path, q); r.ErrorCode != "busy" {
		t.Fatal("wait capacity unenforced")
	}
	if r, err := Call(path, list); err != nil || len(r.Events) != 0 {
		t.Fatal("waiters obstructed the normal list", err)
	}
	v := e.Observe(flow, "first")
	for range 4 {
		r := <-results
		if !r.ReadOnly || r.Generation != e.Generation || r.SnapshotRevision == "" ||
			r.SnapshotRevision == q.AfterSnapshot || r.SnapshotAt.IsZero() || len(r.Events) != 0 ||
			r.Decision != nil || len(r.Rules) != 0 || !slices.Contains(r.Capabilities, PendingWakeCapability) {
			t.Fatal("expected a read-only revision hint", r)
		}
	}
	if r, err := Call(path, list); err != nil || len(r.Events) != 1 || r.Events[0].ID != v.ID || r.Events[0].State != "awaiting-decision" {
		t.Fatal("hint sent before the request was published", err)
	}
	if e.listReads.waiters.Load() != 0 {
		t.Fatal("leaked pending wait")
	}
}
