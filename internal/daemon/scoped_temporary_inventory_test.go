package daemon

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"flowgate/internal/identity"
)

// Publish while the bounded history shifts, including reads of a replaced
// snapshot and destructive edits to each caller's own deserialized copy.
func TestScopedTemporaryDetachedHistory(t *testing.T) {
	x := newSessionCase(t)
	fixed := &processLease{UID: 121, session: &sessionBinding{temporary: &temporaryLimit{}}}
	windows := &processLease{UID: 121, session: &sessionBinding{view: ProcessSession{WineExecution: &identity.WineExecution{WindowsPID: 32}}}}
	add := func(i int) {
		x.mu.Lock()
		defer x.mu.Unlock()
		fixed.ID, windows.ID = fmt.Sprint(i), fmt.Sprint(i)
		x.noteWineEndLocked(fixed, "fixed")
		x.noteWineEndLocked(windows, "windows")
	}
	for i := range maxSessionsPerUser {
		add(i)
	}
	if err := x.listReads.publish(x.Engine); err != nil {
		t.Fatal(err)
	}
	old := x.listReads.published.Load()
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		<-start
		for i := range 256 {
			add(maxSessionsPerUser + i)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range 24 {
			if err := x.listReads.publish(x.Engine); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for _, uid := range []uint32{120, 121} {
		go func() {
			defer wg.Done()
			<-start
			for range 32 {
				current := x.listReads.published.Load()
				for _, p := range []*publishedList{old, current} {
					row, err := p.read(uid, false, x.Now())
					if err != nil {
						t.Error(err)
						return
					}
					if uid != 121 {
						if len(row.TemporaryEnds)+len(row.WineRetirements) != 0 {
							t.Error("foreign retirement visible")
							return
						}
						continue
					}
					if len(row.TemporaryEnds) != maxSessionsPerUser || len(row.WineRetirements) != maxSessionsPerUser {
						t.Error("partial ring")
						return
					}
					for i, entry := range row.TemporaryEnds {
						other := row.WineRetirements[i]
						if entry.ID != other.ID || entry.Reason != "fixed" || other.Reason != "windows" || p == old && entry.ID != fmt.Sprint(i) {
							t.Error("snapshot alias")
							return
						}
						row.TemporaryEnds[i].ID = "edited"
						row.WineRetirements[i].ID = "edited"
					}
				}
			}
		}()
	}
	close(start)
	wg.Wait()
}

func TestScopedTemporaryInventoryCapacity(t *testing.T) {
	x := newSessionCase(t)
	now := time.Now()
	x.Now = func() time.Time { return now }
	at := int64(time.Second)
	x.scopedClock = func() int64 { return at }
	var ids []string
	for i := range maxSessionsPerUser + 1 {
		now = now.Add(time.Second)
		at += int64(time.Second)
		f := x.flow(i)
		f.Remote = netip.AddrPortFrom(f.Remote.Addr(), uint16(1000+i))
		q := x.reviewFixed(t, fixedRequest(x.Observe(f, "udp"), "process", "allow", 300))
		v, _, err := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID))
		if i == maxSessionsPerUser {
			if err == nil || v != nil {
				t.Fatal("permission limit exceeded")
			}
		} else {
			if err != nil {
				t.Fatal(i, err)
			}
			ids = append(ids, v.ID)
		}
	}
	if len(x.sessions) != maxSessionsPerUser {
		t.Fatal(len(x.sessions))
	}
	for _, id := range ids {
		if err := x.revokePermission(id, x.p.UID, false, true); err != nil {
			t.Fatal(err)
		}
	}
	if len(x.sessions) > 0 || x.udpSessions.Load() != nil || x.sessionActive.Load() {
		t.Fatal("leaked scope")
	}
}

func TestScopedTemporaryConcurrentConfirmation(t *testing.T) {
	x := newSessionCase(t)
	first := x.Observe(x.flow(1), "udp")
	q := x.reviewFixed(t, fixedRequest(first, "application", "allow", 60))
	r := x.reviewFixed(t, fixedRequest(first, "process", "block", 300))
	ch := make(chan bool, 4)
	for _, request := range []Request{q, r, q, r} {
		go func() {
			_, _, err := x.confirmSession(request, x.p.UID, x.administrator(x.p.UID))
			ch <- err == nil
		}()
	}
	successes := 0
	for range 4 {
		if <-ch {
			successes++
		}
	}
	if successes != 1 || len(x.sessions) != 1 {
		t.Fatal("nonexclusive commit", successes)
	}
}
