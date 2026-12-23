package uploadshape

import (
	"fmt"
	"slices"
	"testing"

	"flowgate/internal/identity"
)

// Every edit replaces the entire inventory before the next group. Even
// reversed input with multiple prefixes must not repeatedly select the head.
func TestRenewalCursorEdits(t *testing.T) {
	for _, count := range []int{9, 64, 128} {
		var rows []Binding
		for i := 0; i < count; i++ {
			rows = append(rows, Binding{App: fmt.Sprintf("1:p%d", i%2), Cookie: fmt.Sprintf("%016x", i), Wine: true})
		}
		var cursor renewalCursor
		seen := map[renewalCursor]bool{}
		for attempts := 0; attempts < count; attempts += identity.MaxRuntimeObservationFlows {
			current := slices.Clone(rows)
			if attempts%16 == 0 {
				slices.Reverse(current)
			}
			cursor.order(current)
			for _, b := range current[:identity.MaxRuntimeObservationFlows] {
				cursor = renewalKey(b)
				seen[cursor] = true
			}
		}
		if len(seen) != count {
			t.Fatalf("renewed %d/%d", len(seen), count)
		}
	}
	rows := []Binding{{App: "c", Cookie: "0"}, {App: "b", Cookie: "3"}, {App: "b", Cookie: "1"}}
	renewalCursor{"b", "2"}.order(rows)
	if rows[0].Cookie != "3" || rows[1].App != "c" || rows[2].Cookie != "1" {
		t.Fatal(rows)
	}
}

func TestRenewalCursorInterruptedProof(t *testing.T) {
	for _, group := range []int{1, identity.MaxRuntimeObservationFlows} {
		m := newManager(Options{})
		tr := &directionTransport{}
		calls := 0
		m.opts.WineResolve = func(f identity.Flow) identity.Attribution {
			calls++
			if calls == 2 {
				m.mu.Lock()
				m.snap.Version++
				m.mu.Unlock()
			}
			return identity.Attribution{}
		}
		b := Binding{Wine: true, App: "1:a"}
		b.Descriptor.Local = "192.0.2.1:1234"
		b.Descriptor.Remote = "192.0.2.2:443"
		rows := []Binding{b, b, b}
		for i := range rows {
			rows[i].Cookie = fmt.Sprintf("%016x", i+1)
		}
		n, err := m.renewWine(tr, rows, m.snap.Version, group)
		if err != nil || calls != 2 || n != len(tr.calls) || group == 1 && n != 1 || group != 1 && n != 0 {
			t.Fatalf("group=%d attempted=%d advanced=%d calls=%d err=%v", group, calls, n, len(tr.calls), err)
		}
	}
}

func TestRenewalCursorInterruptedBatch(t *testing.T) {
	m := newManager(Options{})
	tr := &directionTransport{}
	const width = identity.MaxRuntimeObservationFlows
	rows := make([]Binding, width+1)
	for i := range rows {
		b := &rows[i]
		b.Wine, b.App, b.Cookie = true, "1:a", fmt.Sprintf("%02x00000000000000", i+1)
		b.Descriptor.Local = fmt.Sprintf("192.0.2.1:%d", 3000+i)
		b.Descriptor.Remote = "192.0.2.2:443"
	}
	calls := 0
	m.opts.WineBatch = func(flows []identity.Flow) []identity.Attribution {
		calls++
		if len(flows) != width {
			t.Fatalf("renewal group size %d", len(flows))
		}
		m.mu.Lock()
		m.snap.Version++
		m.mu.Unlock()
		return make([]identity.Attribution, len(flows))
	}
	n, err := m.renewWine(tr, rows, m.snap.Version, width)
	if calls != 1 || n != 0 || err != nil || len(tr.calls) != 0 {
		t.Fatalf("proof calls=%d advanced=%d err=%v controller calls=%d", calls, n, err, len(tr.calls))
	}
}
