package monitor

import (
	"encoding/json"
	"flowgate/internal/identity"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBudgetBoundary(t *testing.T) {
	for _, delta := range []int{-1, 0, 1} {
		s := identity.ActivitySnapshot{Sequence: 5, Collected: time.Now(), Complete: true,
			OwnershipCounts: map[string]int{"shared": 1, "visible-holder": 1},
			Processes:       map[string]identity.ActivityProcess{"a": {ID: "a", UID: 1}, "b": {ID: "b", UID: 2}, "c": {ID: "c", UID: 1}},
			Rows:            []identity.ActivityRow{{ID: "first", Owners: []string{"a", "b"}, OwnershipCategory: "shared", Evidence: "<>&中"}, {ID: "second", Owners: []string{"c"}, OwnershipCategory: "visible-holder"}}}
		wire, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		s.Rows[1].Evidence = strings.Repeat("x", maxSnapshot+delta-len(wire))
		o := New(time.Minute)
		var consumed identity.ActivitySnapshot
		o.Observed = func(v identity.ActivitySnapshot) { consumed = v }
		o.publish(s)
		v := o.Snapshot()
		if !reflect.DeepEqual(v, consumed) || !reflect.DeepEqual(v, o.Snapshot()) {
			t.Fatal("poll and accounting disagree")
		}
		if delta <= 0 {
			if !reflect.DeepEqual(v, s) {
				t.Fatal("changed a fitting snapshot", delta)
			}
			continue
		}
		if v.Complete || v.Error != "" || !slices.Contains(v.Issues, budgetIssue) || v.Sequence != s.Sequence || v.Collected != s.Collected || !reflect.DeepEqual(v.Rows, s.Rows[:1]) || len(v.Processes) != 2 || v.Processes["a"].UID != 1 || v.Processes["b"].UID != 2 || !reflect.DeepEqual(v.OwnershipCounts, map[string]int{"shared": 1}) {
			t.Fatal("wrong partial snapshot")
		}
		s.Rows[0].ID = "replaced"
		if v.Rows[0].ID != "first" {
			t.Fatal("retained original row storage")
		}
		s.Sequence++
		s.Rows[1].Evidence = ""
		o.publish(s)
		if !reflect.DeepEqual(o.Snapshot(), s) {
			t.Fatal("did not recover")
		}
	}
}

func TestBudgetGrowingInventory(t *testing.T) {
	for _, n := range []int{0, 1, 63, 64, 65, 100, 250, 500, 1000, 2000, 2048} {
		s := identity.ActivitySnapshot{Sequence: 11, Collected: time.Now(), Processes: map[string]identity.ActivityProcess{}, OwnershipCounts: map[string]int{"shared": n}, Issues: []string{"existing issue"}}
		for i := range n {
			id := fmt.Sprint(i)
			s.Processes[id] = identity.ActivityProcess{ID: id, Executable: strings.Repeat("α", 300)}
			s.Rows = append(s.Rows, identity.ActivityRow{ID: id, OwnershipCategory: "shared", Owners: []string{id, fmt.Sprint((i + 1) % n)}, Evidence: strings.Repeat("<&", 90)})
		}
		b, err := json.Marshal(s)
		size, e := snapshotSize(s)
		if e != nil || err != nil || size != len(b) {
			t.Fatalf("rows %d cost=%d want=%d", n, size, len(b))
		}
		o := New(time.Minute)
		o.publish(s)
		v := o.Snapshot()
		b, err = json.Marshal(v)
		if err != nil || len(b) > maxSnapshot || v.Error != "" || v.Complete || !slices.Contains(v.Issues, "existing issue") || slices.Contains(v.Issues, budgetIssue) != (size > maxSnapshot) || n > 0 && len(v.Rows) == 0 {
			t.Fatal(n, len(b), len(v.Rows), v.Issues)
		}
		for _, row := range v.Rows {
			for _, id := range row.Owners {
				if v.Processes[id].ID != id {
					t.Fatal("orphaned owner", id)
				}
			}
		}
	}
}

func TestBudgetIssuesAndUnrepresentable(t *testing.T) {
	o := New(time.Minute)
	s := identity.ActivitySnapshot{Collected: time.Now(), Rows: []identity.ActivityRow{{ID: "ok"}, {ID: "long", Evidence: strings.Repeat("x", maxSnapshot)}}}
	for i := range 256 {
		s.Issues = append(s.Issues, fmt.Sprint(i))
	}
	o.publish(s)
	v := o.Snapshot()
	if len(v.Issues) > 255 || !slices.Contains(v.Issues, budgetIssue) || !strings.Contains(strings.Join(v.Issues, " "), "255") || len(v.Rows) != 1 {
		t.Fatal("missing diagnostic or no room for caller scope")
	}
	s.Rows = s.Rows[1:]
	o.publish(s)
	if v = o.Snapshot(); v.Complete || v.Error == "" || len(v.Rows) > 0 || len(v.Processes) > 0 {
		t.Fatal("oversized first row appeared complete")
	}
	s.Rows[0].Evidence = ""
	s.Collected = time.Date(12000, 1, 1, 0, 0, 0, 0, time.UTC)
	o.publish(s)
	if v = o.Snapshot(); v.Complete || !strings.Contains(v.Error, "encoding") || len(v.Rows) > 0 {
		t.Fatal("encoding error reported as truncation")
	}
}

func TestProcessMapSnapshotSize(t *testing.T) {
	for _, n := range []int{0, 1, 64, 65, 257, 2048} {
		s := identity.ActivitySnapshot{Processes: map[string]identity.ActivityProcess{}}
		for i := range n {
			id := fmt.Sprintf("%d:<&>\n\xff\u2028", i)
			s.Processes[id] = identity.ActivityProcess{ID: id, PID: i, Executable: "/path/to/<&>\n\u2029"}
			s.Rows = append(s.Rows, identity.ActivityRow{ID: id, Owners: []string{id}})
		}
		wire, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		size, err := snapshotSize(s)
		if err != nil || size != len(wire) || len(s.Processes) != n || len(s.Rows) != n {
			t.Fatal(n, size, len(wire), err)
		}
	}
}

// The historical selector charges a separator even for the first element
// of each container, and reserves the full category counts in the header.
func TestBudgetConservativeSelection(t *testing.T) {
	wire := func(v any) int {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	for _, n := range []int{1, 64, 65} {
		key := "a\xff<&"
		s := identity.ActivitySnapshot{Processes: map[string]identity.ActivityProcess{key: {ID: key}}, OwnershipCounts: map[string]int{"holder": 3},
			Rows: []identity.ActivityRow{
				{ID: "first", Owners: []string{key}, OwnershipCategory: "holder"},
				{ID: "second", Owners: []string{key}, OwnershipCategory: "holder"},
				{ID: "third", Evidence: strings.Repeat("x", 1024), OwnershipCategory: "holder"},
			}}
		for i := 1; i < n; i++ {
			id := fmt.Sprint(i)
			s.Processes[id] = identity.ActivityProcess{ID: id}
		}
		want := s
		want.Processes = map[string]identity.ActivityProcess{}
		want.Rows = []identity.ActivityRow{}
		want.Issues = []string{budgetIssue}
		used := wire(want) + wire(s.Rows[0]) + wire(s.Rows[1]) + wire(key) + wire(s.Processes[key]) + 4
		want.Processes[key] = s.Processes[key]
		for delta := -2; delta <= 2; delta++ {
			s.Rows[1].Evidence = strings.Repeat("x", maxSnapshot-used+delta)
			keep := 2
			if delta > 0 {
				keep = 1
			}
			want.Rows = s.Rows[:keep]
			want.OwnershipCounts = map[string]int{"holder": keep}
			o := New(time.Minute)
			o.publish(s)
			if got := o.Snapshot(); !reflect.DeepEqual(got, want) || wire(got) > maxSnapshot {
				t.Fatalf("n=%d delta=%d rows=%d err=%q", n, delta, len(got.Rows), got.Error)
			}
		}
	}
}

func TestBudgetRecountsAfterLabelRemoval(t *testing.T) {
	for _, over := range []bool{false, true} {
		s := identity.ActivitySnapshot{Complete: true, Rows: []identity.ActivityRow{{ID: "first", SharedExecutable: strings.Repeat("a", maxSnapshot)}, {ID: "second"}}}
		if over {
			s.Rows[1].Evidence = strings.Repeat("b", maxSnapshot)
		}
		o := New(time.Minute)
		o.publish(s)
		got := o.Snapshot()
		if got.Error != "" || got.Complete == over || len(got.Rows) != map[bool]int{true: 1, false: 2}[over] || got.Rows[0].SharedExecutable != "" {
			t.Fatal(over, got.Error, len(got.Rows))
		}
	}
}
