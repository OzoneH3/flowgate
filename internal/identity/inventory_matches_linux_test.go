package identity

import (
	"errors"
	"slices"
	"testing"
)

func TestInventoryMatches(t *testing.T) {
	targets := []uint64{11, 22, 33, 44, 55, 66, 77, 88}
	holders := []Holder{
		{TGID: 10, Socket: "socket:[11]", Members: []HolderMember{{TID: 10}, {TID: 12}}},
		{TGID: 10, Socket: "socket:[22]", Members: []HolderMember{{TID: 13}}},
		{TGID: 20, Socket: "socket:[11]", Members: []HolderMember{{TID: 20}}},
		{TGID: 10, Socket: "socket:[88]", Members: []HolderMember{{TID: 13}}},
	}
	for _, tc := range []struct {
		name     string
		hits     [][2]int
		limit    int
		conflict bool
	}{
		{"no witnesses", nil, 2, false},
		{"shared leader and worker", [][2]int{{10, 0}, {12, 0}, {20, 0}}, 3, false},
		{"dup and multi target", [][2]int{{13, 1}, {13, 1}, {13, 7}}, 1, false},
		{"unlisted TGID", [][2]int{{10, 0}, {20, 0}, {21, 0}}, 3, true},
		{"private worker", [][2]int{{10, 0}, {11, 0}}, 3, true},
		{"same group other table", [][2]int{{13, 0}}, 3, true},
		{"one unmatched inode", [][2]int{{13, 1}, {13, 7}, {13, 6}}, 3, true},
		{"task capacity", [][2]int{{10, 0}, {20, 0}}, 1, true},
		{"target capacity", [][2]int{{13, 8}}, 1, true},
		{"invalid TID", [][2]int{{0, 1}}, 1, true},
		{"invalid target", [][2]int{{10, -1}}, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := inventoryMatches{limit: tc.limit}
			for _, hit := range tc.hits {
				got.note(hit[0], hit[1])
			}
			if len(got.tasks) > tc.limit || got.conflict(targets, holders) != tc.conflict {
				t.Fatalf("incorrect result %+v", got)
			}
		})
	}
}

func TestInventoryConflictVeto(t *testing.T) {
	for _, opening := range []bool{false, true} {
		f := newHolderIdentityFixture([]int{100})
		if opening {
			f.c.Complete = false
			f.c.Issues = []string{inventoryConflict}
		}
		checked := inspectHolderIdentitiesWith(f.c, f.inspect, f.read, f.fd, func() HolderRecheck {
			if opening {
				return HolderRecheck{Err: errors.New("census_incomplete")}
			}
			return HolderRecheck{Err: errors.New(inventoryConflict)}
		})
		if checked.Complete || checked.retryTopology || checked.retryNewGroup || !slices.Contains(checked.Issues, inventoryConflict) || reviewObservation(f.c, checked, map[string]bool{"socket:[1]": true}) {
			t.Fatalf("lost veto opening=%t %+v", opening, checked)
		}
	}
}
