package identity

import (
	"flowgate/internal/fditer"
	"slices"
	"testing"
)

func TestIteratorSingleTarget(t *testing.T) {
	for _, wanted := range []map[string]bool{nil, {"": true}, {"socket:[0]": true}, {"socket:[]": true}, {"socket:[01]": true}, {"socket:[1]": false}, {"socket:[12]": true, "socket:[11]": true}, {"socket:[18446744073709551616]": true}} {
		if inode, _ := singleIteratorTarget(wanted); inode != 0 {
			t.Fatal("unexpected narrowing", wanted)
		}
	}
	wanted := map[string]bool{"socket:[18446744073709551615]": true}
	id, key := singleIteratorTarget(wanted)
	if id != ^uint64(0) || !wanted[key] {
		t.Fatal(id, key)
	}
	rows := make([]fditer.Row, 8210)
	for i := range rows {
		rows[i] = fditer.Row{FD: uint32(i * 2), Inode: uint64(i)}
	}
	var matches []fditer.MatchingFD
	for _, i := range []int{0, 255, 256, 4095, 8193} {
		rows[i].Inode = id
		matches = append(matches, fditer.MatchingFD{Index: i, FD: rows[i].FD})
	}
	for _, limit := range []int{1, 100, 255, 256, 257, 4096, len(rows)} {
		var want, got [][2]string
		collect := func(x *[][2]string) func(string, string) bool {
			return func(p, t string) bool { *x = append(*x, [2]string{p, t}); return len(*x) < limit }
		}
		visitIteratorRows(1, 2, rows, wanted, collect(&want))
		visitMatchingFDs(1, 2, len(rows), matches, key, collect(&got))
		if len(got) != limit || !slices.Equal(want, got) {
			t.Fatal("changed stream", limit)
		}
	}
}
