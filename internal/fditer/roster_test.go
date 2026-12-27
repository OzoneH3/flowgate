package fditer

import (
	"bytes"
	"encoding/binary"
	"maps"
	"testing"
	"time"
)

func TestStrictTaskRoster(t *testing.T) {
	type entry struct {
		born                       uint64
		tid, group, threads, state uint32
	}
	one := entry{25, 1, 1, 1, 0}
	two := entry{30, 2, 1, 1, 0}
	last := entry{}
	decode := func(limit int, rows ...entry) (map[int]Singleton, error) {
		var b bytes.Buffer
		if err := binary.Write(&b, binary.NativeEndian, rows); err != nil {
			t.Fatal(err)
		}
		return new(readBuffer).decodeRoster(shortReader{&b}, limit, time.Now().Add(time.Second))
	}
	for _, rows := range [][]entry{{last}, {one}, {one, last, last}, {one, last, two}, {one, one, last}, {two, one, last}, {one, {1, 0, 0, 0, 0}}, {{5, 1, 1, 1, ^uint32(0)}, last}} {
		if m, e := decode(3, rows...); e == nil || m != nil {
			t.Fatal(rows, m, e)
		}
	}
	if m, e := decode(1, one, two, last); e == nil || m != nil {
		t.Fatal(m, e)
	}
	m, e := decode(6, one, two, entry{4, 3, 3, 1, 0}, entry{1, 4, 4, 1, 16}, entry{8, 5, 6, 1, 0}, entry{9, 6, 6, 1, 0}, last)
	if e != nil || m[1].Born != 0 || m[3].Born != 4 || m[4].Born != 0 || m[6].Born != 0 {
		t.Fatal(m, e)
	}
}

func TestGlobalRejectsDecreasingTable(t *testing.T) {
	stream := records([3]uint64{2, 3, 8}, [3]uint64{0, 4, 4}, [3]uint64{0, 0, 1})
	if _, err := new(readBuffer).decodeStream(bytes.NewReader(stream), 2, time.Now().Add(time.Second), time.Now, true, nil, func(uint32, Row) {}); err == nil {
		t.Fatal("accepted reversed task IDs")
	}
}

func TestExcludeSetRequiresBoundedInodes(t *testing.T) {
	for _, inodes := range [][]uint64{nil, {1, 0}, {1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		if m, err := new(Reader).ExcludeSet(inodes, 1, 1, time.Now().Add(time.Second)); err != ErrBudget || m != nil {
			t.Fatal("invalid targets", inodes, err)
		}
		if m, err := new(Reader).ExcludeOpenings(inodes, 1, 1, time.Now().Add(time.Second), nil); err != ErrBudget || m != nil {
			t.Fatal("invalid opening targets", inodes, err)
		}
	}
}

func TestOpeningLeaderBookends(t *testing.T) {
	type row struct {
		born                       uint64
		tid, group, threads, state uint32
	}
	leader := row{41, 4, 4, 2, 0}
	worker := row{51, 5, 4, 2, 0}
	stable := []row{leader, worker}
	// Each bookend also contains the observer (1), a second target (2)
	// and an unrelated singleton (8). Only 8 may survive exclusion.
	read := func(t *testing.T, rows []row, prior map[int]Singleton, leaders openingLeaders) map[int]Singleton {
		t.Helper()
		all := append([]row{{11, 1, 1, 1, 0}, {21, 2, 2, 1, 0}}, rows...)
		all = append(all, row{81, 8, 8, 1, 0}, row{})
		var b bytes.Buffer
		if err := binary.Write(&b, binary.NativeEndian, all); err != nil {
			t.Fatal(err)
		}
		m, err := new(readBuffer).taskInventory(shortReader{&b}, 16, time.Now().Add(time.Second), prior, leaders)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tc := range []struct {
		name        string
		first, last []row
		extraHit    int
		accept      bool
	}{
		{"stable leader", stable, stable, 0, true},
		{"private worker also matched", stable, stable, 5, false},
		{"unidentified task also matched", stable, stable, 7, false},
		{"missing first", nil, stable, 0, false},
		{"missing last", stable, nil, 0, false},
		{"new generation same proc tick", stable, []row{{42, 4, 4, 2, 0}, worker}, 0, false},
		{"changed count", stable, []row{{41, 4, 4, 3, 0}, {51, 5, 4, 3, 0}, {61, 6, 4, 3, 0}}, 0, false},
		{"became singleton", stable, []row{{41, 4, 4, 1, 0}}, 0, false},
		{"became multithreaded", []row{{41, 4, 4, 1, 0}}, stable, 0, false},
		{"reused as worker", stable, []row{{31, 3, 3, 2, 0}, {41, 4, 3, 2, 0}}, 0, false},
		{"leader exiting", stable, []row{{41, 4, 4, 2, 16}, worker}, 0, false},
		{"worker exiting", []row{leader, {51, 5, 4, 2, 16}}, stable, 0, false},
		{"missing birth", stable, []row{{0, 4, 4, 2, 0}, worker}, 0, false},
		{"missing worker", stable, []row{leader}, 0, false},
		{"count disagreement", stable, []row{leader, {51, 5, 4, 3, 0}}, 0, false},
		{"worker before recycled leader", []row{{31, 3, 4, 2, 0}, leader, worker}, stable, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, last := make(openingLeaders), make(openingLeaders)
			m := read(t, tc.first, nil, first)
			m[8] = Singleton{Born: 81, Descriptors: 7}
			m = read(t, tc.last, m, last)
			if m[4].Born != 0 {
				t.Fatal("leader witness leaked into singleton inventory")
			}
			matches := map[int]bool{2: true, 4: true}
			if tc.extraHit != 0 {
				matches[tc.extraHit] = true
			}
			if plain, err := finishExclusions(maps.Clone(m), matches, nil, nil, 1); err == nil || plain != nil {
				t.Fatal("ordinary inventory accepted a multithreaded match")
			}
			got, err := finishExclusions(m, matches, first, last, 1)
			if !tc.accept {
				if err == nil || got != nil {
					t.Fatal("uncertain hit retained negative evidence", got, err)
				}
				return
			}
			if err != nil || !maps.Equal(got, map[int]Singleton{8: {Born: 81, Descriptors: 7}}) {
				t.Fatal("incorrect singleton exclusions", got, err)
			}
		})
	}
}
