package fditer

import (
	"bytes"
	"encoding/binary"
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
	}
}
