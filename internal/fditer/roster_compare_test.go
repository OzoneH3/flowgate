package fditer

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
	"time"
)

// Compare the compact bookend against the independent full inventory.
func TestRosterIntersection(t *testing.T) {
	type row struct {
		Birth                     uint64
		TID, Group, Threads, Exit uint32
	}
	a := row{17, 2, 2, 1, 0}
	b := row{45, 4, 4, 1, 0}
	end := row{}
	for _, rows := range [][]row{
		{a, b, end}, {a, end}, {b, end}, {a, {45, 3, 4, 1, 0}, b, end},
		{a, {17, 3, 2, 2, 0}, b, end}, {{17, 2, 2, 2, 0}, b, end},
		{{18, 2, 2, 1, 0}, b, end}, {{17, 2, 2, 1, 16}, b, end},
		{a, b}, {a, b, end, end}, {a, b, b, end}, {a, end, b}, {b, a, end},
	} {
		var buf bytes.Buffer
		if err := binary.Write(&buf, binary.NativeEndian, rows); err != nil {
			t.Fatal(err)
		}
		prior := map[int]Singleton{2: {17, 0}, 4: {45, 8192}, 5: {53, 10}, 6: {}}
		want := map[int]Singleton{}
		deadline := time.Now().Add(time.Second)
		stream := func() shortReader { return shortReader{bytes.NewReader(buf.Bytes())} }
		full, err := new(readBuffer).decodeRoster(stream(), 10, deadline)
		for id, s := range prior {
			if s.Born != 0 && s.Born == full[id].Born {
				want[id] = s
			}
		}
		got, e := new(readBuffer).inventory(stream(), 10, deadline, prior)
		if (err == nil) != (e == nil) || e != nil && got != nil || e == nil && !reflect.DeepEqual(got, want) {
			t.Fatalf("%v: %v %v, want %v %v", rows, got, e, want, err)
		}
	}
}
