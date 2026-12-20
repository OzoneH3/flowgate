package fditer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func records(values ...[3]uint64) []byte {
	var b bytes.Buffer
	for _, v := range values {
		var row [16]byte
		binary.NativeEndian.PutUint64(row[:], v[0])
		binary.NativeEndian.PutUint32(row[8:], uint32(v[1]))
		tag := uint32(v[2])
		if tag == 0 {
			tag = 4
		}
		binary.NativeEndian.PutUint32(row[12:], tag)
		b.Write(row[:])
	}
	return b.Bytes()
}

type shortReader struct{ r io.Reader }

func (s shortReader) Read(b []byte) (int, error) { return s.r.Read(b[:min(len(b), 3)]) }

func TestDecodeRequiresCompleteOrderedBoundedStream(t *testing.T) {
	good := records([3]uint64{42, 3, 0}, [3]uint64{0, 8, 0}, [3]uint64{0, 0, 1})
	for _, tc := range []struct {
		name  string
		b     []byte
		limit int
		ok    bool
	}{
		{"valid", good, 2, true},
		{"empty", records([3]uint64{0, 0, 1}), 0, true},
		{"missing-trailer", good[:32], 2, false},
		{"short", good[:len(good)-1], 2, false},
		{"read-error-row", records([3]uint64{0, 3, 2}, [3]uint64{0, 0, 1}), 2, false},
		{"duplicate", records([3]uint64{42, 3, 0}, [3]uint64{42, 3, 0}, [3]uint64{0, 0, 1}), 2, false},
		{"descending", records([3]uint64{42, 8, 0}, [3]uint64{42, 3, 0}, [3]uint64{0, 0, 1}), 2, false},
		{"after-trailer", append(append([]byte{}, good...), good...), 4, false},
		{"nonsockets-count", good, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := new(readBuffer).decode(shortReader{bytes.NewReader(tc.b)}, tc.limit, time.Now().Add(time.Second), time.Now, false, nil)
			if (err == nil) != tc.ok {
				t.Fatalf("rows=%v err=%v", rows, err)
			}
			if err != nil && rows != nil {
				t.Fatal("partial evidence escaped")
			}
		})
	}
}

func TestDecodeDeadlineAndLargeSequence(t *testing.T) {
	deadline := time.Now()
	if _, err := new(readBuffer).decode(bytes.NewReader(nil), 1, deadline, time.Now, false, nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	var rows [][3]uint64
	for i := 0; i < 10000; i++ {
		rows = append(rows, [3]uint64{uint64(i + 1), uint64(i), 0})
	}
	rows = append(rows, [3]uint64{0, 0, 1})
	out, err := new(readBuffer).decode(bytes.NewReader(records(rows...)), 10000, time.Now().Add(time.Second), time.Now, false, nil)
	if err != nil || len(out) != 10000 {
		t.Fatalf("count=%d err=%v", len(out), err)
	}
	if out, err = new(readBuffer).decode(bytes.NewReader(records(rows...)), 9999, time.Now().Add(time.Second), time.Now, false, nil); !errors.Is(err, ErrBudget) || out != nil {
		t.Fatal(out, err)
	}
}

func TestGroupDecodeKeepsDistinctTables(t *testing.T) {
	for _, tc := range []struct {
		name string
		tags []uint64
		ok   bool
	}{
		{"private-table-overlap", []uint64{4, 8}, true}, {"duplicate-fd", []uint64{4, 4}, false}, {"reentered-table", []uint64{4, 8, 4}, false}, {"failed-worker", []uint64{4, 2}, false},
	} {
		var rows [][3]uint64
		for i, tag := range tc.tags {
			rows = append(rows, [3]uint64{uint64(i + 1), 3, tag})
		}
		rows = append(rows, [3]uint64{0, 0, 1})
		got, e := new(readBuffer).decode(bytes.NewReader(records(rows...)), 8, time.Now().Add(time.Second), time.Now, true, nil)
		if (e == nil) != tc.ok || (e != nil && got != nil) {
			t.Fatalf("%s: %v %v", tc.name, got, e)
		}
	}
}

func TestStreamLargeGroup(t *testing.T) {
	const n = MaxFDs + 1
	stream := make([]byte, (n+1)*rowSize)
	for i := 0; i < n; i++ {
		binary.NativeEndian.PutUint32(stream[i*rowSize+8:], uint32(i))
		binary.NativeEndian.PutUint32(stream[i*rowSize+12:], 4)
	}
	binary.NativeEndian.PutUint64(stream[(n-1)*rowSize:], 42)
	binary.NativeEndian.PutUint32(stream[n*rowSize+12:], 1)
	for _, tc := range []struct {
		name   string
		stream []byte
		limit  int
		ok     bool
	}{
		{"late socket", stream, n, true},
		{"exhausted", stream, n - 1, false},
		{"missing trailer", stream[:n*rowSize], n, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen, sockets := 0, 0
			rows, err := new(readBuffer).decode(bytes.NewReader(tc.stream), tc.limit, time.Now().Add(time.Second), time.Now, true, func(r Row) {
				seen++
				if r.Inode == 42 {
					sockets++
				}
			})
			if rows != nil || (err == nil) != tc.ok || seen != tc.limit || (tc.ok && sockets != 1) {
				t.Fatalf("seen=%d sockets=%d rows=%d err=%v", seen, sockets, len(rows), err)
			}
		})
	}
}

func TestSharingRequiresExactlyOneComparisonAndTrailer(t *testing.T) {
	for _, tc := range []struct {
		name     string
		b        []byte
		same, ok bool
	}{
		{"shared", []byte{1, 0}, true, true},
		{"private", []byte{2, 0}, false, true},
		{"disappeared", []byte{0}, false, false},
		{"unavailable", []byte{3, 0}, false, false},
		{"unknown", []byte{255, 0}, false, false},
		{"truncated", []byte{1}, false, false},
		{"missing", nil, false, false},
		{"multiple", []byte{1, 1, 0}, false, false},
		{"trailing", []byte{1, 0, 1}, false, false},
		{"missing-trailer", []byte{1, 2}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeSharing(bytes.NewReader(tc.b))
			if got != tc.same || (err == nil) != tc.ok {
				t.Fatalf("shared %t, err %v", got, err)
			}
		})
	}
	if same, err := New(nil).SharesLeader(1, time.Now().Add(time.Second)); same || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed reader: shared %t, err %v", same, err)
	}
}

func TestDecodeBufferReuseKeepsOnlyFreshEvidence(t *testing.T) {
	var buf readBuffer
	deadline := time.Now().Add(time.Second)
	good := records([3]uint64{41, 3, 0}, [3]uint64{0, 0, 1})
	read := func(b []byte, limit int) ([]Row, error) {
		t.Helper()
		rows, err := buf.decode(bytes.NewReader(b), limit, deadline, time.Now, false, nil)
		if buf != (readBuffer{}) {
			t.Fatal("descriptor data retained after read")
		}
		return rows, err
	}
	first, err := read(good, MaxFDs)
	if err != nil || len(first) != 1 || cap(first) > 2 {
		t.Fatalf("first read %v cap %d err %v", first, cap(first), err)
	}
	for _, bad := range [][]byte{good[:16], good[:17], nil, append(good, 1)} {
		if rows, err := read(bad, MaxFDs); err == nil || rows != nil {
			t.Fatalf("partial stream yielded rows %v, %v", rows, err)
		}
	}
	if rows, err := read(good, 0); !errors.Is(err, ErrBudget) || rows != nil {
		t.Fatal(rows, err)
	}
	second, err := read(records([3]uint64{72, 3, 0}, [3]uint64{0, 0, 1}), MaxFDs)
	if err != nil || len(second) != 1 || second[0].Inode != 72 || first[0].Inode != 41 {
		t.Fatal(first, second, err)
	}
}

func TestIteratorReaderLimitsConcurrentScratchBuffers(t *testing.T) {
	r := New(nil)
	if cap(r.slots) != 4 {
		t.Fatal("reader concurrency changed", cap(r.slots))
	}
	seen := map[*readBuffer]bool{}
	for range cap(r.slots) {
		buf := r.acquire(time.Now().Add(time.Second))
		if buf == nil || seen[buf] {
			t.Fatal("concurrent use of one buffer")
		}
		seen[buf] = true
	}
	if r.acquire(time.Now()) != nil {
		t.Fatal("fifth simultaneous read acquired a slot")
	}
	for buf := range seen {
		r.slots <- buf
	}
	done := make(chan bool, 12)
	for i := 1; i <= cap(done); i++ {
		go func() {
			body := records([3]uint64{uint64(i), 8, 0}, [3]uint64{0, 0, 1})
			deadline := time.Now().Add(2 * time.Second)
			for range 50 {
				buf := r.acquire(deadline)
				if buf == nil {
					done <- false
					return
				}
				rows, err := buf.decode(shortReader{bytes.NewReader(body)}, MaxFDs, deadline, time.Now, false, nil)
				r.slots <- buf
				if err != nil || len(rows) != 1 || rows[0].Inode != uint64(i) {
					done <- false
					return
				}
			}
			done <- true
		}()
	}
	for range cap(done) {
		if !<-done {
			t.Error("short reads raced or exceeded the deadline")
		}
	}
	if len(r.slots) != 4 {
		t.Fatal("lost reader slots")
	}
}

func BenchmarkDecodeSmallTable(b *testing.B) {
	body := records([3]uint64{0, 0, 0}, [3]uint64{0, 1, 0}, [3]uint64{0, 2, 0}, [3]uint64{57, 3, 0}, [3]uint64{0, 0, 1})
	deadline := time.Now().Add(time.Minute)
	var buf readBuffer
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, err := buf.decode(bytes.NewReader(body), MaxFDs, deadline, time.Now, false, nil)
		if err != nil || len(rows) != 4 || rows[3].Inode != 57 {
			b.Fatal(rows, err)
		}
	}
}

func TestMatchFailureDiscardsStream(t *testing.T) {
	r := New(nil)
	for _, inode := range []uint64{0, 42} {
		if n, rows, err := r.Match(1, 2, time.Now().Add(time.Second), inode); err == nil || n != 0 || rows != nil {
			t.Fatal(n, rows, err)
		}
	}
}
