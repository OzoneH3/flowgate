package main

import "testing"

func TestReportCountsHolesDuplicatesAndReordering(t *testing.T) {
	var r Result
	seen := map[int]bool{}
	for i, id := range []int{1, 5, 4, 4, 6} {
		r.add(id, int64(i+1)*1000, int64(i+1)*1000, seen)
	}
	r.finish(seen, 8)
	if r.Unique != 4 || r.Duplicates != 1 || r.Reordered != 1 || r.MaxMissing != 2 || r.MaxGapUS != 2 {
		t.Fatal(r)
	}
	q := r.summary()["us"].(map[string]int64)
	if q["50"] != 2 || q["95"] != 5 || q["99"] != 5 {
		t.Fatal(q)
	}
}

func TestNoReceiptHasNoLatency(t *testing.T) {
	var r Result
	r.finish(nil, 10)
	if r.MaxMissing != 10 || len(r.summary()["us"].(map[string]int64)) != 0 {
		t.Fatal(r)
	}
}
