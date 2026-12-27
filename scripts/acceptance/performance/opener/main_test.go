package main

import (
	"fmt"
	"testing"
	"time"
)

func TestAbsoluteSchedule(t *testing.T) {
	rows := schedule(3, 2, 6, func(goal time.Duration) int64 { return goal.Microseconds() + 300000 }, func(a *attempt) { a.Bytes = 8 })
	for i, a := range rows {
		want := int64(i) * 1000000 / 3
		if a.Goal != want || a.Dispatch != want+300000 || a.Seq != i || a.Never || a.Bytes != 8 {
			t.Fatalf("arrival %d: %+v", i, a)
		}
	}
	if len(rows) != 6 {
		t.Fatal(len(rows))
	}
}
func TestBoundNeverDelaysNextSlot(t *testing.T) {
	gate := make(chan struct{})
	// Hold the first slot until two later arrivals have been attempted.
	rows := schedule(4, 1, 1, func(goal time.Duration) int64 {
		if goal == 750*time.Millisecond {
			close(gate)
		}
		return goal.Microseconds()
	}, func(a *attempt) { <-gate; a.Bytes = 8 })
	if len(rows) != 4 || rows[0].Never || rows[0].Bytes != 8 {
		t.Fatal(rows)
	}
	for i := 1; i <= 2; i++ {
		if rows[i].Goal != int64(i)*250000 || !rows[i].Never || rows[i].Err != "generator capacity" {
			t.Fatal(rows[i])
		}
	}
}
func TestBadInput(t *testing.T) {
	for _, s := range []string{"x %d 25 0", "x %d 801 20", "x %d 800 46", "x %d 10 0", "x %d 10 91", "bad/tag %d 1 1", "x %d 2 3 extra", "x %d -4 5"} {
		if _, err := execute(fmt.Sprintf(s, time.Now().Add(time.Second).UnixNano())); err == nil {
			t.Fatal(s)
		}
	}
}
