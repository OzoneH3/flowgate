package queue

import (
	"os"
	"slices"
	"testing"
	"time"
)

func TestProcessSessionRetainedRevocation(t *testing.T) {
	for _, initial := range []bool{false, true} {
		live := initial
		r := &Retainer{guard: func(string) func() bool { return func() bool { return live } }}
		b := &queueBinding{processor: &packetProcessor{}}
		var attempts []bool
		b.processor.verdict = func(_ uint32, allow bool, valid func() bool) (bool, error) {
			return publishVerdict(func(yes bool) error {
				attempts = append(attempts, yes)
				if yes {
					live = false
					return os.ErrDeadlineExceeded
				}
				return nil
			}, allow, true, valid, func() {})
		}
		if !r.add(b, 1, 100, event("session")) {
			t.Fatal("retain")
		}
		if err := r.Flush(time.Now(), func(string, string) string { return "allow" }, nil, false); err != nil {
			t.Fatal(err)
		}
		want := []bool{false}
		if initial {
			want = []bool{true, false}
		}
		if n, bytes := r.gauges(); !slices.Equal(attempts, want) || n != 0 || bytes != 0 {
			t.Fatal(attempts, n, bytes)
		}
	}
}
