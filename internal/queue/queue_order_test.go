package queue

import "testing"

func TestQueueBindingAt(t *testing.T) {
	const row = "101 92 3 2 65531 1 4 4294967295 1\n"
	newest := ^uint32(0)
	zero := uint32(0)
	if !queueBindingAt(row, 101, 92, &newest) || queueBindingAt(row, 101, 92, &zero) {
		t.Fatal("must compare queue sequence independent of occupancy and drop counts")
	}
	const wrapped = "101 92 0 2 65531 0 0 0 1\n"
	if !queueBindingAt(wrapped, 101, 92, &zero) || queueBindingAt(wrapped, 101, 92, &newest) {
		t.Fatal("wrapped sequence")
	}
	for _, bad := range []string{"", row + row, "101 92 0 2 65531 0 0 4294967296 1\n",
		"101 91 0 2 65531 0 0 0 1", "101 92 0 2 65531 0 0 0"} {
		if queueBindingAt(bad, 101, 92, &zero) {
			t.Errorf("accepted %q", bad)
		}
	}
}
