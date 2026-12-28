//go:build go1.27 && goexperiment.jsonv2

package daemon

import (
	"math"
	"testing"
)

func TestListBufferHintBounded(t *testing.T) {
	if n := activityBufferHint(math.MaxInt, math.MaxInt); n < 0 || n > 7<<20 {
		t.Fatalf("unexpected upfront allocation for large counts: %d", n)
	}
	if n := activityBufferHint(0, 0); n != 0 {
		t.Fatalf("empty response reserved %d bytes", n)
	}
}
