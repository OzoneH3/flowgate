package daemon

import (
	"strings"
	"testing"
	"time"
)

func TestEditTiming(t *testing.T) {
	start := time.Now()
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	m := editTiming{start, at(1), at(3), at(5), at(15), at(23), at(123), at(124), at(127), true}
	if s := m.summary(at(249), false); s != "" {
		t.Fatal(s)
	}
	for _, word := range []string{"lock_ms=10 ", "save_ms=100 ", "settle_ms=1 ", "snapshot_ms=3 ", "reply_ms=123 ", "durable=true write_failed=false"} {
		if !strings.Contains(m.summary(at(250), false), word) {
			t.Fatal(m.summary(at(250), false))
		}
	}
	m.saved = time.Time{}
	m.durable = false
	if s := m.summary(at(130), true); !strings.Contains(s, "save_ms=-1 ") || !strings.Contains(s, "durable=false write_failed=true") {
		t.Fatal(s)
	}
}
