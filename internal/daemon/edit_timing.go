package daemon

import (
	"fmt"
	"log"
	"time"
)

// Only local durations and fixed outcomes. Never log the request, rule,
// peer, paths or error text. A successful write is not a client receipt.
type editTiming struct {
	accepted, decoded, begin, lock, locked, save, saved, changed, published time.Time
	durable                                                                 bool
}

func (t editTiming) summary(end time.Time, failed bool) string {
	if !failed && end.Sub(t.accepted) < 250*time.Millisecond {
		return ""
	}
	ms := func(a, b time.Time) int64 {
		if a.IsZero() || b.IsZero() {
			return -1
		}
		return b.Sub(a).Milliseconds()
	}
	return fmt.Sprintf("rule IPC total_ms=%d read_ms=%d dispatch_ms=%d enforcement_ms=%d lock_ms=%d reconcile_ms=%d save_ms=%d settle_ms=%d snapshot_ms=%d reply_ms=%d durable=%t write_failed=%t",
		ms(t.accepted, end), ms(t.accepted, t.decoded), ms(t.decoded, t.begin), ms(t.begin, t.lock), ms(t.lock, t.locked), ms(t.locked, t.save), ms(t.save, t.saved), ms(t.saved, t.changed), ms(t.changed, t.published), ms(t.published, end), t.durable, failed)
}

func (t editTiming) report(end time.Time, failed bool) {
	if s := t.summary(end, failed); s != "" {
		log.Print(s)
	}
}
