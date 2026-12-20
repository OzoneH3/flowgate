package identity

import (
	"errors"
	"time"
)

// wineTCPObservation belongs to exactly one side of a frozen shaping
// census, under the WineTable lock. Never attach it to the observer.
// Every member was selected before the first query. A different instance
// reads the closing tables after the entire second Linux observation.
type wineTCPObservation struct {
	tables [2]tableSnapshot
	began  [2]time.Time
}

func (o *wineTCPObservation) observe(w *WineTable, protocol string, family int) (tableSnapshot, error) {
	if o == nil || protocol != "tcp" {
		return w.snapshotFamily(protocol, family)
	}
	i := 0
	if family == 6 {
		i = 1
	} else if family != 4 {
		return tableSnapshot{}, errWineCapability
	}
	if w.dead || w.lost.Load() || w.stopping.Load() || w.lifecycleExited() {
		return tableSnapshot{}, errors.New("runtime observer unavailable during group census")
	}
	if !o.began[i].IsZero() && time.Since(o.began[i]) < wineDispatchTTL {
		return o.tables[i], nil
	}
	o.began[i] = time.Time{}
	start := time.Now()
	snap, err := w.snapshotFamily("tcp", family)
	if err == nil {
		o.tables[i], o.began[i] = snap, start
	}
	return snap, err
}
