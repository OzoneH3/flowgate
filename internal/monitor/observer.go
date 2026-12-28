// Package monitor collects read-only snapshots independently of API polling.
package monitor

import (
	"context"
	"encoding/json"
	"flowgate/internal/identity"
	"flowgate/internal/serveprofile"
	"slices"
	"strings"
	"sync"
	"time"
)

type Observer struct {
	// Observed consumes each completed, annotated, size-bounded collection once.
	// It is configured before Run and is never invoked by API polling.
	Observed         func(identity.ActivitySnapshot)
	Annotate         func(*identity.ActivitySnapshot)
	AnalyzeRuntime   func(*identity.ActivitySnapshot)
	InitiationEvents func([]identity.Socket) identity.InitiationEvents
	Zones            identity.NetworkZones
	ZoneSource       func() identity.NetworkZones
	UDP              func() identity.UDPSnapshot
	mu               sync.RWMutex
	snapshot         identity.ActivitySnapshot
	interval         time.Duration
}

func New(interval time.Duration) *Observer {
	return &Observer{Zones: identity.DefaultNetworkZones(), interval: interval, snapshot: identity.ActivitySnapshot{Error: "Initial collection in progress", Complete: false}}
}
func (o *Observer) Run(ctx context.Context) {
	collector := identity.ActivityCollector{UDP: o.UDP, Zones: o.Zones, InitiationEvents: o.InitiationEvents}
	for {
		if o.ZoneSource != nil {
			collector.Zones = o.ZoneSource()
		}
		var snapshot identity.ActivitySnapshot
		serveprofile.Work(ctx, "activity_collection", func() { snapshot = collector.Collect() })
		o.publish(snapshot)
		timer := time.NewTimer(o.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func (o *Observer) Snapshot() identity.ActivitySnapshot {
	o.mu.RLock()
	defer o.mu.RUnlock()
	snapshot := o.snapshot
	if !snapshot.Collected.IsZero() && time.Since(snapshot.Collected) > o.interval+5*time.Second {
		snapshot.Rows = nil
		snapshot.Processes = nil
		snapshot.Complete = false
		snapshot.Error = "Collection overdue; old activity withheld"
	}
	return snapshot
}

// ConnectionSample is independent of publishing, byte accounting and policy.
func (o *Observer) ConnectionSample(localPort uint16) identity.ConnectionSample {
	return identity.CollectConnectionSample(localPort, o.AnalyzeRuntime)
}

// Count the encoded payload without retaining a second multi-megabyte
// copy of the snapshot. Encoder.Encode adds exactly one trailing newline.
type encodedSize int

func (n *encodedSize) Write(p []byte) (int, error) { *n += encodedSize(len(p)); return len(p), nil }

const maxSnapshot = 3 << 20

const budgetIssue = "Activity truncated at 3 MiB snapshot budget"

// Encode rows in bounded batches. The JSON encoder can otherwise grow its
// temporary buffer to the size of the whole inventory before the first Write.
func snapshotSize(snapshot identity.ActivitySnapshot) (int, error) {
	var size encodedSize
	enc := json.NewEncoder(&size)
	rows := snapshot.Rows
	// A large process map can itself approach the snapshot budget. Count
	// entries independently, without sorting or encoding the whole map.
	processes := snapshot.Processes
	if len(processes) > 64 {
		snapshot.Processes = map[string]identity.ActivityProcess{}
	}
	snapshot.Rows = rows[:0] // preserve null versus []
	if err := enc.Encode(snapshot); err != nil {
		return 0, err
	}
	size-- // trailing newline
	if len(processes) > 64 {
		for id, proc := range processes {
			if err := enc.Encode(id); err != nil {
				return 0, err
			}
			if err := enc.Encode(proc); err != nil {
				return 0, err
			}
		}
		// The two newlines per entry count the colon and comma. The
		// empty map in the header already contributed both braces.
		size--
	}
	for part := range slices.Chunk(rows, 64) {
		if err := enc.Encode(part); err != nil {
			return 0, err
		}
		size -= 2 // remove brackets, count the newline as a separating comma
	}
	if len(rows) > 0 {
		size-- // no final comma
	}
	return int(size), nil
}

// Fit a single cookie-ordered prefix at publication. Keep the entire owner set
// and its process evidence together. Never retain the backing array of the tail.
func budgetPrefix(s identity.ActivitySnapshot) (identity.ActivitySnapshot, bool) {
	out := s
	out.Complete = false
	out.Rows = []identity.ActivityRow{}
	out.Processes = map[string]identity.ActivityProcess{}
	// Reserve room for the user-scope notice added by the API.
	issues := s.Issues
	if len(issues) > 254 {
		issues = append(slices.Clone(issues[:253]), strings.Join(issues[253:], " / "))
	}
	out.Issues = append(issues[:len(issues):len(issues)], budgetIssue)
	// The full category counts bound the eventual prefix counts.
	base, err := snapshotSize(out)
	if err != nil || base > maxSnapshot {
		return s, false
	}
	out.OwnershipCounts = map[string]int{}
	used := encodedSize(base)
	enc := json.NewEncoder(&used)
	for i := range s.Rows {
		row := &s.Rows[i]
		// Each newline pays for a comma or colon, conservatively including
		// a separator for the first element of each container.
		if enc.Encode(row) != nil {
			return s, false
		}
		for _, id := range row.Owners {
			if _, ok := out.Processes[id]; ok {
				continue
			}
			p, ok := s.Processes[id]
			if !ok || enc.Encode(id) != nil || enc.Encode(p) != nil {
				return s, false
			}
			out.Processes[id] = p
		}
		if int(used) > maxSnapshot {
			break
		}
		out.OwnershipCounts[row.OwnershipCategory]++
		out.Rows = s.Rows[:i+1]
	}
	if len(out.Rows) == 0 {
		return s, false
	}
	out.Rows = slices.Clone(out.Rows)
	// Discard any processes added while measuring the first omitted row.
	clear(out.Processes)
	for _, row := range out.Rows {
		for _, id := range row.Owners {
			out.Processes[id] = s.Processes[id]
		}
	}
	n, err := snapshotSize(out)
	if err != nil || n > maxSnapshot {
		return s, false
	}
	return out, true
}

func (o *Observer) publish(snapshot identity.ActivitySnapshot) {
	if o.Annotate != nil {
		serveprofile.Work(context.Background(), "activity_wine", func() { o.Annotate(&snapshot) })
	}
	// Cap serialized API retention as well as row/process counts. Never return an
	// old success as current after a failure or oversized snapshot.
	size, err := snapshotSize(snapshot)
	if size > maxSnapshot {
		// Optional display labels must never displace live socket evidence.
		trimmed := false
		for i := range snapshot.Rows {
			row := &snapshot.Rows[i]
			if row.WineOpening != nil || row.CheckedHolder != nil || row.SharedExecutable != "" {
				row.WineOpening = nil
				row.CheckedHolder = nil
				row.SharedExecutable = ""
				trimmed = true
			}
		}
		if trimmed {
			size, err = snapshotSize(snapshot)
		}
	}
	if err != nil || size > maxSnapshot {
		var ok bool
		if err == nil {
			snapshot, ok = budgetPrefix(snapshot)
		}
		if !ok {
			snapshot.Rows = nil
			snapshot.Processes = nil
			snapshot.Complete = false
			snapshot.Error = "Snapshot exceeded 3 MiB response budget"
			if err != nil {
				snapshot.Error = "Activity snapshot encoding failed"
			}
		}
	}
	if o.Observed != nil {
		serveprofile.Work(context.Background(), "accounting", func() { o.Observed(snapshot) })
	}
	o.mu.Lock()
	o.snapshot = snapshot
	o.mu.Unlock()
}
