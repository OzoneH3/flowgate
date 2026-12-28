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

// Element costs include a separator. They belong only to this publication,
// before any caller projection. Never retain a row or process in the index.
type snapshotCosts struct {
	rows      []int
	processes map[string]int
}

// Both containers are present on the wire, including when nil. Count
// their empty form separately so the header can change after truncation.
func headerSize(s identity.ActivitySnapshot) (int, error) {
	s.Rows = s.Rows[:0]
	if s.Processes != nil {
		s.Processes = map[string]identity.ActivityProcess{}
	}
	var size encodedSize
	if err := json.NewEncoder(&size).Encode(s); err != nil {
		return 0, err
	}
	return int(size) - 1, nil
}

func (costs *snapshotCosts) measure(s identity.ActivitySnapshot) (int, error) {
	base, err := headerSize(s)
	if err != nil {
		return 0, err
	}
	costs.rows = make([]int, len(s.Rows))
	costs.processes = make(map[string]int, len(s.Processes))
	var size encodedSize
	enc := json.NewEncoder(&size)
	for id, proc := range s.Processes {
		before := size
		if err := enc.Encode(id); err != nil {
			return 0, err
		}
		if err := enc.Encode(proc); err != nil {
			return 0, err
		}
		// Newlines pay for the colon and comma.
		costs.processes[id] = int(size - before)
	}
	for i := range s.Rows {
		before := size
		if err := enc.Encode(&s.Rows[i]); err != nil {
			return 0, err
		}
		costs.rows[i] = int(size - before)
	}
	return base + elementSize(int(size), s), nil
}

// Neither nonempty container has a trailing comma.
func elementSize(total int, s identity.ActivitySnapshot) int {
	if len(s.Rows) > 0 {
		total--
	}
	if len(s.Processes) > 0 {
		total--
	}
	return total
}

// Fit a single cookie-ordered prefix at publication. Keep the entire owner set
// and its process evidence together. Never retain the backing array of the tail.
func (costs snapshotCosts) budgetPrefix(s identity.ActivitySnapshot) (identity.ActivitySnapshot, bool) {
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
	base, err := headerSize(out)
	if err != nil || base > maxSnapshot {
		return s, false
	}
	out.OwnershipCounts = map[string]int{}
	used, included := base, 0
	for i := range s.Rows {
		row := &s.Rows[i]
		// Each newline pays for a comma or colon, conservatively including
		// a separator for the first element of each container.
		used += costs.rows[i]
		for _, id := range row.Owners {
			if _, ok := out.Processes[id]; ok {
				continue
			}
			size, ok := costs.processes[id]
			if !ok {
				return s, false
			}
			used += size
			out.Processes[id] = s.Processes[id]
		}
		if used > maxSnapshot {
			break
		}
		included = used - base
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
	// The header now contains the actual prefix counts. The included
	// elements are unchanged from the measurement above.
	n, err := headerSize(out)
	if err != nil || n+elementSize(included, out) > maxSnapshot {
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
	var costs snapshotCosts
	size, err := costs.measure(snapshot)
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
			size, err = costs.measure(snapshot)
		}
	}
	if err != nil || size > maxSnapshot {
		var ok bool
		if err == nil {
			snapshot, ok = costs.budgetPrefix(snapshot)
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
