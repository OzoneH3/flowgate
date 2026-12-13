package tui

import (
	"slices"
	"strconv"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
)

type result struct {
	query   daemon.Request
	reply   daemon.Response
	err     error
	started time.Time
}

// Only the UI loop owns client state. Read calls never block input.
type client struct {
	call                                 func(daemon.Request) (daemon.Response, error)
	results                              chan result
	reading, again, waiting              bool
	sampling, readingLimits, readingPage bool
	revision                             string
}

func newClient(path string) *client {
	return &client{
		call:    func(q daemon.Request) (daemon.Response, error) { return daemon.Call(path, q) },
		results: make(chan result, 6),
	}
}

func (c *client) send(q daemon.Request) {
	started := time.Now()
	go func() {
		r, err := c.call(q)
		c.results <- result{q, r, err, started}
	}()
}

func (c *client) refresh() {
	if c.reading {
		c.again = true
		return
	}
	c.reading = true
	c.send(daemon.Request{Version: 1, Operation: "list"})
}

func (c *client) watch(m *model) {
	if c.waiting || !m.live || c.revision == "" {
		return
	}
	c.waiting = true
	c.send(daemon.Request{Version: 1, Operation: "pending-wait", Generation: m.generation, AfterSnapshot: c.revision})
}

func (c *client) apply(m *model, v result, now time.Time) {
	r := v.reply
	switch v.query.Operation {
	case "decision-log", "usage-history":
		c.readingPage = false
		m.acceptPage(v)
	case "rule-preview", "observed-rule-preview", "rule-save", "observed-rule-save", "upload-configure":
		if save := m.acceptEdit(v, now); save != nil {
			c.send(save.request)
			return
		}
		c.refresh()
	case "decide":
		m.finish(r, v.err)
		c.refresh()
	case "upload-status":
		c.readingLimits = false
		if m.live && v.query.Generation == m.generation {
			m.limits.accept(v, now)
			m.filterApps()
		}
	case "observed-usage":
		c.sampling = false
		if !m.live || v.query.Generation != m.generation {
			return
		}
		if v.err != nil || r.Version != 1 || r.Generation != m.generation {
			r.ObservedUsage = nil
		}
		m.meter.sample(r.ObservedUsage, now)
		m.updateApps()
	case "pending-wait":
		c.waiting = false
		if v.err != nil || !m.live || r.Version != 1 || !r.ReadOnly || r.Generation != m.generation || c.revision == "" || !slices.Contains(r.Capabilities, daemon.PendingWakeCapability) {
			return
		}
		if r.SnapshotRevision != "" {
			next, err := strconv.ParseUint(r.SnapshotRevision, 10, 64)
			current, _ := strconv.ParseUint(c.revision, 10, 64)
			if err == nil && next > current {
				c.refresh()
				return
			}
		}
		if now.Sub(v.started) >= time.Second {
			c.watch(m)
		}
	case "list":
		c.reading = false
		switch {
		case v.err != nil:
			m.disconnect(v.err.Error())
		case r.Version != 1 || r.Generation == "" || r.Stopping || now.Sub(v.started) > 4*time.Second ||
			(!r.SnapshotAt.IsZero() && now.Sub(r.SnapshotAt) > 4*time.Second):
			m.disconnect("No current daemon snapshot")
		default:
			m.update(r, now)
			// A traffic query can be slow or unavailable. Never hold a
			// time-sensitive permission prompt behind it.
			if !c.sampling && slices.Contains(r.Capabilities, accounting.Capability) {
				c.sampling = true
				c.send(daemon.Request{Version: 1, Operation: "observed-usage", Generation: r.Generation})
			}
			// One read covers every application. Bursts of queue wakeups
			// must not trigger a burst of shaping requests.
			if !c.readingLimits && m.limits.support.available && !now.Before(m.limits.next) {
				c.readingLimits = true
				m.limits.next = now.Add(1500 * time.Millisecond)
				c.send(daemon.Request{Version: 1, Operation: "upload-status", Generation: r.Generation})
			}
			c.revision = ""
			if !r.ReadOnly && slices.Contains(r.Capabilities, daemon.PendingWakeCapability) {
				if n, err := strconv.ParseUint(r.SnapshotRevision, 10, 64); err == nil && n > 0 {
					c.revision = r.SnapshotRevision
					c.watch(m)
				}
			}
		}
		if c.again {
			c.again = false
			c.refresh()
		}
	}
}
