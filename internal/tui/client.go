package tui

import (
	"slices"
	"strconv"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/daemon"
)

const maxListAge = 4 * time.Second

type result struct {
	temporary *udpCommand
	query     daemon.Request
	reply     daemon.Response
	err       error
	started   time.Time
	draft     *submission // local correlation, never sent to the daemon
}

// Only the UI loop owns client state. Read calls never block input.
type client struct {
	path                                 string
	call                                 func(daemon.Request) (daemon.Response, error)
	results                              chan result
	reading, again, waiting              bool
	sampling, readingLimits, readingPage bool
	revision                             string
	obsoleteGeneration                   string
}

func newClient(path string) *client {
	return &client{
		path:    path,
		call:    func(q daemon.Request) (daemon.Response, error) { return daemon.Call(path, q) },
		results: make(chan result, 6),
	}
}

func (c *client) send(q daemon.Request) {
	c.dispatch(q, nil)
}

func (c *client) dispatch(q daemon.Request, draft *submission) {
	started := time.Now()
	go func() {
		r, err := c.call(q)
		c.results <- result{query: q, reply: r, err: err, started: started, draft: draft}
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
	if v.temporary != nil {
		before := m.temporary.hasQuestion()
		m.temporary.receive(v, now)
		if before != m.temporary.hasQuestion() {
			m.filterApps()
		}
		return
	}
	r := v.reply
	// A generation-bound refusal invalidates the displayed snapshot before
	// the next list. Neither a wake hint nor a late reply to a retired
	// generation has that authority.
	if m.live && v.query.Operation != "pending-wait" && v.query.Generation == m.generation &&
		r.Version == 1 && r.Generation != "" && r.Generation != m.generation &&
		r.Error != "" && (r.ErrorCode == "generation_conflict" || r.ErrorCode == "stale_generation") {
		c.obsoleteGeneration = m.generation
		m.disconnect("Daemon changed · waiting for a current snapshot")
	}
	switch v.query.Operation {
	case "decision-preview":
		m.acceptDecisionPreview(v, now)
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
		tx := m.sending
		if tx == nil || tx.request.Generation != v.query.Generation || tx.request.ID != v.query.ID ||
			tx.request.PreviewToken != v.query.PreviewToken {
			return
		}
		// A lost acknowledgement can follow a committed Remember. Only
		// query the existing receipt. Neither path retries the decision.
		if tx.rule != nil && m.live && m.generation == v.query.Generation &&
			(v.err != nil && r.Version == 0 || r.ErrorCode == "snapshot_unavailable" || r.ErrorCode == "receipt_pending") {
			m.note = "Checking decision receipt…"
			c.send(daemon.Request{Version: 1, Operation: "decision-status", Generation: m.generation, PreviewToken: tx.request.PreviewToken})
			return
		}
		m.finish(r, v.err)
		c.refresh()
	case "decision-status":
		tx, receipt := m.sending, r.DecisionReceipt
		if tx == nil || tx.rule == nil || tx.request.Generation != v.query.Generation || tx.request.PreviewToken != v.query.PreviewToken {
			return
		}
		if v.err != nil || r.Error != "" || r.ErrorCode != "" || receipt == nil || receipt.State != "committed" ||
			receipt.Preview.Token != tx.request.PreviewToken || receipt.Preview.EventID != tx.request.ID ||
			receipt.Preview.Generation != tx.request.Generation || !sameRule(receipt.Preview.Rule, *tx.rule) {
			r = daemon.Response{}
		} else {
			r.Decision, r.SavedRule = receipt.Decision, receipt.SavedRule
		}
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
		case r.Version != 1 || r.Generation == "" || r.Generation == c.obsoleteGeneration ||
			r.Stopping || r.Error != "" || r.ErrorCode != "" || now.Sub(v.started) > maxListAge ||
			(!r.SnapshotAt.IsZero() && now.Sub(r.SnapshotAt) > maxListAge):
			m.disconnect("No current daemon snapshot")
		default:
			c.obsoleteGeneration = ""
			m.update(r, now)
			// Receiving a delayed list does not renew its evidence.
			m.limitUntil(v.started.Add(maxListAge))
			if !r.SnapshotAt.IsZero() {
				m.limitUntil(r.SnapshotAt.Add(maxListAge))
			}
			m.temporary.bind(c.path, r, m.readOnly)
			// A traffic query can be slow or unavailable. Never hold a
			// time-sensitive permission prompt behind it.
			if !c.sampling && slices.Contains(r.Capabilities, accounting.Capability) {
				c.sampling = true
				c.send(daemon.Request{Version: 1, Operation: "observed-usage", Generation: r.Generation})
			}
			c.syncLimits(m, now)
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

// One status request covers all rows. Refresh live evidence separately
// from the one-second application list without polling the whole dashboard.
func (c *client) syncLimits(m *model, now time.Time) {
	v := &m.limits
	if !m.live || m.generation == "" || c.readingLimits || !v.support.available || now.Before(v.next) {
		return
	}
	interval := 1500 * time.Millisecond
	if v.support.coverage {
		interval = 750 * time.Millisecond
		if len(v.config.Caps) > 0 {
			interval = 400 * time.Millisecond
		}
	}
	v.next = now.Add(interval)
	c.readingLimits = true
	c.send(daemon.Request{Version: 1, Operation: "upload-status", Generation: m.generation})
}
