package tui

import (
	"fmt"
	"time"

	"flowgate/internal/daemon"
)

func secondsLabel(seconds int64) string {
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	}
	if seconds%60 == 0 {
		return fmt.Sprintf("%dm", seconds/60)
	}
	return fmt.Sprintf("%dm %ds", seconds/60, seconds%60)
}

func remainingSeconds(deadline, now time.Time) int64 {
	left := max(0, deadline.Sub(now))
	if left == 0 {
		return 0
	}
	return int64(1 + (left-1)/time.Second)
}

// Later has no permission effect. Until an action is selected, show the
// conditional Allow case, labelled as such. Never interpret a scope sentence
// or use the request deadline to estimate a permission lifetime.
func (m *model) queueEffect() string {
	e := m.card.DecisionEffects
	switch {
	case e == nil:
		return ""
	case m.review.remember && m.choice == 2:
		return e.BlockRemember
	case m.review.remember:
		return e.AllowRemember
	case m.choice == 2:
		return e.BlockOnce
	default:
		return e.AllowOnce
	}
}

func (m *model) singleScope() string {
	switch m.queueEffect() {
	case daemon.QueueFutureOnly:
		return "Future only"
	case daemon.QueueReprompt:
		return "Held only"
	case daemon.QueueRecheck, daemon.QueueDiscard:
		if m.card.Flow.Protocol == "tcp" {
			return "1 connection"
		}
		return "1 UDP flow"
	default:
		return "No rule"
	}
}

// onceFooter describes the selected action, not the time left to decide.
// The daemon's full scope remains in the review, including on legacy servers.
func (m *model) onceFooter(w int) string {
	const suffix = " · no saved rule"
	const fallback = "See request scope" + suffix
	mode := m.queueEffect()
	tcp := m.card.Flow.Protocol == "tcp"
	if mode == daemon.QueueReprompt && m.choice == 2 && !tcp {
		return "Block held packets only · may prompt again" + suffix
	}
	d := m.card.DecisionEffects
	if d == nil || d.OnceWindowSeconds <= 0 {
		return fallback
	}
	window := secondsLabel(d.OnceWindowSeconds)
	var effect string
	switch {
	case mode == daemon.QueueFutureOnly && m.choice == 1 && !tcp:
		effect = "Future sends only · " + window + " · retry required"
	case mode == daemon.QueueRecheck && m.choice == 1:
		effect = "Allow 1 UDP flow for " + window
		if tcp {
			effect = "Allow 1 TCP connection · " + window + " to admit"
		}
		if full := effect + suffix + " · delivery unconfirmed"; width(full) <= w {
			return full
		}
	case mode == daemon.QueueDiscard && m.choice == 2:
		effect = "Block 1 UDP flow for " + window
		if tcp {
			effect = "Block 1 TCP connection for " + window
		}
	default:
		return fallback
	}
	if width(effect+suffix) > w {
		return fallback
	}
	return effect + suffix
}

func (m *model) decisionEffects(p *infoPanel, compact bool, now time.Time) {
	e, r := m.card, &m.review
	mode := m.queueEffect()
	action, ink := "If allowed", lime
	if m.choice == 1 {
		action = "Allow"
	} else if m.choice == 2 {
		action, ink = "Block", red
	}
	duration, label := "Unavailable", "Permission duration"
	if m.choice == 2 {
		label = "Block duration"
	}
	switch {
	case r.remember:
		duration = durationLabel(r.duration)
		if r.fields.Process && r.duration == 0 {
			duration = "Until exit or restart"
		}
	case mode == daemon.QueueReprompt:
		duration = "Held packets only"
	case e.DecisionEffects != nil && e.DecisionEffects.OnceWindowSeconds > 0:
		duration = secondsLabel(e.DecisionEffects.OnceWindowSeconds)
		if e.Flow.Protocol == "tcp" && m.choice != 2 {
			label = "Admission window"
		}
	}
	if compact {
		if e.Flow.Protocol == "tcp" && !r.remember && m.choice != 2 && duration != "Unavailable" {
			duration += " to admit"
		}
		p.field(action, duration, ink)
	} else {
		p.field("Decision deadline", secondsLabel(remainingSeconds(e.Deadline, now)), amber)
		kind := "No saved rule"
		if r.remember {
			kind = "Temporary rule"
			if r.duration == 0 {
				kind = "Persistent rule"
			}
			if r.fields.Process {
				kind = "Process rule"
			}
		}
		p.field(action, kind, ink)
		p.field(label, duration, text)
	}
	if r.remember && r.fields.Process && r.duration > 0 {
		p.line("Ends sooner on process exit or daemon restart.", amber)
	}
	switch mode {
	case daemon.QueueFutureOnly:
		if compact {
			p.field("Queue", "Discarded · retry", amber)
		} else {
			p.field("Applies to", "Future sends only", cyan)
			p.field("Queued packets", "Discarded", amber)
			p.field("Application retry", "Required", amber)
		}
	case daemon.QueueDiscard, daemon.QueueReprompt:
		p.field("Queued packets", "Discarded", amber)
		if mode == daemon.QueueReprompt {
			p.line("The next packet may prompt again.", amber)
		}
	case daemon.QueueRecheck:
		p.field("Queued packets", "May proceed", text)
		if !compact {
			p.line("FlowGate checks held packets again. Delivery is unconfirmed.", muted)
		}
	default:
		p.field("Queued packets", "Unavailable", muted)
	}
}
