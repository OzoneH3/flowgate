package queue

import (
	"context"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/queuehealth"
	"runtime/pprof"
	"strings"
	"sync/atomic"
	"time"
)

// Function boundaries allow testing packet lifetime without a privileged queue.
// Only observe may create a prompt; verdict reports the action actually sent.
type packetProcessor struct {
	rejectPhase      func(uint32, string)
	preparePhase     func(uint32, *daemon.Event, time.Time) bool
	decisionObserved func(daemon.Event, bool)
	batchObserve     func(identity.Flow, string, int, bool) (func() daemon.Event, bool)
	ctx              context.Context
	observe          func(identity.Flow, string) daemon.Event
	tryObserve       func(identity.Flow, string) (daemon.Event, bool)
	retain           func(uint32, int, daemon.Event) bool
	record           func(daemon.Event, string, error)
	verdict          func(uint32, bool, func() bool) (bool, error)
	expired          *atomic.Uint64
	diagnostic       func(queuehealth.Cause)
	policyEpoch      func() uint64
}

func (p *packetProcessor) process(j packetJob, stopping bool) {
	p.processStage(j, stopping, true)
}

// False hands the untouched packet to the census lane; no event or verdict
// exists yet. The scheduler keeps ownership and endpoint ordering across lanes.
func (p *packetProcessor) processStage(j packetJob, stopping, census bool) bool {
	if stopping || p.ctx.Err() != nil || !time.Now().Before(j.deadline) {
		p.expired.Add(1)
		p.expiredJob(j.id, stopping)
		p.verdict(j.id, false, nil)
		return true
	}
	// Observe resolves fresh ownership, then evaluates current policy. Never
	// pre-resolve a queued job: its socket may have been replaced while waiting.
	var v daemon.Event
	if census {
		v = p.observe(j.flow, j.token)
	} else {
		var ok bool
		v, ok = p.tryObserve(j.flow, j.token)
		if !ok {
			return false
		}
	}
	p.finish(j, v)
	return true
}

// eventHorizon is when a decided event stops authorizing a verdict (zero: no
// event-level horizon; the packet deadline still applies). For an ordinary
// rule-allowed event, Deadline is only Observe's cache lifetime, which it reuses
// until just before then, so it must not drop the packet; a temporary deciding
// rule's expiry still bounds it. Once/For-a-while admissions are 30-second flow
// leases whose Deadline is the permission horizon. Other states keep Deadline.
func eventHorizon(v daemon.Event) time.Time {
	_, until := v.QueueSchedulingHint()
	if v.State == "allowed" && (strings.HasPrefix(v.Rule, "once:") || strings.HasPrefix(v.Rule, "while:")) &&
		(until.IsZero() || v.Deadline.Before(until)) {
		return v.Deadline
	}
	return until
}

func (p *packetProcessor) finish(j packetJob, v daemon.Event) {
	horizon := eventHorizon(v)
	now := time.Now()
	live := p.ctx.Err() == nil && now.Before(j.deadline) && (horizon.IsZero() || now.Before(horizon))
	var exception bool
	if live && p.preparePhase != nil {
		prepared := v
		exception = p.preparePhase(j.id, &prepared, j.deadline)
		v = prepared
	}
	if live && v.State == "awaiting-decision" {
		if p.retain(j.id, j.size, v) {
			if p.decisionObserved != nil {
				p.decisionObserved(v, false)
			}
			p.record(v, daemon.VerdictHeld, nil)
			return
		}
		p.rejection(queuehealth.RetentionCapacity)
	}
	if !live {
		p.expired.Add(1)
		p.expiredJob(j.id, false)
	}
	// A write-timeout retry may re-send Allow only while the decision still holds.
	// The prepared event and its deciding rule are private copies. Capture
	// only their immutable limits, then revalidate on every write attempt.
	epoch, _ := v.QueueSchedulingHint()
	until, deadline := eventHorizon(v), j.deadline
	valid := func() bool {
		now := time.Now()
		return p.ctx.Err() == nil && p.policyEpoch != nil && p.policyEpoch() == epoch && v.SessionLive() &&
			now.Before(deadline) && (until.IsZero() || now.Before(until))
	}
	allowed, err := p.verdict(j.id, live && (v.State == "allowed" || exception), valid)
	if p.decisionObserved != nil && err == nil {
		p.decisionObserved(v, allowed && !exception)
	}
	outcome := daemon.VerdictDropped
	if err != nil {
		outcome = daemon.VerdictFailed
	} else if allowed {
		outcome = daemon.VerdictAccepted
	}
	p.record(v, outcome, err)
}

func (p *packetProcessor) processBatch(jobs []packetJob, stopping, census bool) bool {
	work := "queue_general"
	if census {
		work = "queue_census"
	}
	var done bool
	pprof.Do(p.ctx, pprof.Labels("flowgate_work", work), func(context.Context) { done = p.processBatchProfiled(jobs, stopping, census) })
	return done
}
func (p *packetProcessor) processBatchProfiled(jobs []packetJob, stopping, census bool) bool {
	live := make([]packetJob, 0, len(jobs))
	for _, j := range jobs {
		if !stopping && p.ctx.Err() == nil && time.Now().Before(j.deadline) {
			live = append(live, j)
		}
	}
	var decide func() daemon.Event
	if len(live) != 0 {
		var ok bool
		decide, ok = p.batchObserve(live[0].flow, live[0].token, len(live), census)
		if !ok {
			return false
		} // no side effects, including for expired members
	}
	index := 0
	for _, j := range jobs {
		if index < len(live) && live[index].id == j.id {
			p.finish(j, decide())
			index++
		} else {
			p.expired.Add(1)
			p.expiredJob(j.id, stopping)
			p.verdict(j.id, false, nil)
		}
	}
	return true
}

// Only emit a review diagnostic for a packet already linked to its watch
// or permission at capture. This does not start a review for uninspected work.
func (p *packetProcessor) expiredJob(id uint32, stopping bool) {
	cause := stoppingOrCancelled(p.ctx, stopping)
	p.rejection(cause)
	if p.rejectPhase != nil {
		if cause == queuehealth.Shutdown {
			p.rejectPhase(id, "shutdown")
		} else {
			p.rejectPhase(id, "deadline")
		}
	}
}

func stoppingOrCancelled(ctx context.Context, stopping bool) queuehealth.Cause {
	if stopping || ctx.Err() != nil {
		return queuehealth.Shutdown
	}
	return queuehealth.Deadline
}
func (p *packetProcessor) rejection(c queuehealth.Cause) {
	if p.diagnostic != nil {
		p.diagnostic(c)
	}
}
