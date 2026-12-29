package queue

import (
	"flowgate/internal/daemon"
	"flowgate/internal/phasea"
	"flowgate/internal/queuehealth"
	"sync"
	"time"
)

const MaxRetainedPackets = 64
const MaxRetainedBytes = 1 << 20
const MaxFlowBytes = 65536
const MaxFlowPackets = 4

// No payload copy is retained in Go. The kernel retains the packet until verdict.
type held struct {
	binding     *queueBinding
	order       string
	flow        string
	id          uint32
	size        int
	event       string
	fingerprint string
	deadline    time.Time
}
type Retainer struct {
	guard      func(string) func() bool
	admit      func(uint32) bool
	resolve    func(held) string
	diagnostic func(queuehealth.Cause)
	flushMu    sync.Mutex // serialize flushes, never block Add on attribution
	mu         sync.Mutex
	packets    []held
	bytes      int
}

func (r *Retainer) Add(id uint32, size int, v daemon.Event) bool {
	return r.add(nil, id, size, v)
}
func (r *Retainer) add(binding *queueBinding, id uint32, size int, v daemon.Event) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	count, bytes := 0, 0
	for _, p := range r.packets {
		if p.flow == v.Flow.Key()+"|"+v.Token {
			count++
			bytes += p.size
		}
	}
	max := MaxFlowPackets
	if v.Flow.Protocol == "tcp" {
		max = 1
	} // collapse retransmitted SYNs
	if size < 0 || len(r.packets) >= MaxRetainedPackets || r.bytes+size > MaxRetainedBytes || count >= max || bytes+size > MaxFlowBytes {
		return false
	}
	var order string
	if v.Rule == phasea.NetworkReview {
		if r.admit != nil && !r.admit(id) {
			return false
		}
		order = v.Flow.NetNS + "|" + v.Flow.Local.String()
	}
	r.packets = append(r.packets, held{binding, order, v.Flow.Key() + "|" + v.Token, id, size, v.ID, v.Attribution.Fingerprint, v.Deadline})
	r.bytes += size
	return true
}
func (r *Retainer) Flush(now time.Time, state func(string, string) string, verdict func(uint32, bool) error, stop bool) error {
	r.flushMu.Lock()
	defer r.flushMu.Unlock()
	r.mu.Lock()
	batch := append([]held(nil), r.packets...)
	r.mu.Unlock()
	var remaining []held
	releasedBytes := 0
	var first error
	var pending map[string]bool
	for _, p := range batch {
		s := "drop"
		// The supplied tick may be stale after an earlier packet's slow check
		// (or after waiting for another flush). Never resolve an expired packet.
		if !stop && now.Before(p.deadline) && time.Now().Before(p.deadline) {
			// An approval can land in the middle of a flush. A later
			// peer on the same socket may not pass an earlier pending send.
			if pending[p.order] {
				s = "pending"
			} else if r.resolve != nil {
				s = r.resolve(p)
			} else {
				s = state(p.event, p.fingerprint)
			}
		}
		// Deadline is independently checked after potentially slow attribution.
		if !stop && s == "pending" && time.Now().Before(p.deadline) {
			if p.order != "" {
				if pending == nil {
					pending = map[string]bool{}
				}
				pending[p.order] = true
			}
			remaining = append(remaining, p)
			continue
		}
		send, diagnostic := verdict, r.diagnostic
		if p.binding != nil {
			send, diagnostic = p.binding.send, p.binding.health.Add
		}
		if diagnostic != nil {
			if stop {
				diagnostic(queuehealth.RetainedShutdown)
			} else if !time.Now().Before(p.deadline) {
				diagnostic(queuehealth.RetainedDeadline)
			}
		}
		allow := s == "allow" && time.Now().Before(p.deadline)
		var guard func() bool
		if allow && p.binding != nil && r.guard != nil {
			guard = r.guard(p.event)
		}
		var err error
		if guard != nil {
			_, err = p.binding.processor.verdict(p.id, allow, func() bool { return time.Now().Before(p.deadline) && guard() })
		} else {
			err = send(p.id, allow)
		}
		if err != nil && first == nil {
			first = err
		}
		releasedBytes += p.size
	}
	r.mu.Lock()
	r.packets = append(remaining, r.packets[len(batch):]...)
	r.bytes -= releasedBytes
	r.mu.Unlock()
	return first
}

func (r *Retainer) gauges() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.packets), r.bytes
}
