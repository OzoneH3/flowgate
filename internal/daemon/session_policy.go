package daemon

import (
	"log"
	"net/netip"

	"flowgate/internal/policy"
)

// replaceRulesLocked is the publication point, including Remember and bulk
// deletion. Run only after successful validation and any durable transaction.
// Builders must leave the published rules immutable. Compare with the untouched
// prior slice, including superseded and disabled entries. Callers invalidate
// the queue epoch and acceleration under the same lock.
func (e *Engine) replaceRulesLocked(next []policy.Rule) {
	before := e.rules
	e.rules = next
	for token, review := range e.sessionReviews {
		review.lease.session.pin.Close()
		delete(e.sessionReviews, token)
	}
	if len(e.sessions) == 0 {
		return
	}
	// No cached answer, held-packet lookup or reply witness crosses publication.
	// A surviving permission can only be used through a new policy evaluation.
	for key, v := range e.events {
		if v.sessionPin != nil {
			delete(e.events, key)
		}
	}
	for id, l := range e.sessions {
		s := l.session
		if s.unchangedPolicy(before, next) && e.sessionCurrentLocked(l) {
			continue
		}
		e.noteWineEndLocked(l, "policy dependency changed or proof unavailable")
		log.Printf("process permission %s ended: policy dependency changed or proof unavailable", id)
		s.pin.Close()
		delete(e.sessions, id)
	}
	e.publishSessionHintsLocked()
}

func (e *Engine) sessionCurrentLocked(l *processLease) bool {
	s := l.session
	if s.flow.NetworkScope != e.Zones.ClassifyFlow(s.flow) || !s.pin.Current() {
		return false
	}
	if !l.Until.IsZero() && !e.Now().Before(l.Until) {
		return false
	}
	if s.ask.ID == "" {
		return s.view.Rule == "default-ask"
	}
	r := e.ruleLocked(s.ask.ID)
	return r != nil && r.Version == s.ask.Version && r.Action == "ask" && !r.Disabled &&
		e.targetStateLocked(*r).State == "active"
}

// Compare the ordered subsequences that could affect ANY covered flow. Both
// sides matter: removing or retargeting a restriction could expand a wildcard
// permission. Include disabled, expired and superseding rules and compare the
// complete rule, including version. A false positive only retires a permission.
// The actual winner, conflicts, process and socket are still checked on use.
func (s *sessionBinding) unchangedPolicy(before, next []policy.Rule) bool {
	shared := s.rootSources(before, next)
	advance := func(rules []policy.Rule) []policy.Rule {
		for len(rules) != 0 && !s.policyCandidate(&rules[0], shared) {
			rules = rules[1:]
		}
		return rules
	}
	for {
		before, next = advance(before), advance(next)
		if len(before) == 0 || len(next) == 0 {
			return len(before) == len(next)
		}
		if before[0] != next[0] {
			return false
		}
		before, next = before[1:], next[1:]
	}
}

func (s *sessionBinding) policyCandidate(r *policy.Rule, shared map[string]bool) bool {
	x := &r.Filter
	if x.Direction != s.view.Direction || !(s.protocol("tcp") && policy.ProtocolMatches(x.Protocol, "tcp") || s.protocol("udp") && policy.ProtocolMatches(x.Protocol, "udp")) {
		return false
	}
	// Only the selected service port can exclude a rule. The other end can
	// change on every request. Keep ranges and legacy endpoint forms unless
	// their disjointness is established by another field.
	port := x.RemotePort
	if x.Direction == "incoming" {
		port = x.LocalPort
	}
	if p := s.view.ServicePort; p != 0 && port != 0 && port != p {
		return false
	}
	if s.view.RemoteAddress != "*" && x.RemoteAddress != "" && x.RemoteAddress != "*" {
		if addr, err := netip.ParseAddr(x.RemoteAddress); err == nil && addr.Unmap() != s.flow.Remote.Addr().Unmap() {
			return false
		}
	}
	// Only direct, single-owner native or corroborated Wine traffic is
	// eligible. Process rules also require the applicable application key.
	return r.NetworkEndpoint || x.AllPrograms || r.Preset != nil ||
		x.Application == s.view.Application || shared[x.Application]
}

func (s *sessionBinding) rootSources(sets ...[]policy.Rule) map[string]bool {
	// A non-shared update to the original user's program scope can mask a
	// shared rule for root. Include that user's other settings for this key.
	var shared map[string]bool
	if s.view.UID == 0 {
		for _, rules := range sets {
			for i := range rules {
				r := &rules[i]
				if r.RootApplication == s.view.Application {
					if shared == nil {
						shared = make(map[string]bool)
					}
					shared[r.Filter.Application] = true
				}
			}
		}
	}
	return shared
}
