package policy

import "flowgate/internal/identity"

// FlowCandidates discards only immutable direction/protocol/port mismatches,
// before expensive target and interface validation. It is not authorization.
// All rules in the same ProgramScope agree on these fields, including disabled
// or expired replacements; filtering cannot revive an older program setting.
// Endpoint rules have a separate evaluator and are always retained.
func FlowCandidates(rules []Rule, f identity.Flow) []Rule {
	// Check only the fields needed for filtering. Count first so a sparse
	// match does not allocate or copy a full ruleset on every packet.
	matches := func(r *Rule) bool {
		x := &r.Filter
		return r.NetworkEndpoint || (x.Direction == f.Direction && ProtocolMatches(x.Protocol, f.Protocol) &&
			(x.LocalPort == 0 || x.LocalPort == f.Local.Port()) && (x.RemotePort == 0 || x.RemotePort == f.Remote.Port()))
	}
	n := 0
	for i := range rules {
		if matches(&rules[i]) {
			n++
		}
	}
	out := make([]Rule, n)
	if n == len(rules) {
		copy(out, rules)
		return out
	}
	j := 0
	for i := range rules {
		if j == n {
			break
		}
		if matches(&rules[i]) {
			out[j] = rules[i]
			j++
		}
	}
	return out
}
