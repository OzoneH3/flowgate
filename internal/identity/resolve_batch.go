package identity

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"

	diagnostics "flowgate/internal/serveprofile"
)

// MaxResolveBatch bounds one shared discovery pass. Callers that need more
// must run further passes; the bound keeps one census's wanted set small.
const MaxResolveBatch = 8

// ResolveBatch attributes up to MaxResolveBatch flows with ONE full socket dump,
// ONE shared holder census (which may itself retry once) and ONE recheck dump,
// instead of one of each per flow. Every flow is finalised with the identical
// decision Resolve applies, restricted to that flow's own receiver sockets.
//
// It is a discovery aid: results are hints for candidate selection and never
// binding or permission authority; the caller must re-prove before acting.
// Differences from calling Resolve per flow are deliberate and visible:
//   - all flows share one full dump (Resolve uses a port-filtered dump for
//     concrete UDP; the competitor set is the same, the cost profile differs);
//   - census completeness, retry and time/FD/task budgets are shared, so one
//     flow's inspection failure can make every flow of the batch incomplete
//     (conservative: never less strict than Resolve);
//   - the recheck dump is shared, so "listener changed" is judged per flow on
//     the same snapshot.
//
// Output is positional: out[i] belongs to flows[i]. An empty input performs no
// dump and no census; more than MaxResolveBatch inputs are refused as a whole.
func ResolveBatch(flows []Flow) []Attribution {
	return resolveGroup(flows, MaxResolveBatch, socketDumps.full)
}

// MaxShapingBatch limits one immutable set of connected socket observations.
// The firewall and generic discovery batch bounds are independent.
const MaxShapingBatch = 128

// ResolveShapingBatch uses the full discovery proof. A binding requires a
// separate bookending proof in the controller helper, even after success here.
func ResolveShapingBatch(flows []Flow) []Attribution {
	if len(flows) > MaxShapingBatch {
		return resolveGroup(flows, MaxShapingBatch, socketDumps.full)
	}
	return resolveGroup(flows, MaxShapingBatch, shapingDump(flows))
}

// Every receiver, including a wildcard listener or mapped IPv6 competitor,
// must have the requested local port and protocol. Keep both families and
// every state. Never use nomination inodes, addresses or cookies as filters.
// Only the query plan is shared between the two independent observations.
func shapingDump(flows []Flow) func() ([]Socket, error) {
	ports := make(map[uint16]bool, len(flows))
	var tcp, udp bool
	for _, f := range flows {
		switch f.Protocol {
		case "tcp":
			tcp = true
		case "udp":
			udp = true
		default:
			return socketDumps.full
		}
		ports[f.Local.Port()] = true
	}
	var protocols []byte
	if tcp {
		protocols = append(protocols, unix.IPPROTO_TCP)
	}
	if udp {
		protocols = append(protocols, unix.IPPROTO_UDP)
	}
	if censusExperiment() {
		plan := censusPlan(flows)
		return func() ([]Socket, error) { return proofCensus(protocols, 0, plan) }
	}
	return func() ([]Socket, error) {
		keep := func(row []byte) bool {
			return ports[binary.BigEndian.Uint16(row[4:6])]
		}
		return shapingSocketRows(protocols, keep, filteredDiag)
	}
}

func resolveGroup(flows []Flow, limit int, dump func() ([]Socket, error)) []Attribution {
	return observeGroup(flows, limit, dump, false)
}

// The packet caller supplies a frozen set of independently charged
// requests. It never consumes a discovery or shaping result.
func observeGroup(flows []Flow, limit int, dump func() ([]Socket, error), opening bool) []Attribution {
	out := make([]Attribution, len(flows))
	for i := range out {
		out[i] = Attribution{Status: "unidentified", Reason: "no visible matching socket", ReasonCode: ReasonNoSocketObserved}
	}
	if len(flows) == 0 {
		return out
	}
	if len(flows) > limit {
		// Refused as a whole, positionally, before any dump or census. The reply
		// mirrors the caller's own input length; no other memory is bounded here.
		for i := range out {
			out[i].setReason(ReasonSocketCensusUnavailable, fmt.Sprintf("discovery batch exceeds %d flows", limit))
		}
		return out
	}
	defer diagnostics.Begin(diagnostics.FullResolve).End()
	begin := diagnostics.ObservationTime()
	ns := NetNS()
	var local []int
	for i, f := range flows {
		if f.NetNS != ns {
			out[i].setReason(ReasonNamespaceMismatch, "foreign network namespace is outside this observer")
			continue
		}
		local = append(local, i)
	}
	if len(local) == 0 {
		return out
	}
	sockets, e := candidateDump(dump)
	if opening && !begin.IsZero() {
		end := diagnostics.ObservationTime()
		defer func() {
			done := diagnostics.ObservationTime()
			for i := range out {
				out[i].diagnosticBegin = begin
				out[i].diagnosticDumpEnd = end
				out[i].diagnosticEnd = done
			}
		}()
	}
	if e != nil {
		for _, i := range local {
			out[i].setReason(ReasonSocketCensusUnavailable, "socket diagnostics unavailable: "+e.Error())
		}
		return out
	}
	wanted := make([]map[string]bool, len(flows))
	union := map[string]bool{}
	var pending []int
	useRoster := opening
	for _, i := range local {
		w := map[string]bool{}
		for _, s := range receivers(sockets, flows[i]) {
			out[i].Sockets = append(out[i].Sockets, s)
			k := fmt.Sprintf("socket:[%d]", s.Inode)
			w[k] = true
			union[k] = true
		}
		if len(w) == 0 {
			out[i].udpReviewObserved = flows[i].Protocol == "udp"
			diagnosticNoSocket("discovery_batch", flows[i], sockets, begin)
			continue // no receiver: Resolve returns here without a census
		}
		// A union must never make an ambiguous member eligible for
		// iterator exclusions it could not use on its own.
		if useRoster && rosterTarget(flows[i], w, out[i].Sockets) == 0 {
			useRoster = false
		}
		wanted[i] = w
		pending = append(pending, i)
	}
	if len(pending) == 0 {
		return out
	}
	var census HolderCensus
	var resolved holderIdentities
	if useRoster {
		census, resolved = openingHolders(union)
	} else {
		census, resolved = resolveHolderIdentities(union, inspectWithProvenance, nil)
	}
	// Owners are evidence recorded per flow BEFORE the recheck, restricted to that
	// flow's sockets, exactly as Resolve does for its single flow.
	covered := make([]int, len(flows))
	for _, i := range pending {
		mine := map[string][]Process{}
		for k := range wanted[i] {
			if ps, ok := resolved.Owners[k]; ok {
				mine[k] = ps
			}
		}
		out[i].recordDescriptorReadFailure(census)
		out[i].diagnosticIssues = resolved.Issues
		covered[i] = collectOwners(&out[i], wanted[i], mine)
		if opening {
			a := &out[i]
			// Match the solo Wine report scope only on the ordinary path.
			// The original opt-in grouping experiment permits temporary
			// reports only for an unreadable table.
			a.singleUnreadableTable = !groupOpenings && resolved.singleUnreadableTable
			if d := a.DescriptorReadFailure; d != nil {
				copy := *d
				if d.candidate != nil {
					v := *d.candidate
					copy.candidate = &v
				}
				a.DescriptorReadFailure = &copy
			}
			if !begin.IsZero() {
				a.diagnosticHolderAttempts = resolved.diagnosticAttempts
				a.diagnosticFirstIssues = resolved.diagnosticFirstIssues
				a.diagnosticSocketIssues = resolved.SocketIssues
			}
			for j, p := range a.Owners {
				a.Owners[j] = privateOwner(p)
			}
			for j, s := range a.Sockets {
				if s.Counters != nil {
					v := *s.Counters
					a.Sockets[j].Counters = &v
				}
				if s.V6Only != nil {
					v := *s.V6Only
					a.Sockets[j].V6Only = &v
				}
			}
			a.diagnosticIssues = append([]string(nil), resolved.Issues...)
		}
	}
	recheck := diagnostics.ObservationTime()
	again, err := candidateDump(dump)
	finish := diagnostics.ObservationTime()
	for _, i := range pending {
		if opening && !begin.IsZero() {
			out[i].diagnosticRecheckBegin = recheck
			out[i].diagnosticRecheckEnd = finish
			out[i].diagnosticRecheck = receivers(again, flows[i])
		}
		if err != nil {
			out[i].setReason(ReasonSocketCensusUnavailable, "socket recheck unavailable")
			continue
		}
		out[i].udpReviewObserved = flows[i].Protocol == "udp" && reviewObservation(census, resolved, wanted[i])
		finalizeAttribution(&out[i], wanted[i], covered[i], !resolved.Complete, receivers(again, flows[i]), sockets, again)
	}
	return out
}
