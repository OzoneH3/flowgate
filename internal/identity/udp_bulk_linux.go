package identity

import (
	"flowgate/internal/fditer"
	"strconv"
	"sync/atomic"
)

var bulkPasses, bulkFailures, bulkNegatives, bulkChecks atomic.Uint64

const initialPIDNamespace = "pid:[4026531836]"

// The fresh inventory only eliminates negative singleton tables. Never
// narrow a different target set or opt another protocol into a new path.
func rosterTarget(f Flow, wanted map[string]bool, sockets []Socket) uint64 {
	if len(sockets) != 1 || len(wanted) != 1 {
		return 0
	}
	if f.Protocol == "udp" && fditer.UDPBatchEnabled {
		return uint64(sockets[0].Inode)
	}
	if f.Protocol != "tcp" || f.Direction != "outgoing" || sockets[0].Protocol != "tcp" {
		return 0
	}
	inode, _ := singleIteratorTarget(wanted)
	if inode != uint64(sockets[0].Inode) {
		return 0
	}
	return inode
}

// Preserve Resolve's one budget and existing full retry rules. No material
// crosses observations, even between admission and publication of one packet.
func resolveFlowHolders(f Flow, wanted map[string]bool, sockets []Socket) (HolderCensus, holderIdentities) {
	inode := rosterTarget(f, wanted, sockets)
	if inode == 0 || holderIterator.Load() == nil {
		return resolveHolderIdentities(wanted, inspectWithProvenance, nil)
	}
	p := holderSource()
	// The file program tags rows with initial namespace task IDs. Nested
	// namespaces can still use per-TID iteration, never this correlation.
	if p.iterator != nil && p.iterator.HasRoster() && link("/proc/self/ns/pid") == initialPIDNamespace {
		p.bulkInode = inode
		p.bulkTCP = f.Protocol == "tcp"
	}
	lim := defaultHolderLimits
	return retryHolderIdentities(p.now, lim, nil, func(b *holderBudget) (HolderCensus, holderIdentities) {
		c := p.censusBudget(wanted, lim, b)
		return c, inspectHolderIdentities(c, inspectWithProvenance)
	})
}

func (p holderProc) bulkExclusions(lim holderLimits, b *holderBudget, groups int) map[int]fditer.Singleton {
	// Small namespaces are cheaper to enumerate directly.
	if p.bulkTCP && groups < 64 {
		return nil
	}
	if p.bulkInode == 0 || p.iterator == nil || p.late() {
		return nil
	}
	m, err := p.iterator.Exclude(p.bulkInode, lim.Tasks-b.tasks, lim.FDs-b.fds, b.deadline)
	if err != nil {
		bulkFailures.Add(1)
		return nil
	}
	bulkPasses.Add(1)
	return m
}

// The two kernel bookends agree on a single living leader. Require visible
// task membership and a readable, matching proc generation too. A different
// clock conversion (including time namespaces) falls back, never rounds up.
func (p holderProc) confirmNegative(id int, s fditer.Singleton, lim holderLimits, b *holderBudget) *holderGroup {
	if s.Born == 0 || s.Descriptors < 0 || s.Descriptors > lim.FDs-b.fds || b.tasks >= lim.Tasks || lim.TasksPerGroup < 1 || lim.ClassesPerGroup < 1 {
		return nil
	}
	tids, err := p.tasks(id, 1)
	if err != nil || len(tids) != 1 || tids[0] != id {
		return nil
	}
	start, z, err := p.stat(id, id)
	if err != nil || z || start != strconv.FormatUint(s.Born/10_000_000, 10) || p.late() {
		return nil
	}
	b.tasks++
	b.fds += s.Descriptors
	bulkNegatives.Add(1)
	return &holderGroup{single: true, proven: true, start: start, bulkBirth: s.Born}
}

func (c HolderCensus) recheckRoster() map[int]fditer.Singleton {
	if c.src.bulkInode == 0 || c.src.iterator == nil {
		return nil
	}
	var m map[int]fditer.Singleton
	var err error
	if c.src.bulkTCP {
		// A leader can acquire a descriptor without changing generation.
		// Demand a second complete negative, or re-scan the group normally.
		m, err = c.src.iterator.Exclude(c.src.bulkInode, c.lim.Tasks, c.lim.FDs, c.deadline)
	} else {
		m, err = c.src.iterator.Roster(c.lim.Tasks, c.deadline)
	}
	if err != nil {
		bulkFailures.Add(1)
		return nil
	}
	bulkChecks.Add(1)
	return m
}
