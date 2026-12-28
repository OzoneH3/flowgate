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

// Only a live outgoing queue observation can select this path. These
// checks select an inventory method, never a socket, holder or verdict.
// Do not use the experimental roster-only recheck for these packets.
func queuedDatagramTarget(f Flow, wanted map[string]bool, sockets []Socket) uint64 {
	if _, ok := f.QueueOutputInterface(); !ok || f.Protocol != "udp" ||
		!f.Local.Addr().Is4() || !f.Remote.Addr().Is4() || !f.Remote.Addr().IsGlobalUnicast() ||
		len(sockets) != 1 || len(wanted) != 1 {
		return 0
	}
	s := sockets[0]
	if !s.diagObserved || s.Protocol != "udp" || s.NetNS == "" || s.NetNS != f.NetNS ||
		s.Local.Port() == 0 || s.Local.Port() != f.Local.Port() || s.Inode == 0 ||
		s.Cookie == "" || s.Cookie == "ffffffffffffffff" || s.Cookie == "0000000000000000" {
		return 0
	}
	inode, _ := singleIteratorTarget(wanted)
	if inode != uint64(s.Inode) {
		return 0
	}
	return inode
}

// Preserve Resolve's one budget and existing full retry rules. No material
// crosses observations, even between admission and publication of one packet.
func resolveFlowHolders(f Flow, wanted map[string]bool, sockets []Socket, queuedOpening bool) (HolderCensus, holderIdentities) {
	inode := queuedDatagramTarget(f, wanted, sockets)
	doubleInventory := inode != 0 || f.Protocol == "tcp"
	if inode == 0 {
		inode = rosterTarget(f, wanted, sockets)
	}
	if inode == 0 || holderIterator.Load() == nil {
		return resolveHolderIdentities(wanted, inspectWithProvenance, nil)
	}
	return resolveInventory(wanted, []uint64{inode}, doubleInventory, queuedOpening && f.Protocol == "tcp")
}
func resolveInventory(wanted map[string]bool, targets []uint64, doubleInventory, opening bool) (HolderCensus, holderIdentities) {
	p := holderSource(wanted)
	// The file program tags rows with initial namespace task IDs. Nested
	// namespaces can still use per-TID iteration, never this correlation.
	if p.iterator != nil && p.iterator.HasRoster() && link("/proc/self/ns/pid") == initialPIDNamespace {
		p.bulkInodes = targets
		p.doubleInventory = doubleInventory
		p.openingRoster = opening
	}
	lim := defaultHolderLimits
	return retryHolderIdentities(p.now, lim, nil, func(b *holderBudget) (HolderCensus, holderIdentities) {
		c := p.censusBudget(wanted, lim, b)
		return c, inspectHolderIdentities(c, inspectWithProvenance)
	})
}

func (p holderProc) exclusions(tasks, fds int, observed *inventoryMatches) (map[int]fditer.Singleton, error) {
	if p.openingRoster && p.doubleInventory {
		return p.iterator.ExcludeOpenings(p.bulkInodes, tasks, fds, p.deadline, observed.note)
	}
	return p.iterator.ExcludeSetObserved(p.bulkInodes, tasks, fds, p.deadline, observed.note)
}
func (p holderProc) bulkExclusions(lim holderLimits, b *holderBudget, groups int, observed *inventoryMatches) map[int]fditer.Singleton {
	// Small namespaces are cheaper to enumerate directly.
	if p.doubleInventory && groups < 64 {
		return nil
	}
	if len(p.bulkInodes) == 0 || p.iterator == nil || p.late() {
		return nil
	}
	m, err := p.exclusions(lim.Tasks-b.tasks, lim.FDs-b.fds, observed)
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
	if !p.singletonVisible(id, s) {
		return nil
	}
	return chargeNegative(s, b)
}
func (p holderProc) singletonVisible(id int, s fditer.Singleton) bool {
	tids, err := p.tasks(id, 1)
	if err != nil || len(tids) != 1 || tids[0] != id {
		return false
	}
	start, z, err := p.stat(id, id)
	if err != nil || z || start != strconv.FormatUint(s.Born/10_000_000, 10) || p.late() {
		return false
	}
	return true
}
func chargeNegative(s fditer.Singleton, b *holderBudget) *holderGroup {
	start := strconv.FormatUint(s.Born/10_000_000, 10)
	b.tasks++
	b.fds += s.Descriptors
	bulkNegatives.Add(1)
	return &holderGroup{single: true, proven: true, start: start, bulkBirth: s.Born}
}

func (c HolderCensus) recheckRoster(observed *inventoryMatches) map[int]fditer.Singleton {
	if len(c.src.bulkInodes) == 0 || c.src.iterator == nil {
		return nil
	}
	var m map[int]fditer.Singleton
	var err error
	if c.src.doubleInventory {
		// A leader can acquire a descriptor without changing generation.
		// Demand a second complete negative, or re-scan the group normally.
		m, err = c.src.exclusions(c.lim.Tasks, c.lim.FDs, observed)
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

// Only one extra /proc reader across concurrent inventories. No work
// crosses a census boundary. The caller still charges descriptors and
// tasks in order, and performs all positive and final checks.
var rosterLane = make(chan struct{}, 1)

func (p holderProc) screenInventoryGroups(ids []int, m map[int]fditer.Singleton, lim holderLimits, b *holderBudget) []bool {
	if !p.doubleInventory || len(m) < 256 || len(ids) > lim.Tasks-b.tasks || lim.TasksPerGroup < 1 || lim.ClassesPerGroup < 1 {
		return nil
	}
	select {
	case rosterLane <- struct{}{}:
	default:
		return nil
	}
	defer func() { <-rosterLane }()
	result := make([]bool, len(ids))
	run := func(start, end int) {
		for i := start; i < end; i++ {
			if p.late() {
				return
			}
			id := ids[i]
			if s := m[id]; s.Born != 0 && s.Descriptors >= 0 {
				result[i] = p.singletonVisible(id, s)
			}
		}
	}
	done := make(chan struct{})
	mid := len(ids) / 2
	go func() { defer close(done); run(mid, len(ids)) }()
	run(0, mid)
	<-done
	return result
}
