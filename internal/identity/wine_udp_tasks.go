package identity

import "time"

// Only a live, single, positively proven leader table may be refreshed after
// membership churn. Never infer sharing from equal FD numbers. A private
// worker, changed generation, new descriptor or extra holder is a refusal.
func (d udpDescriptor) sameLiveTable(old, fresh *holderGroup, socket string) bool {
	pid := d.table.group
	for _, g := range []*holderGroup{old, fresh} {
		if g == nil || g.leaderExited || g.start != d.table.start || (!g.proven && !g.leaderClass) ||
			len(g.paths) != 1 || g.paths[d.path] != socket || g.tasks[pid].start != d.table.start {
			return false
		}
		for _, t := range g.tasks {
			if t.zombie || t.rep != pid {
				return false
			}
		}
	}
	for tid, oldTask := range old.tasks {
		if t, ok := fresh.tasks[tid]; ok && t.start != oldTask.start {
			return false
		}
	}
	return true
}

// Reinspect every member in a fresh group on a membership change. A rescan
// shares the original deadline and task/FD limits. Never retry a credential,
// process, descriptor or sharing disagreement.
func (d udpDescriptor) checkTasks(c HolderCensus, client Holder, broker *Process, proof func(Holder, *Process, time.Time) (holderTaskFacts, bool)) string {
	pid := d.table.group
	g := c.groups[pid]
	p := c.src
	if g == nil || c.budget == nil {
		return "missing client"
	}
	// One refresh at most. A membership change can be observed just
	// before or just after reading the task credentials. In either case
	// discard the old member list and bookend the whole new set.
	topology := p.sameTopology(pid, g)
	var previous holderTaskFacts
	for attempt := 0; attempt < 2; attempt++ {
		if topology != nil {
			if topology.Error() != "membership_changed" {
				return "client topology"
			}
			fresh, code := p.scanStableGroup(pid, c.wanted, c.lim, &c.budget.tasks, &c.budget.fds)
			if code != "" || !d.sameLiveTable(g, fresh, client.Socket) {
				return "client membership"
			}
			g = fresh
			client = g.holders(pid)[0]
			attempt = 1
		}
		before, ok := proof(client, broker, c.deadline)
		if !ok || (previous.Group != 0 && !previous.sameIdentity(before)) {
			return "initial task identity"
		}
		topology = p.recheckGroup(pid, g)
		if topology != nil {
			previous = before
			continue
		}
		after, ok := proof(client, broker, c.deadline)
		if !ok || before != after || p.late() {
			return "final task identity"
		}
		return ""
	}
	return "client recheck"
}
