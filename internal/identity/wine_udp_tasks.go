package identity

import (
	"time"
)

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
	if err := p.sameTopology(pid, g); err != nil {
		if err.Error() != "membership_changed" {
			return "client topology"
		}
		fresh, code := p.scanStableGroup(pid, c.wanted, c.lim, &c.budget.tasks, &c.budget.fds)
		if code != "" || !d.sameLiveTable(g, fresh, client.Socket) {
			return "client membership"
		}
		g = fresh
		client = g.holders(pid)[0]
	}
	before, ok := proof(client, broker, c.deadline)
	if !ok {
		return "initial task identity"
	}
	if err := p.recheckGroup(pid, g); err != nil {
		return "client recheck"
	}
	after, ok := proof(client, broker, c.deadline)
	if !ok || before != after || p.late() {
		return "final task identity"
	}
	return ""
}
