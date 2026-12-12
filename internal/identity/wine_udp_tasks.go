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
func (d udpDescriptor) checkTasks(c HolderCensus, client Holder, broker *Process, proof func(Holder, *Process, time.Time) (holderTaskFacts, error)) string {
	pid := d.table.group
	g := c.groups[pid]
	p := c.src
	if g == nil || c.budget == nil {
		return "missing client"
	}
	// Only a confirmed worker exit or changed membership can trigger the
	// bounded rechecks. A readable disagreement always terminates the check.
	var previous holderTaskFacts
	check := func() string {
		before, err := proof(client, broker, c.deadline)
		if previous.Group != 0 && before.Group != 0 && !previous.sameIdentity(before) {
			return "client identity changed"
		}
		if before.Group != 0 {
			previous = before
		}
		if err == errHolderGone {
			return "membership_changed"
		}
		if err != nil {
			return "initial task identity"
		}
		if err := p.recheckGroup(pid, g); err != nil {
			return err.Error()
		}
		after, err := proof(client, broker, c.deadline)
		if err == errHolderGone && (after.Group == 0 || before.sameIdentity(after)) {
			return "membership_changed"
		}
		if err != nil || before != after || p.late() {
			return "final task identity"
		}
		return ""
	}
	if err := p.sameTopology(pid, g); err != nil {
		if err.Error() != "membership_changed" {
			return "client topology"
		}
	} else if stage := check(); stage != "membership_changed" {
		return stage
	}
	// The check above already bookends recheckGroup with credential
	// reads. For a fresh scan do this once, immediately after scanGroup,
	// instead of requiring a second stable interval before starting the
	// same verification. No result from scanGroup is usable on its own.
	seen := []*holderGroup{g}
	for range 3 {
		if p.late() {
			return "time_limit"
		}
		fresh, code := p.scanGroup(pid, c.wanted, c.lim, &c.budget.tasks, &c.budget.fds)
		if code == "membership_changed" && fresh == nil {
			continue // exited before a representative could be read
		}
		if code != "" {
			return "client membership"
		}
		// A reused TID remains a conflict if it skipped an intermediate scan.
		for _, prior := range seen {
			if !d.sameLiveTable(prior, fresh, client.Socket) {
				return "client membership"
			}
		}
		seen = append(seen, fresh)
		g = fresh
		client = fresh.holders(pid)[0]
		if stage := check(); stage != "membership_changed" {
			return stage
		}
	}
	return "membership_changed"
}
