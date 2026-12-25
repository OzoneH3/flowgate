package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// HolderRecheck scopes stale evidence. Err means the census as a whole cannot
// exclude hidden holders. Groups names stale groups; Appeared names sockets
// newly held by a rescanned group. None of these may authorize a Resolve result.
type HolderRecheck struct {
	// Set only by one unmatched, newly listed group changing at rescan.
	// Err remains terminal for this observation, including every direct caller.
	newGroupOnly          bool
	closingFailed         bool // independent veto, including when Err retained a prior failure
	singleUnreadableTable bool // same inaccessible group at both checks; no observed wanted FD in its partial table
	Err                   error
	Groups                map[int]string
	Appeared              []string
	// Reconcilable lists the fresh holders of groups whose only change since the
	// census is same-table membership of the same live, kcmp-proven thread group
	// (threads joined or left an already inspected table; same class set, same
	// representatives, same sockets). Nothing here is verified: every member must
	// be re-read, runtime classification re-run and verify called before any of
	// it is used. Recheck() still reports the original cause for callers that do
	// not perform that verification.
	Reconcilable map[int][]Holder
	verify       map[int]func() error // final topology/descriptor check of the fresh group
}

// holderRep is the representative task whose table was read for this holder.
func holderRep(h Holder) (int, bool) {
	var tgid, rep, fd int
	if _, err := fmt.Sscanf(h.FDPath, "/proc/%d/task/%d/fd/%d", &tgid, &rep, &fd); err != nil || tgid != h.TGID {
		return 0, false
	}
	return rep, true
}

// classSet identifies a group's holding tables by representative and socket,
// ignoring which tasks currently use each table.
func classSet(g *holderGroup, tgid int) []string {
	var out []string
	for _, h := range g.holders(tgid) {
		rep, ok := holderRep(h)
		if !ok {
			return nil
		}
		out = append(out, fmt.Sprintf("%d %s", rep, h.Socket))
	}
	slices.Sort(out)
	return out
}

// reconcilableChurn is true only when a live, kcmp-proven group kept the exact
// same holding tables (by representative) for the exact same sockets and merely
// gained or lost tasks in those tables. New tables, lost sockets, exited or
// unproven leaders and unproven groups are never reconcilable.
func reconcilableChurn(old, fresh *holderGroup, tgid int) bool {
	if old == nil || fresh == nil || !old.proven || !fresh.proven || old.leaderExited || fresh.leaderExited || old.start != fresh.start {
		return false
	}
	o, f := classSet(old, tgid), classSet(fresh, tgid)
	return len(o) > 0 && slices.Equal(o, f)
}

// A transient exit before any wanted descriptor was observed can be handled by
// one fresh full scan of that group. The retry shares the original deadline and
// all task/descriptor budgets. It never splices old and new table observations.
// Once a wanted descriptor has been observed, any change refuses that attempt.
func (p holderProc) scanStableGroup(tgid int, wanted map[string]bool, lim holderLimits, total, fdCount *int) (*holderGroup, string) {
	fd, err := p.bindLeader(tgid)
	if err != nil {
		if holderGone(err) {
			return nil, ""
		}
		return nil, "group_unreadable"
	}
	if fd >= 0 {
		defer unix.Close(fd)
	}
	start, zombie, err := p.stat(tgid, tgid)
	if holderGone(err) {
		return nil, ""
	}
	if err != nil {
		return nil, "group_unreadable"
	}
	var g *holderGroup
	var code string
	for attempt := 0; attempt < 2; attempt++ {
		if p.late() {
			return g, "time_limit"
		}
		// The start sample immediately precedes the first task enumeration.
		// A retry gets a new sample and still must match the outer bookends.
		if attempt == 0 {
			g, code = p.scanGroupFrom(tgid, start, zombie, wanted, lim, total, fdCount)
		} else {
			g, code = p.scanGroup(tgid, wanted, lim, total, fdCount)
		}
		// A later group exit cannot erase an already observed visibility error.
		if code != "" && !holderTopologyChange(code) {
			return g, code
		}
		end, z, err := p.stat(tgid, tgid)
		if err != nil && !holderGone(err) {
			return g, "group_unreadable"
		}
		if holderGone(err) && (g == nil || len(g.paths) == 0) {
			return nil, ""
		}
		if err != nil || end != start || z != zombie {
			return g, "group_changed"
		}
		if code == "" && g != nil {
			// End is the fresh leader check for this immediate topology pass.
			// Still re-list every task and re-read members and matched links.
			if end != g.start || z != g.leaderExited {
				return g, "group_changed"
			}
			if err := p.sameMembers(tgid, g); err != nil {
				code = err.Error()
			} else if err := p.recheckLinks(tgid, g); err != nil {
				code = err.Error()
			}
		}
		if code == "" {
			return g, ""
		}
		if code != "membership_changed" && code != "table_changed" {
			return g, code
		}
		if g != nil && len(g.paths) > 0 {
			return g, code
		}
	}
	return g, code
}

func holderSet(g *holderGroup, tgid int) []string {
	var out []string
	for _, h := range g.holders(tgid) {
		// FD numbers and representatives can differ between equivalent scans; the
		// entire member generation set, sharing proof and socket must be identical.
		b, _ := json.Marshal(struct {
			Socket  string
			Proven  bool
			Members []HolderMember
		}{h.Socket, h.Proven, h.Members})
		out = append(out, string(b))
	}
	slices.Sort(out)
	return out
}

// RecheckDetail preserves unrelated groups' display metadata without accepting
// a partial holder set. Changed topology is fully rescanned and bookended, then
// its complete wanted-holder set must equal the inspected set. The one
// exception is same-table membership churn of a live, proven group with an
// unchanged class set: that fresh set is reported as Reconcilable for complete
// re-verification by identity inspection, never accepted here. Any other
// difference (new or lost tables, lost sockets, exited leader, unproven group)
// refuses the group.
func (c HolderCensus) RecheckDetail() HolderRecheck {
	return c.recheckWith(c.src.recheckGroup)
}

// The restricted UDP observer also verifies client task facts immediately
// around that group's descriptor recheck. Keep the whole census, including
// the independent search for new holders, common to both paths.
func (c HolderCensus) recheckWith(checkGroup func(int, *holderGroup) error) HolderRecheck {
	// Early stops cannot preserve temporary review for a prior scoped
	// failure. Only a successful closing pass clears this veto.
	d := HolderRecheck{Groups: map[int]string{}, closingFailed: true}
	if !c.Complete {
		d.Err = errors.New("census_incomplete")
	}
	p := c.src
	global := func(code string) {
		d.newGroupOnly = false
		// A directly observed global failure must not be hidden by the initial
		// census marker, which may describe only a retryable topology change.
		if d.Err == nil || d.Err.Error() == "census_incomplete" {
			d.Err = errors.New(code)
		}
	}
	appeared := func(g *holderGroup) {
		if g == nil {
			return
		}
		for _, socket := range g.paths {
			if !slices.Contains(d.Appeared, socket) {
				d.Appeared = append(d.Appeared, socket)
			}
		}
	}
	if p.late() {
		global("time_limit")
		return d
	}
	budget := c.budget
	if budget == nil {
		budget = &holderBudget{deadline: c.deadline}
	}
	for tgid, old := range c.groups {
		if len(old.paths) == 0 {
			continue
		}
		if p.late() {
			global("time_limit")
			return d
		}
		err := checkGroup(tgid, old)
		if err == nil {
			continue
		}
		cause := err.Error()
		code := cause
		if code != "membership_changed" && code != "table_changed" {
			d.Groups[tgid] = code
			continue
		}
		// A full rescan proves no table was omitted. Its generation must still be
		// the original group's, and only non-holder topology is allowed to differ.
		fresh, code := p.scanStableGroup(tgid, c.wanted, c.lim, &budget.tasks, &budget.fds)
		if code == "stop" {
			global("recheck_budget")
			return d
		}
		if code == "time_limit" {
			global(code)
			return d
		}
		if code != "" {
			d.Groups[tgid] = code
			continue
		}
		if fresh == nil || fresh.start != old.start || fresh.leaderExited != old.leaderExited {
			d.Groups[tgid] = "group_changed"
			continue
		}
		if !slices.Equal(holderSet(old, tgid), holderSet(fresh, tgid)) {
			if cause == "membership_changed" && reconcilableChurn(old, fresh, tgid) {
				// Same tables, same sockets, different task set: offered for full
				// re-verification by identity inspection, never accepted here.
				if d.Reconcilable == nil {
					d.Reconcilable = map[int][]Holder{}
					d.verify = map[int]func() error{}
				}
				holders := fresh.holders(tgid)
				slices.SortFunc(holders, func(a, b Holder) int {
					if a.Members[0].TID != b.Members[0].TID {
						return a.Members[0].TID - b.Members[0].TID
					}
					return strings.Compare(a.Socket, b.Socket)
				})
				d.Reconcilable[tgid] = holders
				g := fresh
				d.verify[tgid] = func() error { return p.recheckGroup(tgid, g) }
				continue
			}
			d.Groups[tgid] = cause
			// This includes newly observed tables and members, and cannot be merged
			// into the earlier identity inspection.
			appeared(fresh)
		}
	}
	groups, issueCode := p.listGroups(c.lim.Groups)
	if issueCode != "" {
		global(issueCode)
		return d
	}
	// The initially unreadable group cannot restore complete attribution.
	// Check all other groups first so an exhausted repeat of that same read
	// can be distinguished from leaving a different group unchecked.
	var repeat int
	if c.Inaccessible == 1 && len(c.Issues) == 1 && c.Issues[0] == "fd_table_unreadable" && c.unreadableGroup != nil {
		if i := slices.Index(groups, c.unreadableTGID); i >= 0 {
			groups = slices.Clone(groups)
			last := len(groups) - 1
			groups[i], groups[last] = groups[last], groups[i]
			repeat = c.unreadableTGID
		}
	}
	observed := inventoryMatches{limit: c.lim.Tasks}
	current := c.recheckRoster(&observed)
	// A new task can inherit or receive a descriptor after the proc list.
	// The following loop cannot find a group absent from that earlier list.
	if observed.conflict(p.bulkInodes, c.Holders) {
		global(inventoryConflict)
	}
	for _, tgid := range groups {
		if p.late() {
			global("time_limit")
			return d
		}
		old, known := c.groups[tgid]
		if known && len(old.paths) > 0 {
			continue
		}
		if known && old.bulkBirth != 0 && current[tgid].Born == old.bulkBirth {
			continue
		}
		// On a changed or unavailable roster even a matching /proc tick can
		// describe a replacement. Run the full table path below instead.
		if known && old.bulkBirth != 0 {
			known = false
		}
		if known {
			err := p.sameTopology(tgid, old)
			if err == nil && old.excludedByGroupScan {
				matches, e := p.scanGroupSockets(tgid, c.wanted, c.lim.FDs, &budget.fds)
				if e != nil {
					global("group_scan_incomplete")
					continue
				}
				if e = p.sameTopology(tgid, old); e != nil {
					global(e.Error())
					continue
				}
				for socket := range matches {
					if !slices.Contains(d.Appeared, socket) {
						d.Appeared = append(d.Appeared, socket)
					}
				}
			}
			if err == nil {
				continue
			}
			if !holderTopologyChange(err.Error()) {
				global(err.Error())
				continue
			}
		}
		fresh, code := p.scanStableGroup(tgid, c.wanted, c.lim, &budget.tasks, &budget.fds)
		if code == "stop" {
			if tgid == repeat && budget.fds >= c.lim.FDs && budget.tasks < c.lim.Tasks && c.sameUnreadableRepeat(tgid, fresh, d) {
				d.singleUnreadableTable = len(c.unreadableGroup.paths) == 0 && !c.unreadableGroup.matchedGroupSocket && !fresh.matchedGroupSocket
				global("unreadable_table_recheck_fd_limit")
				break // repeat is last. Check for late arrivals before scoping this failure.
			}
			global("recheck_budget")
			return d
		}
		if code != "" {
			if tgid == repeat && code == "fd_table_unreadable" && len(c.unreadableGroup.paths) == 0 && c.sameUnreadableRepeat(tgid, fresh, d) {
				d.singleUnreadableTable = !c.unreadableGroup.matchedGroupSocket && !fresh.matchedGroupSocket
			}
			retry := d.Err == nil && !known && code == "group_changed" &&
				(fresh == nil || (!fresh.deniedFDRead && !fresh.matchedGroupSocket && len(fresh.paths) == 0))
			global(code)
			d.newGroupOnly = retry
			continue
		}
		appeared(fresh)
	}
	// A group created during the roster or a slow descriptor scan was
	// absent from groups. Its inherited sockets may have no iterator
	// witness, including for direct and shaping callers. This last bounded
	// check can only veto an observation. It is not an atomic snapshot.
	code := c.checkArrivals(groups, budget, appeared)
	if code == "" && p.late() {
		code = "time_limit"
	}
	if code != "" {
		d.singleUnreadableTable = false
		global(code)
	} else {
		d.closingFailed = false
	}
	slices.Sort(d.Appeared)
	return d
}

// Scope the diagnostic only after checking every other group. Both ordinary
// attribution and this recheck stay incomplete. The sole consumer of this
// detail is a freshly authenticated Wine connection report.
func (c HolderCensus) sameUnreadableRepeat(tgid int, fresh *holderGroup, d HolderRecheck) bool {
	old := c.unreadableGroup
	if old == nil || fresh == nil || old.start != fresh.start {
		return false
	}
	if d.Err == nil || d.Err.Error() != "census_incomplete" || len(d.Groups) != 0 || len(d.Appeared) != 0 || len(d.Reconcilable) != 0 {
		return false
	}
	for path, socket := range fresh.paths {
		if old.paths[path] != socket {
			return false
		}
	}
	return !c.src.late() && c.src.sameTopology(tgid, old) == nil && !c.src.late()
}

// checkArrivals takes one more group list, without extending the deadline
// or resetting the task and descriptor budgets. TGIDs select additional
// scans only. Neither list membership nor a newly discovered holder proves
// ownership. Transfers into old groups and later forks remain possible.
func (c HolderCensus) checkArrivals(groups []int, budget *holderBudget, appeared func(*holderGroup)) string {
	p := c.src
	if p.late() {
		return "time_limit"
	}
	closing, code := p.listGroups(c.lim.Groups)
	if code != "" || slices.Equal(closing, groups) {
		return code
	}
	prior := make(map[int]bool, len(groups))
	for _, id := range groups {
		prior[id] = true
	}
	for _, tgid := range closing {
		if prior[tgid] {
			continue
		}
		if p.late() {
			return "time_limit"
		}
		fresh, code := p.scanStableGroup(tgid, c.wanted, c.lim, &budget.tasks, &budget.fds)
		appeared(fresh)
		if code == "stop" {
			return "recheck_budget"
		}
		if code != "" {
			return code
		}
		if fresh != nil && (len(fresh.paths) != 0 || fresh.matchedGroupSocket) {
			return "holder_appeared"
		}
	}
	return ""
}
