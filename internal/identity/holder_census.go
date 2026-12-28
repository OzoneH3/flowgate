package identity

import (
	"errors"
	"flowgate/internal/fditer"
	diagnostics "flowgate/internal/serveprofile"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Descriptor-table holder census. Socket descriptors live in a task's file
// table, not in a process: workers that unshared CLONE_FILES keep private
// tables (visible only under /proc/TGID/task/TID/fd), and an exited thread-group
// leader leaves its group's surviving tables only under task/.
//
// This census reports every table that holds a wanted socket, with every task
// proven to use that table. It decides nothing else: no collapse, no
// representative, no identity, no authority. KCMP_FILES proves only that tasks
// share a file table, not that they share credentials, namespaces or identity;
// callers must inspect every member and then call Recheck.
//
// Cost: one kcmp per live task per distinct table already seen in its group
// (649 groups / 3,288 tasks on the reference host), plus one readlink per
// descriptor of each distinct table. Without kcmp (EPERM/ENOSYS) a group falls
// back to individual reads. On a positive group scan the optional task
// iterator can still prove which workers share the live leader's table.
// All other tasks remain separate and unproven, even with identical FDs.
// Every visible group is scanned; there is no early stop once sockets are found.

// Recheck validates a snapshot; it does not establish continuous ownership. A
// descriptor passed later (SCM_RIGHTS) without a visible topology change is not
// observed, so callers must not present a holder as a continuous owner.

// HolderMember is one task using a holder table, pinned by its start ticks.
type HolderMember struct {
	TID   int    `json:"tid"`
	Start string `json:"start_ticks"`
}

// Holder is one file table holding Socket ("socket:[inode]").
type Holder struct {
	TGID         int            `json:"thread_group_pid"`
	GroupStart   string         `json:"thread_group_start_ticks"`
	LeaderExited bool           `json:"leader_exited"`
	Proven       bool           `json:"table_sharing_proven"`
	Members      []HolderMember `json:"members"`
	Socket       string         `json:"socket"`
	FDPath       string         `json:"fd_path"`
}

// DescriptorReadFailure identifies one failed verification of a previously
// observed socket FD. The earlier inode match is not a current owner proof.
type DescriptorReadFailure struct {
	Errno              syscall.Errno `json:"errno,omitempty"`
	conflictingHolders bool
	// A refused link is only a target for a new census. Never deserialize
	// it from a record, use it as an owner, or expose the proc path.
	candidate *udpDescriptor
}

// Internal, census-local only. Two refused holders of the same socket must
// not collapse to one refusal merely because the error numbers matched.
type refusedTable struct {
	group, rep      int
	start, repStart string
}

type HolderCensus struct {
	inaccessibleByPermission int
	// Partial observations from a table read failure never enter the holder set.
	unreadableTGID  int
	unreadableGroup *holderGroup
	Holders         []Holder
	Complete        bool
	Issues          []string
	// Inaccessible counts thread groups whose /proc group, task or descriptor
	// entries were actually unreadable (not exits, limits or changes).
	Inaccessible int
	// SocketIssues names matched sockets omitted from Holders and why
	// (holder_limit, a failed post-scan recheck, or a failure after a match).
	// A socket absent here and from Holders had no observed holder.
	SocketIssues map[string][]string
	src          holderProc
	wanted       map[string]bool
	lim          holderLimits
	deadline     time.Time
	budget       *holderBudget
	groups       map[int]*holderGroup // every scanned group, with or without holders
}

type holderLimits struct {
	Groups, TasksPerGroup, Tasks, FDs, HoldersPerSocket, ClassesPerGroup int
	Time                                                                 time.Duration
}

// The cumulative limit pays for all groups, topology rechecks and retries.
// Per-task reads have a smaller allocation bound. Group scans stream their rows.
var defaultHolderLimits = holderLimits{Groups: 8192, TasksPerGroup: 4096, Tasks: 16384, FDs: fditer.MaxCensusFDs, HoldersPerSocket: 32, ClassesPerGroup: 64, Time: 2 * time.Second}

// holderProc is the /proc surface; tests substitute a model of it.
type holderProc struct {
	openLeader      func(tgid int) (int, error)
	parallelTGID    int // only concurrent-safe live readers opt in, for one selected group
	readFailures    map[string]*DescriptorReadFailure
	refusedTables   map[string]refusedTable
	iterator        *fditer.Reader // optional fresh per-TID enumeration; never cached evidence
	openingRoster   bool
	bulkInodes      []uint64 // immutable targets of this census
	doubleInventory bool
	groups          func() ([]int, error)
	tasks           func(tgid, max int) ([]int, error)
	stat            func(tgid, tid int) (start string, zombie bool, err error)
	fds             func(tgid, tid int, visit func(path, target string) bool) error
	readlink        func(path string) (string, error)
	sameFiles       func(a, b int) (bool, error)
	sharesLeader    func(tid int, deadline time.Time) (bool, error)
	now             func() time.Time
	deadline        time.Time // fixed at census start; bounds Recheck as well
}

func holderLate(deadline time.Time, now func() time.Time) bool {
	return !deadline.IsZero() && now().After(deadline)
}

func (p holderProc) late() bool { return holderLate(p.deadline, p.now) }

func (p holderProc) listGroups(limit int) ([]int, string) {
	groups, err := p.groups()
	if errors.Is(err, errHolderGroupLimit) || len(groups) > limit {
		return nil, "group_limit"
	}
	if err != nil {
		return nil, "group_list_unreadable"
	}
	return groups, ""
}

type holderTask struct {
	start  string
	zombie bool
	rep    int // class representative TID; 0 for zombies
}
type holderGroup struct {
	bulkBirth uint64 // negative-only singleton, checked again before returning
	// For a group with only its leader and no wanted descriptor, start and
	// leaderExited are the entire topology. Keep a task map for every holder.
	single              bool
	deniedFDRead        bool
	excludedByGroupScan bool
	matchedGroupSocket  bool
	leaderClass         bool // only the live leader's class has a sharing proof
	start               string
	leaderExited        bool
	proven              bool
	tasks               map[int]holderTask
	paths               map[string]string // matched fd path -> socket
}

var errHolderGone = errors.New("task exited")

func holderGone(err error) bool {
	return errors.Is(err, errHolderGone) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// CensusHolders scans every visible thread group in this PID namespace.
func CensusHolders(wanted map[string]bool) HolderCensus {
	return procHolders().census(wanted, defaultHolderLimits)
}

// holderBudget charges full-table scans across initial scans, topology rescans
// and the one complete retry. Rechecks/identity reads also share its deadline.
type holderBudget struct {
	deadline   time.Time
	tasks, fds int
}

func (p holderProc) census(wanted map[string]bool, lim holderLimits) HolderCensus {
	return p.censusBudget(wanted, lim, &holderBudget{deadline: p.now().Add(lim.Time)})
}

func (p holderProc) censusBudget(wanted map[string]bool, lim holderLimits, budget *holderBudget) HolderCensus {
	return p.censusBudgetFor(wanted, lim, budget, 0, nil)
}

// An observer that independently checks every member of one known group
// can request a fresh scan of that group after membership churn. Never
// substitute a different table, or retry an access or descriptor failure.
func (p holderProc) censusBudgetFor(wanted map[string]bool, lim holderLimits, budget *holderBudget, pid int, unchanged func(*holderGroup, *holderGroup) bool) HolderCensus {
	defer diagnostics.Begin(diagnostics.HolderCensus).End()
	p.deadline = budget.deadline
	p.readFailures = make(map[string]*DescriptorReadFailure)
	p.refusedTables = make(map[string]refusedTable)
	c := HolderCensus{Complete: true, SocketIssues: map[string][]string{}, src: p, wanted: wanted, lim: lim, deadline: p.deadline, budget: budget, groups: map[int]*holderGroup{}}
	omitted := func(socket, code string) {
		if !slices.Contains(c.SocketIssues[socket], code) {
			c.SocketIssues[socket] = append(c.SocketIssues[socket], code)
		}
	}
	issue := func(code string) {
		c.Complete = false
		if !slices.Contains(c.Issues, code) {
			c.Issues = append(c.Issues, code)
		}
	}
	groups, issueCode := p.listGroups(lim.Groups)
	if issueCode != "" {
		issue(issueCode)
		return c
	}
	perSocket := map[string]int{}
	observed := inventoryMatches{limit: lim.Tasks - budget.tasks}
	excluded := p.bulkExclusions(lim, budget, len(groups), &observed)
	if len(excluded) == 0 && len(observed.tasks) == 0 {
		c.src.bulkInodes = nil
	}
	screened := p.screenInventoryGroups(groups, excluded, lim, budget)
	for i, tgid := range groups {
		if p.late() {
			issue("time_limit")
			break
		}
		if s, ok := excluded[tgid]; ok {
			if screened != nil {
				if screened[i] && budget.tasks < lim.Tasks && s.Descriptors <= lim.FDs-budget.fds {
					c.groups[tgid] = chargeNegative(s, budget)
					continue
				}
			} else if g := p.confirmNegative(tgid, s, lim, budget); g != nil {
				c.groups[tgid] = g
				continue
			}
		}
		g, code := p.scanStableGroup(tgid, wanted, lim, &budget.tasks, &budget.fds)
		if tgid == pid && unchanged != nil && code == "membership_changed" && g != nil && len(g.paths) > 0 {
			old := g
			g, code = p.scanStableGroup(tgid, wanted, lim, &budget.tasks, &budget.fds)
			if code == "" && !unchanged(old, g) {
				g, code = old, "table_changed"
			}
		}
		stopAll := code == "stop" || code == "time_limit" // census-wide budget exhausted
		if code == "stop" {
			code = map[bool]string{true: "fd_limit", false: "task_limit"}[budget.fds >= lim.FDs]
		}
		if code != "" {
			issue(code)
			switch code {
			case "group_unreadable", "task_list_unreadable", "task_unreadable", "fd_table_unreadable":
				c.Inaccessible++
			}
			if code == "fd_table_unreadable" && g != nil {
				if g.deniedFDRead && len(g.paths) == 0 && !g.matchedGroupSocket {
					c.inaccessibleByPermission++
				}
				c.unreadableTGID = tgid
				c.unreadableGroup = g
			}
			if g != nil {
				for _, socket := range g.paths {
					omitted(socket, code)
				}
			}
			if stopAll {
				break
			}
			continue
		}
		if g == nil {
			continue
		}
		c.groups[tgid] = g
		if len(g.paths) == 0 {
			continue
		}
		for _, h := range g.holders(tgid) {
			if perSocket[h.Socket]++; perSocket[h.Socket] > lim.HoldersPerSocket {
				issue("holder_limit")
				omitted(h.Socket, "holder_limit")
				continue
			}
			c.Holders = append(c.Holders, h)
		}
	}
	if p.late() {
		issue("time_limit")
	}
	if observed.conflict(p.bulkInodes, c.Holders) {
		issue(inventoryConflict)
	}
	slices.SortFunc(c.Holders, func(a, b Holder) int {
		if a.TGID != b.TGID {
			return a.TGID - b.TGID
		}
		if a.Members[0].TID != b.Members[0].TID {
			return a.Members[0].TID - b.Members[0].TID
		}
		return strings.Compare(a.Socket, b.Socket)
	})
	return c
}

// scanGroup returns nil, "" for a group that exited before inspection, or a
// bounded issue code. "stop" means a census-wide budget was exhausted.
func (p holderProc) scanGroup(tgid int, wanted map[string]bool, lim holderLimits, total, fdCount *int) (*holderGroup, string) {
	start, zombie, err := p.stat(tgid, tgid)
	if holderGone(err) {
		return nil, ""
	}
	if err != nil {
		return nil, "group_unreadable"
	}
	return p.scanGroupFrom(tgid, start, zombie, wanted, lim, total, fdCount)
}

// scanGroupFrom consumes only the leader sample taken immediately before
// enumerating this group. Every member, including the leader, is read again.
func (p holderProc) scanGroupFrom(tgid int, start string, zombie bool, wanted map[string]bool, lim holderLimits, total, fdCount *int) (*holderGroup, string) {
	tids, err := p.tasks(tgid, lim.TasksPerGroup)
	if holderGone(err) {
		return nil, ""
	}
	if err != nil {
		return nil, "task_list_unreadable"
	}
	if len(tids) > lim.TasksPerGroup {
		return nil, "task_limit"
	}
	if *total += len(tids); *total > lim.Tasks {
		return nil, "stop"
	}
	g := &holderGroup{start: start, leaderExited: zombie, proven: true, single: len(tids) == 1 && tids[0] == tgid}
	if !g.single {
		g.tasks = make(map[int]holderTask, len(tids))
	}
	// Leader first: its table is class 0 while it is alive.
	slices.SortFunc(tids, func(a, b int) int {
		if a == b {
			return 0
		}
		if a == tgid || b == tgid {
			return map[bool]int{true: -1, false: 1}[a == tgid]
		}
		return a - b
	})
	var first [1]int
	live := first[:0]
	for _, tid := range tids {
		if p.late() {
			return nil, "time_limit"
		}
		s, z, err := p.stat(tgid, tid)
		if holderGone(err) {
			return nil, "membership_changed"
		}
		if err != nil {
			return nil, "task_unreadable"
		}
		if tid == tgid && (z != zombie || s != start) {
			return nil, "group_changed"
		}
		if !g.single {
			g.tasks[tid] = holderTask{start: s, zombie: z}
		}
		if !z {
			live = append(live, tid)
		}
	}
	if !zombie && !slices.Contains(live, tgid) {
		return nil, "group_changed"
	}
	var one [1]int
	reps := one[:0]
	compareLeader := false
	for i, tid := range live {
		rep := 0
		if g.proven {
			for _, r := range reps {
				if p.late() {
					return nil, "time_limit"
				}
				same, err := p.sameFiles(r, tid)
				if holderGone(err) {
					return nil, "membership_changed"
				}
				if err != nil {
					// Never override a prior KCMP observation with a second
					// source, or infer sharing from a permission error.
					compareLeader = i == 1 && (errors.Is(err, syscall.EPERM) ||
						errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS))
					g.proven = false // capability unavailable: every task is its own table
					break
				}
				if same {
					rep = r
					break
				}
			}
		}
		if !g.proven {
			reps = live
			for _, t := range live {
				task := g.tasks[t]
				task.rep = t
				g.tasks[t] = task
			}
			break
		}
		if rep == 0 {
			if len(reps) == lim.ClassesPerGroup {
				return nil, "class_limit"
			}
			reps = append(reps, tid)
			rep = tid
		}
		if g.single {
			continue
		}
		task := g.tasks[tid]
		task.rep = rep
		g.tasks[tid] = task
	}
	// A group scan can exclude a non-holder when table sharing could not be
	// established. A positive sighting still requires per-task verification.
	var groupMatches map[string]bool
	if !g.proven && !zombie && p.iterator != nil {
		matches, err := p.scanGroupSockets(tgid, wanted, lim.FDs, fdCount)
		if err == nil {
			if len(matches) == 0 {
				g.excludedByGroupScan = true
				return g, ""
			}
			g.matchedGroupSocket = true
			groupMatches = matches
			if compareLeader && p.sharesLeader != nil {
				reps = p.partitionLeader(g, live)
				if reps == nil {
					// No representative has been used. Discard the whole
					// partition and let the bounded group scan start over.
					return nil, "membership_changed"
				}
			}
		} else if errors.Is(err, fditer.ErrBudget) {
			return g, "stop"
		}
	}
	// The visitor can escape via the descriptor reader. Capture just its
	// bounds so each serial scan need not retain the entire reader.
	now, deadline, maxFDs := p.now, p.deadline, lim.FDs
	for _, rep := range reps {
		stopped, late := false, false
		err := p.scanFDTable(tgid, rep, maxFDs-*fdCount, wanted, func(path, target string) bool {
			if *fdCount++; *fdCount > maxFDs {
				stopped = true
				return false
			}
			if *fdCount%256 == 0 && holderLate(deadline, now) {
				late = true
				return false
			}
			if wanted[target] {
				if g.paths == nil {
					g.paths = map[string]string{}
				}
				if g.single {
					g.tasks = map[int]holderTask{tgid: {start: g.start, rep: tgid}}
					g.single = false
				}
				g.paths[path] = target
				delete(groupMatches, target)
			}
			return true
		})
		// Return the partial group so already matched sockets can be named.
		if late || p.late() {
			return g, "time_limit"
		}
		if stopped {
			return g, "stop"
		}
		if holderGone(err) {
			return g, "membership_changed"
		}
		if err != nil {
			g.deniedFDRead = errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
			return g, "fd_table_unreadable"
		}
	}
	if len(groupMatches) > 0 {
		return g, "descriptor_changed"
	}
	return g, ""
}

// A failed sharing comparison is never positive evidence. If the task
// independently disappeared, a per-worker fallback would walk an obsolete
// task list and may spend the entire FD budget on copies of the same table.
func (p holderProc) memberDeparted(tgid, tid int) bool {
	_, zombie, err := p.stat(tgid, tid)
	return holderGone(err) || (err == nil && zombie)
}

// partitionLeader is called only for live, leader-first groups with no
// KCMP proof. Commit the partition atomically. A false comparison says
// nothing about the relationship between two non-leader workers.
func (p holderProc) partitionLeader(g *holderGroup, live []int) []int {
	reps := []int{live[0]}
	var shared []int
	for _, tid := range live[1:] {
		if p.late() {
			return live
		}
		same, err := p.sharesLeader(tid, p.deadline)
		if err != nil {
			if !p.late() && p.memberDeparted(live[0], tid) {
				return nil
			}
			return live
		}
		if same {
			shared = append(shared, tid)
		} else {
			reps = append(reps, tid)
		}
	}
	if len(shared) == 0 {
		return live
	}
	for _, tid := range shared {
		task := g.tasks[tid]
		task.rep = live[0]
		g.tasks[tid] = task
	}
	g.leaderClass = true
	return reps
}

// holders lists one Holder per (table, socket); members are every live task
// recorded as using that table, sorted by TID.
func (g *holderGroup) holders(tgid int) []Holder {
	var out []Holder
	seen := map[string]bool{}
	for path, socket := range g.paths {
		taskID, _, _ := strings.Cut(strings.TrimPrefix(path, "/proc/"+strconv.Itoa(tgid)+"/task/"), "/")
		rep, err := strconv.Atoi(taskID)
		key := fmt.Sprint(rep, socket)
		if err != nil || seen[key] {
			continue
		}
		seen[key] = true
		h := Holder{TGID: tgid, GroupStart: g.start, LeaderExited: g.leaderExited, Proven: g.proven || (g.leaderClass && rep == tgid), Socket: socket, FDPath: path}
		for tid, t := range g.tasks {
			if !t.zombie && t.rep == rep {
				h.Members = append(h.Members, HolderMember{tid, t.start})
			}
		}
		slices.SortFunc(h.Members, func(a, b HolderMember) int { return a.TID - b.TID })
		out = append(out, h)
	}
	return out
}

// Recheck re-validates the census after the caller inspected members, within
// the census's fixed deadline. Groups with holders must be unchanged: group
// generation and leader state, exact task set and start times, proven table
// classes and every matched descriptor link. Groups that had no holder, and
// groups that appeared since, are rescanned when their topology differs; a
// rescan that finds a wanted socket or cannot complete refuses. Unrelated thread
// churn therefore does not refuse, but an unshare-and-acquire does. Descriptors
// passed later without a visible topology change remain a snapshot boundary.
func (c HolderCensus) Recheck() error {
	d := c.RecheckDetail()
	if d.Err != nil {
		return d.Err
	}
	groups := make([]int, 0, len(d.Groups))
	for group := range d.Groups {
		groups = append(groups, group)
	}
	slices.Sort(groups)
	if len(groups) > 0 {
		return errors.New(d.Groups[groups[0]])
	}
	if len(d.Reconcilable) > 0 {
		// Unverified membership churn is still a changed topology for every
		// caller that does not run the full re-verification.
		return errors.New("membership_changed")
	}
	if len(d.Appeared) > 0 {
		return errors.New("holder_appeared")
	}
	return nil
}

func (p holderProc) recheckGroup(tgid int, g *holderGroup) error {
	if err := p.sameTopology(tgid, g); err != nil {
		return err
	}
	return p.recheckLinks(tgid, g)
}

func (p holderProc) recheckLinks(tgid int, g *holderGroup) error {
	checked := 0
	for path, socket := range g.paths {
		if checked%256 == 0 && p.late() {
			return errors.New("time_limit")
		}
		checked++
		target, err := p.readlink(path)
		if err != nil && !holderGone(err) {
			p.recordRefusal(tgid, g, socket, err)
			return errors.New("descriptor_unreadable")
		}
		if err != nil || target != socket {
			return errors.New("descriptor_changed")
		}
	}
	if p.late() {
		return errors.New("time_limit")
	}
	return nil
}

func (p holderProc) recordRefusal(tgid int, g *holderGroup, socket string, err error) {
	if p.readFailures == nil {
		return
	}
	failure := p.readFailures[socket]
	if failure == nil || failure.Errno == syscall.EACCES {
		var errno syscall.Errno
		errors.As(err, &errno)
		if failure == nil {
			failure = &DescriptorReadFailure{}
		}
		failure.Errno = errno
		p.readFailures[socket] = failure
	}
	for path, matched := range g.paths {
		if matched != socket {
			continue
		}
		rep, ok := holderRep(Holder{TGID: tgid, FDPath: path})
		t, present := g.tasks[rep]
		if !ok || !present || t.rep != rep || p.refusedTables == nil {
			failure.conflictingHolders = true
			return
		}
		key := refusedTable{tgid, rep, g.start, t.start}
		if old, seen := p.refusedTables[socket]; seen && old != key {
			failure.conflictingHolders = true
			return
		}
		p.refusedTables[socket] = key
		if p.iterator != nil && rep == tgid && !g.leaderExited && !t.zombie && (g.proven || g.leaderClass) {
			failure.candidate = &udpDescriptor{key, path}
		}
	}
}

const (
	parallelTaskThreshold = 64
	taskParts             = 4
)

// Each reader owns one range and one result slot. Wait for every range,
// including after a task exit, so an error in another part is not lost.
func checkTaskRanges[T any](tasks []T, read func(int, []T)) {
	var wg sync.WaitGroup
	for i := range taskParts {
		batch := tasks[i*len(tasks)/taskParts : (i+1)*len(tasks)/taskParts]
		wg.Add(1)
		go func() {
			defer wg.Done()
			read(i, batch)
		}()
	}
	wg.Wait()
}

func (p holderProc) sameTopology(tgid int, g *holderGroup) error {
	fd, err := p.bindLeader(tgid)
	if err != nil {
		if holderGone(err) {
			return errors.New("group_changed")
		}
		return errors.New("group_unreadable")
	}
	if fd >= 0 {
		defer unix.Close(fd)
	}
	start, zombie, err := p.stat(tgid, tgid)
	if err != nil && !holderGone(err) {
		return errors.New("group_unreadable")
	}
	if err != nil || start != g.start || zombie != g.leaderExited {
		return errors.New("group_changed")
	}
	return p.sameMembers(tgid, g)
}

// sameMembers must immediately follow a successful leader generation check.
func (p holderProc) sameMembers(tgid int, g *holderGroup) error {
	count := len(g.tasks)
	if g.single {
		count = 1
	}
	tids, err := p.tasks(tgid, count)
	if err != nil && !holderGone(err) {
		return errors.New("task_list_unreadable")
	}
	if err != nil || len(tids) != count {
		return errors.New("membership_changed")
	}
	if tgid == p.parallelTGID && len(tids) >= parallelTaskThreshold {
		if err := p.checkMembersParallel(tgid, g, tids); err != nil {
			return err
		}
	} else if err := p.checkMembers(tgid, g, tids); err != nil {
		return err
	}
	if g.proven {
		// Representatives must still be distinct tables (a split never merges,
		// but a replaced task could reuse a representative's TID).
		var reps []int
		for _, t := range g.tasks {
			if !t.zombie && !slices.Contains(reps, t.rep) {
				reps = append(reps, t.rep)
			}
		}
		for i := range reps {
			for j := i + 1; j < len(reps); j++ {
				if p.late() {
					return errors.New("time_limit")
				}
				same, err := p.sameFiles(reps[i], reps[j])
				if err != nil && !holderGone(err) {
					return errors.New("table_unreadable")
				}
				if err != nil || same {
					return errors.New("table_changed")
				}
			}
		}
	}
	return nil
}

// Keep the goroutine captures on the parallel path only. The common
// serial recheck never hands its reader to another goroutine.
func (p holderProc) checkMembersParallel(tgid int, g *holderGroup, tids []int) error {
	// Avoid serializing a slow reader per thread on a busy table. No
	// slices overlap, and a hard failure outranks a concurrent exit.
	var results [taskParts]error
	checkTaskRanges(tids, func(i int, batch []int) {
		results[i] = p.checkMembers(tgid, g, batch)
	})
	var churn error
	for _, err := range results {
		if err != nil {
			if err.Error() != "membership_changed" {
				return err
			}
			churn = err
		}
	}
	return churn
}

func (p holderProc) checkMembers(tgid int, g *holderGroup, tids []int) error {
	for _, tid := range tids {
		if p.late() {
			return errors.New("time_limit")
		}
		old, ok := g.tasks[tid]
		if g.single && tid == tgid {
			old, ok = holderTask{start: g.start, zombie: g.leaderExited, rep: tgid}, true
		}
		if !ok {
			return errors.New("membership_changed")
		}
		s, z, err := p.stat(tgid, tid)
		if err != nil && !holderGone(err) {
			return errors.New("task_unreadable")
		}
		if err != nil || s != old.start || z != old.zombie {
			return errors.New("membership_changed")
		}
		if g.leaderClass && !z && tid != tgid {
			same, err := p.sharesLeader(tid, p.deadline)
			if err != nil {
				if !p.late() && p.memberDeparted(tgid, tid) {
					return errors.New("membership_changed")
				}
				return errors.New("table_unreadable")
			}
			if same != (old.rep == tgid) {
				return errors.New("table_changed")
			}
		}
		if g.proven && !z && old.rep != tid {
			same, err := p.sameFiles(old.rep, tid)
			if err != nil && !holderGone(err) {
				return errors.New("table_unreadable")
			}
			if err != nil || !same {
				return errors.New("table_changed")
			}
		}
	}
	return nil
}

func procHolders() holderProc { return procHoldersFor(nil) }

func procHoldersFor(wanted map[string]bool) holderProc {
	reader := holderIterator.Load()
	var sharesLeader func(int, time.Time) (bool, error)
	if reader != nil {
		sharesLeader = reader.SharesLeader
	}
	self := os.Getpid()
	return holderProc{
		openLeader: func(tgid int) (int, error) {
			// A new descriptor would itself perturb this table's scan and budget.
			if tgid == self {
				return -1, nil
			}
			return openHolderStat(tgid, tgid)
		},
		iterator:     reader,
		sharesLeader: sharesLeader,
		groups: func() ([]int, error) {
			return holderGroups("/proc")
		},
		tasks: func(tgid, max int) ([]int, error) {
			var out []int
			err := walkHolderDir("/proc/"+strconv.Itoa(tgid)+"/task", func(_ int, name string) (bool, error) {
				if tid, err := strconv.Atoi(name); err == nil {
					out = append(out, tid)
				}
				return len(out) <= max, nil
			})
			return out, err
		},
		stat: readHolderStat,
		fds: func(tgid, tid int, visit func(path, target string) bool) error {
			return readFDTable("/proc/"+strconv.Itoa(tgid)+"/task/"+strconv.Itoa(tid)+"/fd", func(dir int, name string) (string, error) { return wantedSocketLink(dir, name, wanted) }, visit)
		},
		readlink: os.Readlink,
		sameFiles: func(a, b int) (bool, error) {
			r, _, errno := unix.Syscall6(unix.SYS_KCMP, uintptr(a), uintptr(b), 2 /* KCMP_FILES */, 0, 0, 0)
			if errno != 0 {
				return false, errno
			}
			return r == 0, nil
		},
		now: time.Now,
	}
}
