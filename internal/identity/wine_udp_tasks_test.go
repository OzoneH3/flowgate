package identity

import (
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestUDPClientMembership(t *testing.T) {
	for _, change := range []string{
		"steady", "exit before", "exit after", "exit with conflict", "joined", "left", "private", "copied", "unproven", "reused tid", "reused leader",
		"lost leader", "replaced fd", "moved fd", "new alias", "added during inspection", "late copy", "late credentials",
		"credential disagreement", "unreadable member", "inaccessible group",
		"fd budget", "task budget", "deadline",
	} {
		t.Run(change, func(t *testing.T) {
			f := holderFixture()
			f.groups = map[int]map[int]*censusTask{10: f.groups[10]}
			c := f.proc().census(map[string]bool{s1: true}, defaultHolderLimits)
			if !c.Complete || len(c.Holders) != 1 {
				t.Fatal(c.Issues)
			}
			h := c.Holders[0]
			d := udpDescriptor{refusedTable{10, 10, "1000", "1000"}, h.FDPath}
			group := f.groups[10]
			add := func() { group[13] = &censusTask{"1003", false, 1} }
			switch change {
			case "steady", "exit before", "exit after", "exit with conflict", "added during inspection", "late copy", "late credentials":
			case "left":
				delete(group, 12)
			default:
				add()
			}
			switch change {
			case "unproven":
				f.kcmpErr = syscall.EPERM
			case "private":
				group[13].table = 5
			case "copied":
				group[13].table = 2
			case "reused tid":
				group[12].start = "1010"
			case "reused leader":
				group[10].start = "1011"
			case "lost leader":
				group[10].zombie = true
			case "replaced fd":
				f.tables[1][3] = s2
			case "moved fd":
				delete(f.tables[1], 3)
				f.tables[1][9] = s1
			case "new alias":
				f.tables[1][5] = s1
			case "inaccessible group":
				f.statErr[13] = syscall.EACCES
			case "fd budget":
				c.budget.fds = c.lim.FDs
			case "task budget":
				c.budget.tasks = c.lim.Tasks
			case "deadline":
				f.now = c.deadline.Add(time.Second)
			}
			var calls int
			proof := func(current Holder, _ *Process, until time.Time) (holderTaskFacts, error) {
				calls++
				if !until.Equal(c.deadline) || current.FDPath != d.path || current.Socket != s1 {
					t.Fatal("proof target changed")
				}
				if (change == "added during inspection" || change == "late copy" || change == "late credentials") && calls == 1 {
					add()
					if change == "late copy" {
						group[13].table = 2
					}
				}
				if change == "joined" || change == "left" || change == "added during inspection" && calls > 1 {
					if len(current.Members) != len(group) {
						t.Fatal("stale members")
					}
					for id, task := range group {
						if !slices.Contains(current.Members, HolderMember{id, task.start}) {
							t.Fatal("missing member")
						}
					}
				}
				facts := holderTaskFacts{Group: 10, Start: "1000", UID: 1000}
				if (change == "credential disagreement" || change == "late credentials") && calls > 1 {
					facts.UID++
				}
				if change == "unreadable member" {
					return facts, errUDPTaskIdentity
				}
				if change == "exit before" && calls == 1 || (change == "exit after" || change == "exit with conflict") && calls == 2 {
					delete(group, 12)
					if change == "exit with conflict" {
						facts.UID++
					}
					return facts, errHolderGone
				}
				if (change == "exit before" && calls > 1 || change == "exit after" && calls > 2) && len(current.Members) != 2 {
					t.Fatal("kept the exited worker")
				}
				return facts, nil
			}
			stage := d.checkTasks(c, h, &Process{}, proof)
			want := change == "steady" || change == "joined" || change == "left"
			wantCalls := 2
			if change == "added during inspection" || change == "exit before" {
				want, wantCalls = true, 3
			}
			if change == "exit after" {
				want, wantCalls = true, 4
			}
			if (stage == "") != want || want && calls != wantCalls {
				t.Fatalf("failure stage %q calls %d", stage, calls)
			}
		})
	}
}

func TestUDPClientLeaderClass(t *testing.T) {
	f := holderFixture()
	f.groups = map[int]map[int]*censusTask{10: f.groups[10]}
	p := f.proc()
	wanted := map[string]bool{s1: true}
	old := p.census(wanted, defaultHolderLimits).groups[10]
	f.groups[10][13] = &censusTask{"1003", false, 1}
	fresh := p.census(wanted, defaultHolderLimits).groups[10]
	d := udpDescriptor{refusedTable{10, 10, "1000", "1000"}, "/proc/10/task/10/fd/3"}
	old.proven, fresh.proven = false, false
	old.leaderClass, fresh.leaderClass = true, true
	if !d.sameLiveTable(old, fresh, s1) {
		t.Fatal("missing proven leader table")
	}
	fresh.leaderClass = false
	if d.sameLiveTable(old, fresh, s1) {
		t.Fatal("unproven worker accepted")
	}
}

func TestUDPRecheckStartsNoAuthority(t *testing.T) {
	d := udpDescriptor{refusedTable{10, 10, "1000", "1000"}, "/proc/10/task/10/fd/3"}
	f := &DescriptorReadFailure{Errno: syscall.EACCES, candidate: &d}
	a := Attribution{Fingerprint: "observed", DescriptorReadFailure: f, ReasonCode: ReasonProcessVisibilityIncomplete, diagnosticIssues: []string{"membership_changed", "descriptor_unreadable", "holder_census_incomplete"}}
	issues := slices.Clone(a.diagnosticIssues)
	if !a.canRecheckUDP() || a.wineReportEligible() || !slices.Equal(a.diagnosticIssues, issues) || a.VisibilityComplete {
		t.Fatal("probe modified initial result")
	}
	for _, code := range []string{"table_changed", "descriptor_changed", "time_limit", "task_unreadable", "holder_appeared", "fd_table_unreadable", "other"} {
		b := a
		b.diagnosticIssues = append(slices.Clone(issues), code)
		if b.canRecheckUDP() {
			t.Fatal(code)
		}
	}
	f.conflictingHolders = true
	if a.canRecheckUDP() {
		t.Fatal("conflict")
	}
	f.conflictingHolders = false
	f.Errno = syscall.EPERM
	if a.canRecheckUDP() {
		t.Fatal("unrecognized failure")
	}
	f.Errno = syscall.EACCES
	f.candidate = nil
	if a.canRecheckUDP() {
		t.Fatal("missing target")
	}
}

func TestUDPClientCensusRefresh(t *testing.T) {
	for _, change := range []string{"same", "other client", "ordinary", "private", "moved", "gone", "reused", "new denial", "budget", "again"} {
		t.Run(change, func(t *testing.T) {
			f := holderFixture()
			f.groups = map[int]map[int]*censusTask{10: f.groups[10]}
			d := udpDescriptor{refusedTable{10, 10, "1000", "1000"}, "/proc/10/task/10/fd/3"}
			calls := 0
			f.onFDs = func(group, tid int) {
				if group != 10 || tid != 10 {
					return
				}
				calls++
				if calls == 2 && change == "again" {
					delete(f.groups[10], 13)
				}
				if calls != 1 {
					return
				}
				f.groups[10][13] = &censusTask{"1003", false, 1}
				switch change {
				case "private":
					f.groups[10][13].table = 5
				case "moved":
					delete(f.tables[1], 3)
					f.tables[1][17] = s1
				case "reused":
					f.groups[10][11].start = "1200"
				case "new denial":
					f.fdErr[10] = syscall.EACCES
				}
			}
			p := f.proc()
			if change == "gone" {
				// Leader exits between the detected join and the fresh scan.
				tasks := p.tasks
				p.tasks = func(pid, max int) ([]int, error) {
					members, err := tasks(pid, max)
					if calls == 1 {
						delete(f.groups, pid)
					}
					return members, err
				}
			}
			wanted := map[string]bool{s1: true}
			lim := defaultHolderLimits
			if change == "budget" {
				lim.Tasks = 6
			}
			pid := 10
			if change == "other client" {
				pid = 11
			}
			b := &holderBudget{deadline: p.now().Add(lim.Time)}
			var c HolderCensus
			if change == "ordinary" {
				c = p.censusBudget(wanted, lim, b)
			} else {
				c = p.censusBudgetFor(wanted, lim, b, pid, func(a, b *holderGroup) bool { return d.sameLiveTable(a, b, s1) })
			}
			if change == "same" {
				if !c.Complete || len(c.Holders) != 1 || len(c.Holders[0].Members) != 4 || calls != 2 || b.tasks != 7 || b.fds != 4 || c.Recheck() != nil {
					t.Fatalf("incomplete refresh %d %+v %v", calls, b, c.Issues)
				}
			} else if c.Complete || len(c.Holders) != 0 || calls > 2 {
				t.Fatalf("accepted unstable holder %d %+v", calls, c)
			}
		})
	}
}

func TestUDPClientRepeatedExit(t *testing.T) {
	for _, change := range []string{"two", "reuse", "repeated", "credential"} {
		t.Run(change, func(t *testing.T) {
			f := holderFixture()
			f.groups = map[int]map[int]*censusTask{10: f.groups[10]}
			c := f.proc().census(map[string]bool{s1: true}, defaultHolderLimits)
			h := c.Holders[0]
			d := udpDescriptor{refusedTable{10, 10, "1000", "1000"}, h.FDPath}
			calls := 0
			stage := d.checkTasks(c, h, &Process{}, func(current Holder, _ *Process, _ time.Time) (holderTaskFacts, error) {
				calls++
				r := holderTaskFacts{Group: 10, UID: 1000}
				switch calls {
				case 1:
					delete(f.groups[10], 12)
					return r, errHolderGone
				case 2:
					delete(f.groups[10], 11)
					if change == "reuse" {
						f.groups[10][12] = &censusTask{"9999", false, 1}
					}
					return holderTaskFacts{}, errHolderGone
				case 3:
					if change == "credential" {
						r.UID++
					}

				}
				if change == "repeated" {
					return r, errHolderGone
				}
				if len(current.Members) != 1 {
					t.Fatal("stale worker")
				}
				return r, nil
			})
			if (stage == "") != (change == "two") || calls > 4 || change == "two" && calls != 4 {
				t.Fatalf("stage %q calls %d", stage, calls)
			}
		})
	}
}

func TestUDPRefreshBookends(t *testing.T) {
	for _, change := range []string{"descriptor", "closed", "private", "credential", "reused tid", "unchanged"} {
		t.Run(change, func(t *testing.T) {
			f := holderFixture()
			f.groups = map[int]map[int]*censusTask{10: f.groups[10]}
			c := f.proc().census(map[string]bool{s1: true}, defaultHolderLimits)
			h := c.Holders[0]
			d := udpDescriptor{refusedTable{10, 10, "1000", "1000"}, h.FDPath}
			add := func(start string) { f.groups[10][13] = &censusTask{start, false, 1} }
			add("1003")
			count := 0
			stage := d.checkTasks(c, h, &Process{}, func(_ Holder, _ *Process, _ time.Time) (holderTaskFacts, error) {
				count++
				r := holderTaskFacts{Group: 10, UID: 1000}
				switch change {
				case "descriptor":
					f.tables[1][3] = s2
				case "private":
					f.groups[10][13].table = 5
				case "closed":
					delete(f.tables[1], 3)
				case "credential":
					if count == 2 {
						r.UID++
					}
				case "reused tid":
					if count == 1 {
						delete(f.groups[10], 13)
					} else if count == 2 {
						add("555")
					}
				}
				return r, nil
			})
			if (stage == "") != (change == "unchanged") || change == "unchanged" && count != 2 {
				t.Fatalf("stage %q calls %d", stage, count)
			}
		})
	}
}

func TestUDPClientParallelMembership(t *testing.T) {
	// Use independent readers. The ordinary census fixture's counters
	// are deliberately single-threaded.
	for _, n := range []int{63, 64, 131} {
		tids := make([]int, n)
		g := &holderGroup{start: "1", tasks: map[int]holderTask{}, leaderClass: true}
		for i := range tids {
			tids[i] = 10 + i
			g.tasks[10+i] = holderTask{start: "1", rep: 10}
		}
		p := holderProc{parallelTGID: 10, now: time.Now, deadline: time.Now().Add(time.Second)}
		p.tasks = func(int, int) ([]int, error) { return tids, nil }
		p.stat = func(int, int) (string, bool, error) { return "1", false, nil }
		read := make([]int, n)
		p.sharesLeader = func(id int, _ time.Time) (bool, error) { read[id-10]++; return true, nil }
		if err := p.sameTopology(10, g); err != nil {
			t.Fatal(err)
		}
		for i, x := range read[1:] {
			if x != 1 {
				t.Fatalf("%d: worker %d checked %d times", n, i+11, x)
			}
		}
		p.sharesLeader = func(id int, _ time.Time) (bool, error) { return id != 9+n, nil }
		if err := p.sameTopology(10, g); err == nil || err.Error() != "table_changed" {
			t.Fatal("missed private worker", err)
		}
		if n >= parallelTaskThreshold {
			p.stat = func(_ int, id int) (string, bool, error) {
				if id == 11 {
					return "", false, syscall.ESRCH
				}
				return "1", false, nil
			}
			if err := p.sameTopology(10, g); err == nil || err.Error() != "table_changed" {
				t.Fatal("exit hid a split", err)
			}
		}
	}
}
