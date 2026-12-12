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
