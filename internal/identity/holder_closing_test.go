package identity

import (
	"slices"
	"syscall"
	"testing"
	"time"
)

// Simulate a fork after the old closing list. Its private worker table
// inherited a descriptor. The direct reader has no task_file witness.
func TestClosingGroupArrival(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		replace, unrelated, unreadable bool
		issue                          string
	}{
		{"inherited", false, false, false, "holder_appeared"},
		{"same length", true, false, false, "holder_appeared"},
		{"unrelated", false, true, false, ""},
		{"unknown", false, false, true, "fd_table_unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := holderFixture()
			c := f.proc().census(censusWanted, defaultHolderLimits)
			if !c.Complete {
				t.Fatal(c.Issues)
			}
			tasks, fds := c.budget.tasks, c.budget.fds
			prior := c.src.groups
			lists := 0
			c.src.groups = func() ([]int, error) {
				ids, err := prior()
				lists++
				if lists == 1 {
					if tc.replace {
						delete(f.groups, 60)
					}
					f.groups[70] = map[int]*censusTask{70: {"a", false, 8}, 71: {"b", false, 9}}
					f.tables[9] = map[int]string{3: s1}
					if tc.unrelated {
						f.tables[9][3] = "socket:[888]"
					}
					if tc.unreadable {
						f.fdErr[71] = syscall.EACCES
					}
				}
				return ids, err
			}
			d := c.RecheckDetail()
			if tc.issue != "" && (d.Err == nil || d.Err.Error() != tc.issue || retryableHolderTopology(c, d) || d.newGroupOnly || d.singleUnreadableTable) {
				t.Fatal("missing terminal veto", d)
			}
			if tc.issue == "" && (d.Err != nil || len(d.Appeared) != 0) {
				t.Fatal("unrelated group", d)
			}
			if tc.issue == "holder_appeared" && !slices.Equal(d.Appeared, []string{s1}) {
				t.Fatal(d)
			}
			if lists != 2 || c.budget.tasks < tasks+2 || c.budget.fds < fds+1 {
				t.Fatal("wrong list count or missing charges", lists, c.budget)
			}
		})
	}
}

// A group previously seen without the socket can gain it before recheck.
// In either case unstable membership prevents a complete observation, even
// when the final check for newly listed groups succeeds.
func TestRecheckUnstableTableVeto(t *testing.T) {
	for _, tc := range []struct {
		name  string
		match bool
		scans int
	}{
		{"unrelated", false, 2},
		{"new holder", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := holderFixture()
			c := f.proc().census(censusWanted, defaultHolderLimits)
			if !c.Complete {
				t.Fatal(c.Issues)
			}
			f.groups[60][61] = &censusTask{"6001", false, 8}
			if tc.match {
				f.tables[8][3] = s1
			}
			scans := 0
			f.onFDs = func(tgid, tid int) {
				if tgid == 60 {
					scans++
					f.groups[60][61+scans] = &censusTask{"6002", false, 8}
				}
			}
			d := c.RecheckDetail()
			// A matched path precludes even a local rescan. Neither
			// result permits a second census or a scoped exception.
			if scans != tc.scans || d.closingFailed || d.Err == nil || d.Err.Error() != "membership_changed" ||
				d.newGroupOnly || d.singleUnreadableTable || retryableHolderTopology(c, d) {
				t.Fatalf("scans=%d recheck=%+v", scans, d)
			}
		})
	}
}

func TestClosingGroupBounds(t *testing.T) {
	for _, tc := range []struct{ name, issue string }{
		{"read", "group_list_unreadable"}, {"groups", "group_limit"}, {"tasks", "recheck_budget"}, {"fds", "recheck_budget"}, {"timeout", "time_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := holderFixture()
			c := f.proc().census(censusWanted, defaultHolderLimits)
			if !c.Complete {
				t.Fatal(c.Issues)
			}
			prior := c.src.groups
			lists := 0
			c.src.groups = func() ([]int, error) {
				ids, err := prior()
				lists++
				if lists == 1 {
					f.groups[70] = map[int]*censusTask{70: {"a", false, 8}}
				} else if tc.name == "read" {
					return nil, syscall.EIO
				} else if tc.name == "timeout" {
					f.now = f.now.Add(time.Hour)
				}
				return ids, err
			}
			switch tc.name {
			case "groups":
				c.lim.Groups = len(f.groups)
			case "tasks":
				c.lim.Tasks = c.budget.tasks
			case "fds":
				c.lim.FDs = c.budget.fds
			}
			d := c.RecheckDetail()
			if lists != 2 || d.Err == nil || d.Err.Error() != tc.issue || d.newGroupOnly || retryableHolderTopology(c, d) {
				t.Fatal("closing scan did not fail closed", lists, d)
			}
		})
	}
}

func TestClosingGroupUnreadableScope(t *testing.T) {
	for _, exhausted := range []bool{false, true} {
		f := holderFixture()
		f.fdErr[60] = syscall.EACCES
		c := f.proc().census(censusWanted, defaultHolderLimits)
		if c.Complete || !c.RecheckDetail().singleUnreadableTable {
			t.Fatal("bad control")
		}
		if exhausted {
			delete(f.fdErr, 60)
			c.lim.FDs = c.budget.fds
		}
		prior := c.src.groups
		lists := 0
		c.src.groups = func() ([]int, error) {
			ids, err := prior()
			lists++
			if lists == 1 {
				f.groups[70] = map[int]*censusTask{70: {"a", false, 1}}
			}
			return ids, err
		}
		d := c.RecheckDetail()
		if lists != 2 || d.Err == nil || d.singleUnreadableTable || d.newGroupOnly {
			t.Fatal(exhausted, lists, d)
		}
		if exhausted && d.Err.Error() != "unreadable_table_recheck_fd_limit" {
			t.Fatal("lost prior failure", d)
		}
		if !exhausted && !slices.Contains(d.Appeared, s1) {
			t.Fatal("unobserved holder", d)
		}
	}
}

// A repeat of the original inaccessible group can still support temporary
// review. It cannot cover a separate closing failure, even a second EACCES.
func TestClosingGroupCannotBorrowReview(t *testing.T) {
	for _, mode := range []string{"control", "late EACCES", "late listing failure", "late match"} {
		t.Run(mode, func(t *testing.T) {
			f := holderFixture()
			f.fdErr[60] = syscall.EACCES
			w := map[string]bool{"socket:[888]": true}
			c := f.proc().census(w, defaultHolderLimits)
			if c.Complete || len(c.Holders) != 0 || c.inaccessibleByPermission != 1 {
				t.Fatal("bad control")
			}
			prior := c.src.groups
			lists := 0
			c.src.groups = func() ([]int, error) {
				ids, err := prior()
				lists++
				if lists == 1 && mode != "control" {
					f.groups[70] = map[int]*censusTask{70: {"a", false, 9}}
					f.tables[9] = map[int]string{3: "socket:[888]"}
					if mode == "late EACCES" {
						f.fdErr[70] = syscall.EACCES
					}
				}
				if lists == 2 && mode == "late listing failure" {
					return nil, syscall.EIO
				}
				return ids, err
			}
			h := inspectHolderIdentities(c, nil)
			a := Attribution{Fingerprint: "sample", ReasonCode: ReasonProcessVisibilityIncomplete, diagnosticIssues: h.Issues}
			control := mode == "control"
			if h.Complete || h.retryTopology || h.singleUnreadableTable != control || reviewObservation(c, h, w) != control || a.wineReportEligible() != control {
				t.Fatal(lists, h)
			}
		})
	}
}

// The second inaccessible group can hide the following budget failure
// behind fd_table_unreadable. An unchecked final list must veto review.
func TestClosingGroupEarlyBudget(t *testing.T) {
	f := holderFixture()
	f.fdErr[60] = syscall.EACCES
	w := map[string]bool{"socket:[888]": true}
	c := f.proc().census(w, defaultHolderLimits)
	c.lim.Tasks = c.budget.tasks + 1
	if c.Complete || len(c.Holders) != 0 || c.inaccessibleByPermission != 1 {
		t.Fatal("bad control")
	}
	f.groups[5] = map[int]*censusTask{5: {"a", false, 9}}
	f.fdErr[5] = syscall.EACCES
	f.groups[6] = map[int]*censusTask{6: {"a", false, 9}}
	f.tables[9] = map[int]string{3: "socket:[888]"}
	h := inspectHolderIdentities(c, nil)
	a := Attribution{Fingerprint: "sample", ReasonCode: ReasonProcessVisibilityIncomplete, diagnosticIssues: h.Issues}
	if c.budget.tasks <= c.lim.Tasks {
		t.Fatal("task limit not reached")
	}
	if h.Complete || h.retryTopology || h.singleUnreadableTable || reviewObservation(c, h, w) || a.wineReportEligible() {
		t.Fatal(h)
	}
}
