package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestHolderRecheckSeparatesIOFromTopology(t *testing.T) {
	for _, injected := range []error{syscall.EIO, syscall.EACCES, syscall.ENOENT, syscall.ESRCH} {
		for _, seam := range []string{"group-stat", "task-list", "member-stat", "shared-table", "distinct-table", "descriptor"} {
			t.Run(seam+"/"+injected.Error(), func(t *testing.T) {
				f := holderFixture()
				c := f.proc().census(censusWanted, defaultHolderLimits)
				if !c.Complete {
					t.Fatal(c.Issues)
				}
				p := c.src
				group := 10
				unreadable, changed := "", ""
				switch seam {
				case "group-stat":
					p.stat = func(int, int) (string, bool, error) { return "", false, injected }
					unreadable, changed = "group_unreadable", "group_changed"
				case "task-list":
					p.tasks = func(int, int) ([]int, error) { return nil, injected }
					unreadable, changed = "task_list_unreadable", "membership_changed"
				case "member-stat":
					original := p.stat
					p.stat = func(gid, tid int) (string, bool, error) {
						if tid == 11 {
							return "", false, injected
						}
						return original(gid, tid)
					}
					unreadable, changed = "task_unreadable", "membership_changed"
				case "shared-table", "distinct-table":
					if seam == "distinct-table" {
						group = 30
					}
					p.sameFiles = func(int, int) (bool, error) { return false, injected }
					unreadable, changed = "table_unreadable", "table_changed"
				case "descriptor":
					p.readlink = func(string) (string, error) { return "", injected }
					unreadable, changed = "descriptor_unreadable", "descriptor_changed"
				}
				err := p.recheckGroup(group, c.groups[group])
				want := unreadable
				if holderGone(injected) {
					want = changed
				}
				if err == nil || err.Error() != want {
					t.Fatalf("got %v want %s", err, want)
				}
				eligible := retryableHolderTopology(c, HolderRecheck{Groups: map[int]string{group: err.Error()}})
				if eligible != holderGone(injected) {
					t.Fatalf("retryable=%v for %v", eligible, injected)
				}
			})
		}
	}
}

func TestHolderStableGroupEndStatIOIsNotTopology(t *testing.T) {
	for _, injected := range []error{syscall.EIO, syscall.EACCES} {
		t.Run(injected.Error(), func(t *testing.T) {
			f := holderFixture()
			p := f.proc()
			original := p.stat
			calls := 0
			p.stat = func(gid, tid int) (string, bool, error) {
				if gid == 60 && tid == 60 {
					calls++
					if calls == 4 {
						return "", false, injected
					}
				}
				return original(gid, tid)
			}
			tasks, fds := 0, 0
			_, code := p.scanStableGroup(60, censusWanted, defaultHolderLimits, &tasks, &fds)
			if code != "group_unreadable" || holderTopologyChange(code) {
				t.Fatalf("end stat error: %q calls=%d", code, calls)
			}
		})
	}
}

func TestHolderNonholderIOCannotBeHiddenByRescan(t *testing.T) {
	for _, injected := range []error{syscall.EIO, syscall.EACCES} {
		t.Run(injected.Error(), func(t *testing.T) {
			f := holderFixture()
			c := f.proc().census(censusWanted, defaultHolderLimits)
			if !c.Complete {
				t.Fatal(c.Issues)
			}
			original := c.src.stat
			reads := 0
			c.src.stat = func(gid, tid int) (string, bool, error) {
				if gid == 60 {
					reads++
					if reads == 1 {
						return "", false, injected
					}
				}
				return original(gid, tid)
			}
			d := c.RecheckDetail()
			if d.Err == nil || d.Err.Error() != "group_unreadable" || reads != 1 || retryableHolderTopology(c, d) {
				t.Fatalf("hidden read failure: detail=%+v reads=%d", d, reads)
			}
		})
	}
}

func TestHolderScanFailureCannotBeErasedByLaterExit(t *testing.T) {
	f := holderFixture()
	p := f.proc()
	p.tasks = func(int, int) ([]int, error) { return nil, syscall.EIO }
	original := p.stat
	calls := 0
	p.stat = func(gid, tid int) (string, bool, error) {
		calls++
		if calls > 2 {
			return "", false, syscall.ENOENT
		}
		return original(gid, tid)
	}
	tasks, fds := 0, 0
	_, code := p.scanStableGroup(60, censusWanted, defaultHolderLimits, &tasks, &fds)
	if code != "task_list_unreadable" {
		t.Fatalf("I/O erased by exit: %q", code)
	}
}

func TestHolderTaskListBoundErrorDoesNotRetry(t *testing.T) {
	f := holderFixture()
	c := f.proc().census(censusWanted, defaultHolderLimits)
	c.src.tasks = func(int, int) ([]int, error) { return nil, errors.New("task list exceeds bound") }
	err := c.src.sameTopology(10, c.groups[10])
	if err == nil || holderTopologyChange(err.Error()) {
		t.Fatalf("bound treated as topology: %v", err)
	}
}

func TestDescriptorReadFailureScopedToSelectedSocket(t *testing.T) {
	for _, injected := range []error{syscall.EACCES, syscall.EIO, syscall.ENOENT} {
		t.Run(injected.Error(), func(t *testing.T) {
			f := holderFixture()
			p := f.proc()
			read := p.readlink
			const fd = "/proc/10/task/10/fd/3"
			p.readlink = func(path string) (string, error) {
				if path == fd {
					return "", injected
				}
				return read(path)
			}
			c := p.census(censusWanted, defaultHolderLimits)
			if c.Complete {
				t.Fatal("failed FD recheck became complete")
			}
			a := Attribution{Sockets: []Socket{{Inode: 101}}}
			a.recordDescriptorReadFailure(c)
			if injected == syscall.ENOENT {
				if a.DescriptorReadFailure != nil {
					t.Fatalf("vanished fd classified as unreadable: %+v", a)
				}
			} else if f := a.DescriptorReadFailure; f == nil || f.Errno != injected {
				t.Fatalf("missing exact read failure: %+v", f)
			}
			if a.DescriptorReadFailure != nil {
				a.setReason(ReasonProcessVisibilityIncomplete, "incomplete")
				encoded, err := json.Marshal(a.DescriptorReadFailure)
				if err != nil || string(encoded) != fmt.Sprintf("{\"errno\":%d}", injected) || strings.Contains(a.Reason, "/proc/") || strings.Contains(a.Reason, "1000") {
					t.Fatalf("read failure exposed process information: %s %q", encoded, a.Reason)
				}
			}
			other := Attribution{Sockets: []Socket{{Inode: 102}}}
			other.recordDescriptorReadFailure(c)
			if other.DescriptorReadFailure != nil {
				t.Fatal("another socket inherited a direct read failure")
			}
		})
	}
}

func TestDeniedDescriptorsRequireOneStableTable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		extra    func(*censusProc)
		eligible bool
	}{
		{"one shared table", func(*censusProc) {}, true},
		{"same table duplicate", func(f *censusProc) { f.tables[1][10] = s1 }, true},
		{"second private table", func(f *censusProc) { f.groups[10][12].table = 2 }, false},
		{"second process", func(f *censusProc) { f.groups[20] = map[int]*censusTask{20: {"2000", false, 2}} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := holderFixture()
			f.groups = map[int]map[int]*censusTask{10: f.groups[10]}
			tc.extra(f)
			p := f.proc()
			p.readlink = func(path string) (string, error) { return "", syscall.EACCES }
			c := p.census(map[string]bool{s1: true}, defaultHolderLimits)
			if c.Complete || c.Recheck() == nil {
				t.Fatal("unreadable group accepted")
			}
			a := Attribution{Fingerprint: "checked socket", Sockets: []Socket{{Inode: 101}}, diagnosticIssues: append(c.Issues, "holder_census_incomplete")}
			a.recordDescriptorReadFailure(c)
			a.setReason(ReasonProcessVisibilityIncomplete, "incomplete")
			if a.DescriptorReadFailure == nil || a.DescriptorReadFailure.Errno != syscall.EACCES || a.wineReportEligible() != tc.eligible {
				t.Fatalf("eligible=%v wanted=%v failure=%+v issues=%v", a.wineReportEligible(), tc.eligible, a.DescriptorReadFailure, a.diagnosticIssues)
			}
			if !tc.eligible && !strings.Contains(a.Reason, "multiple or changing") {
				t.Fatal(a.Reason)
			}
			if tc.eligible {
				// A repeated read of the same table is harmless. A replacement
				// generation at the same numeric PID cannot inherit that result.
				f.groups[10][10].start = "new"
				c.RecheckDetail()
				a.recordDescriptorReadFailure(c)
				if a.wineReportEligible() {
					t.Fatal("replaced holder treated as the same refusal")
				}
			}
		})
	}
}
