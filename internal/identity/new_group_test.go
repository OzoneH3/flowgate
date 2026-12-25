package identity

import (
	"errors"
	"slices"
	"syscall"
	"testing"
	"time"
)

// The two owners and their separate tables remain stable. Only the unrelated
// process first listed at recheck changes generation inside its first scan.
func TestNewGroupRefresh(t *testing.T) {
	for _, mode := range []string{"clean", "gone", "linked", "late holder", "known group", "first hard failure", "other hard failure", "initial inspection", "second inspection", "new generation", "missing holder", "new descriptor", "partial second", "time", "tasks", "fds", "both rounds"} {
		t.Run(mode, func(t *testing.T) {
			f := newHolderIdentityFixture([]int{100})
			w := map[string]bool{s1: true}
			model := holderFixture()
			model.groups = map[int]map[int]*censusTask{100: {100: {"100", false, 1}}, 110: {110: {"110", false, 2}}}
			model.tables = map[int]map[int]string{1: {3: s1}, 2: {4: s1}, 3: {9: "unrelated"}}
			second := f.processes[100]
			second.PID = 110
			second.ThreadGroup = 110
			second.Start = "110"
			second.Application.Key = "other"
			f.processes[110] = second
			other := f.facts[100]
			other.Group = 110
			other.Start = "110"
			f.facts[110] = other
			lim := defaultHolderLimits
			if mode == "linked" {
				model.tables[3][9] = s1
			}
			lists, calls, attempts := 0, 0, 0
			p := model.proc()
			if mode == "known group" {
				model.groups[200] = map[int]*censusTask{200: {"old", false, 3}}
			}
			initial := p.groups
			p.groups = func() ([]int, error) {
				// Census, recheck and closing list in each attempt.
				lists++
				if mode == "late holder" && lists == 3 {
					model.groups[210] = map[int]*censusTask{210: {"new", false, 1}}
				}
				if lists == 2 || mode == "both rounds" && lists == 5 {
					model.groups[200] = map[int]*censusTask{200: {"new", false, 3}}
					if mode == "first hard failure" {
						model.groups[190] = map[int]*censusTask{190: {"bad", false, 4}}
						model.statErr = map[int]error{190: syscall.EIO}
					}
					if mode == "other hard failure" {
						model.groups[300] = map[int]*censusTask{300: {"bad", false, 4}}
						model.statErr = map[int]error{300: syscall.EIO}
					}
				}
				return initial()
			}
			model.onFDs = func(id, _ int) {
				if id == 200 && (lists == 2 || lists == 5) {
					model.groups[id][id].zombie = true
				}
			}
			var shared *holderBudget
			c, out := retryHolderIdentities(p.now, lim, func() {
				if mode != "clean" {
					delete(model.groups, 200)
				}
				if mode == "missing holder" {
					delete(model.groups, 110)
				}
				if mode == "new descriptor" {
					model.tables[2] = map[int]string{6: s1}
				}
				if mode == "partial second" {
					model.fdErr = map[int]error{110: syscall.EACCES}
				}
			}, func(b *holderBudget) (HolderCensus, holderIdentities) {
				attempts++
				if attempts == 1 {
					shared = b
				} else if b != shared || b.tasks < 3 || b.fds < 3 {
					t.Fatal("scan budget reset")
				}
				x := p.censusBudget(w, lim, b)
				inspect := func(pid int) (Process, error) {
					calls++
					v := f.processes[pid]
					if mode == "initial inspection" && attempts == 1 || mode == "second inspection" && attempts == 2 {
						return Process{}, errors.New("unavailable")
					}
					if mode == "new generation" && attempts == 2 {
						v.BootID = "changed"
					}
					return v, nil
				}
				h := inspectHolderIdentitiesWith(x, inspect, f.read, f.fd, x.RecheckDetail)
				switch mode {
				case "tasks":
					b.tasks = lim.Tasks
				case "fds":
					b.fds = lim.FDs
				case "time":
					model.now = b.deadline.Add(time.Nanosecond)
				}
				return x, h
			})
			want := 2
			if slices.Contains([]string{"known group", "first hard failure", "linked", "late holder", "other hard failure", "initial inspection", "time", "tasks", "fds"}, mode) {
				want = 1
			}
			if attempts != want {
				t.Fatalf("attempts=%d want=%d issues=%v", attempts, want, out.Issues)
			}
			success := mode == "clean" || mode == "gone"
			if out.Complete != success || reviewObservation(c, out, w) != success {
				t.Fatalf("unexpected eligibility %+v", out)
			}
			if success && (len(out.Owners[s1]) != 2 || calls != 4 || lists != 6) {
				t.Fatalf("incomplete second observation %+v calls=%d lists=%d", out, calls, lists)
			}
		})
	}
}
