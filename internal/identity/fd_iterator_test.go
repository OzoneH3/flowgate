package identity

import (
	"errors"
	"flowgate/internal/fditer"
	"os"
	"slices"
	"testing"
	"time"
)

func TestUnavailableIteratorFallsBackWithoutPublishingRows(t *testing.T) {
	calls, visits := 0, 0
	p := holderProc{iterator: fditer.New(nil), now: time.Now, deadline: time.Now().Add(time.Second),
		fds: func(tgid, tid int, visit func(string, string) bool) error {
			calls++
			if tgid != 7 || tid != 9 {
				t.Fatal(tgid, tid)
			}
			visit("/proc/7/task/9/fd/3", "socket:[42]")
			return nil
		}}
	err := p.scanFDTable(7, 9, 1, nil, func(path, target string) bool {
		visits++
		if target != "socket:[42]" {
			t.Fatal(target)
		}
		return true
	})
	if err != nil || calls != 1 || visits != 1 {
		t.Fatalf("err=%v calls=%d visits=%d", err, calls, visits)
	}
}

func TestIteratorFallbackDoesNotExtendExpiredCensus(t *testing.T) {
	p := holderProc{iterator: fditer.New(nil), now: time.Now, deadline: time.Now().Add(-time.Second),
		fds: func(int, int, func(string, string) bool) error { t.Fatal("expired census retried"); return nil }}
	if err := p.scanFDTable(7, 9, 1, nil, func(string, string) bool { t.Fatal("published rows"); return true }); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

// A leader-only comparison does not imply any relationship between two
// workers with private tables, even if they happen to have identical FDs.
func TestLeaderPartitionProofAndRechecks(t *testing.T) {
	f := holderFixture()
	f.groups[10][13] = &censusTask{start: "1003", table: 3}
	f.groups[10][14] = &censusTask{start: "1004", table: 3}
	live := []int{10, 11, 12, 13, 14}
	makeGroup := func() *holderGroup {
		g := &holderGroup{start: "1000", tasks: map[int]holderTask{}, paths: map[string]string{
			"/proc/10/task/10/fd/3": s1,
			"/proc/10/task/13/fd/6": s2,
			"/proc/10/task/14/fd/6": s2,
		}}
		for _, tid := range live {
			g.tasks[tid] = holderTask{start: f.task(tid).start, rep: tid}
		}
		return g
	}
	p := f.proc()
	p.deadline = f.now.Add(time.Second)
	p.sharesLeader = func(tid int, deadline time.Time) (bool, error) {
		if deadline != p.deadline {
			t.Fatal("extended deadline")
		}
		return f.task(tid).table == f.task(10).table, nil
	}
	g := makeGroup()
	if got := p.partitionLeader(g, live); !slices.Equal(got, []int{10, 13, 14}) || g.proven || !g.leaderClass {
		t.Fatal(got, g)
	}
	holders := g.holders(10)
	if len(holders) != 3 {
		t.Fatalf("lost a private holder: %+v", holders)
	}
	for _, h := range holders {
		if h.Socket == s1 {
			if !h.Proven || holderMembers(h) != "10@1000,11@1001,12@1002" {
				t.Fatal(h)
			}
		} else if h.Proven || len(h.Members) != 1 || h.Members[0].TID < 13 {
			t.Fatal(h)
		}
	}
	if err := p.recheckGroup(10, g); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		tid, table int
	}{
		{"split", 11, 3}, {"join", 14, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			was := f.task(tc.tid).table
			f.task(tc.tid).table = tc.table
			defer func() { f.task(tc.tid).table = was }()
			if err := p.recheckGroup(10, g); err == nil || err.Error() != "table_changed" {
				t.Fatal(err)
			}
		})
	}
	f.task(11).start = "another generation"
	if err := p.recheckGroup(10, g); err == nil || err.Error() != "membership_changed" {
		t.Fatal(err)
	}
	f.task(11).start = "1001"
	compare := p.sharesLeader
	p.sharesLeader = func(tid int, d time.Time) (bool, error) {
		if tid == 14 {
			return true, os.ErrPermission
		}
		return compare(tid, d)
	}
	if err := p.recheckGroup(10, g); err == nil || err.Error() != "table_unreadable" {
		t.Fatal(err)
	}
	partial := makeGroup()
	if got := p.partitionLeader(partial, live); !slices.Equal(got, live) || partial.leaderClass || partial.tasks[11].rep != 11 {
		t.Fatalf("partial comparison merged members: %v %+v", got, partial)
	}
	p.sharesLeader = compare
	p.readlink = func(string) (string, error) { return "", os.ErrPermission }
	if err := p.recheckGroup(10, g); err == nil || err.Error() != "descriptor_unreadable" {
		t.Fatal(err)
	}
}

func TestLeaderPartitionDepartingWorker(t *testing.T) {
	for _, kind := range []string{"exit", "zombie", "denied", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			f := holderFixture()
			p := f.proc()
			g := &holderGroup{start: "1000", tasks: map[int]holderTask{}}
			live := []int{10, 11, 12}
			for _, tid := range live {
				g.tasks[tid] = holderTask{start: f.task(tid).start, rep: tid}
			}
			p.sharesLeader = func(tid int, _ time.Time) (bool, error) {
				if tid == 11 {
					return true, nil
				}
				switch kind {
				case "exit":
					delete(f.groups[10], tid)
				case "zombie":
					f.task(tid).zombie = true
				case "unknown":
					f.statErr[tid] = os.ErrPermission
				}
				return false, os.ErrPermission
			}
			got := p.partitionLeader(g, live)
			if g.leaderClass || g.tasks[11].rep != 11 {
				t.Fatal("partial sharing result escaped")
			}
			if kind == "exit" || kind == "zombie" {
				if got != nil {
					t.Fatal("walked obsolete tasks")
				}
			} else if !slices.Equal(got, live) {
				t.Fatal("unreadable task dropped")
			}
		})
	}
}

func TestIteratorSocketFilterPreservesBudgetAndMatches(t *testing.T) {
	rows := []fditer.Row{{FD: 1}, {FD: 2, Inode: 45}, {FD: 3, Inode: 46}, {FD: 4, Inode: 45}, {FD: 5, Inode: ^uint64(0)}}
	wanted := map[string]bool{"socket:[45]": true, "socket:[046]": true, "socket:[18446744073709551615]": true}
	var paths, targets []string
	visitIteratorRows(8, 9, rows, wanted, func(path, target string) bool {
		paths = append(paths, path)
		targets = append(targets, target)
		return true
	})
	if !slices.Equal(paths, []string{"", "/proc/8/task/9/fd/2", "", "/proc/8/task/9/fd/4", "/proc/8/task/9/fd/5"}) ||
		!slices.Equal(targets, []string{"", "socket:[45]", "", "socket:[45]", "socket:[18446744073709551615]"}) {
		t.Fatal(paths, targets)
	}
	n := 0
	visitIteratorRows(8, 9, rows, map[string]bool{}, func(path, target string) bool { n++; return n < 3 })
	if n != 3 {
		t.Fatalf("budget charged %d", n)
	}
	for _, filter := range []map[string]bool{nil, {"": true}} {
		if wantedIteratorSocket(filter, 46) != "socket:[46]" {
			t.Fatal("lost socket", filter)
		}
	}
	if n := testing.AllocsPerRun(100, func() { visitIteratorRows(8, 9, rows[2:3], wanted, func(path, target string) bool { return true }) }); n != 0 {
		t.Fatal("allocated for unrelated socket", n)
	}
}

func BenchmarkIteratorSocketTargets(b *testing.B) {
	rows := make([]fditer.Row, 4200)
	for i := range rows {
		rows[i].Inode = uint64(i + 1)
	}
	for _, name := range []string{"all", "one"} {
		b.Run(name, func(b *testing.B) {
			var wanted map[string]bool
			if name == "one" {
				wanted = map[string]bool{"socket:[4200]": true}
			}
			b.ReportAllocs()
			for b.Loop() {
				visitIteratorRows(8, 9, rows, wanted, func(path, target string) bool { return true })
			}
		})
	}
}
