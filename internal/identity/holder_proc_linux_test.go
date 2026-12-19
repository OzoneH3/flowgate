package identity

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHolderStatExactFields(t *testing.T) {
	const generation = "18446744073709551615"
	fields := strings.Repeat(" 7", 18)
	for _, state := range []string{"R", "Z", "S"} {
		record := "157 (a ) Z 5\n)b) " + state + fields + " " + generation + " 123 567\n"
		start, zombie, err := parseHolderStat([]byte(record))
		if err != nil || start != generation || zombie != (state == "Z") {
			t.Fatalf("state=%s start=%q zombie=%v error=%v", state, start, zombie, err)
		}
	}
	for _, raw := range []string{"", "no closing parenthesis", "1 (short) R" + fields, "1 (bad) RR" + fields + " 123", "1 (cut) Z" + fields + " 123", "1 (bad) Z" + fields + " -1 0", "1 (bad) Z" + fields + " 18446744073709551616 0"} {
		if start, _, err := parseHolderStat([]byte(raw)); err == nil || start != "" {
			t.Fatalf("accepted malformed %q", raw)
		}
	}
}

func TestHolderLiveStat(t *testing.T) {
	pid := os.Getpid()
	want, _, err := processStat("/proc/" + strconv.Itoa(pid))
	if err != nil {
		t.Fatal(err)
	}
	start, zombie, err := readHolderStat(pid, pid)
	if err != nil || start != want || zombie {
		t.Fatalf("start=%q want=%q zombie=%v err=%v", start, want, zombie, err)
	}
	if _, _, err := readHolderStat(pid, -1); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing member: %v", err)
	}
}

func TestHolderDescriptorWalk(t *testing.T) {
	dir := t.TempDir()
	// More than one directory read. Only complete socket links supply evidence.
	for i := range 400 {
		target := "pipe:[6123]"
		switch i {
		case 5, 315:
			target = "socket:[12345]"
		case 119:
			target = "socket:[" + strings.Repeat("1", 127) + "]"
		}
		if err := os.Symlink(target, filepath.Join(dir, strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	visited := 0
	matched := map[string]string{}
	err := readFDTable(dir, holderSocketLink, func(path, target string) bool {
		visited++
		if target != "" {
			matched[filepath.Base(path)] = target
		} else if path != "" {
			t.Fatalf("non-socket path %q", path)
		}
		return true
	})
	if err != nil || visited != 400 || len(matched) != 2 || matched["5"] != "socket:[12345]" || matched["315"] != "socket:[12345]" {
		t.Fatalf("visited=%d matched=%v error=%v", visited, matched, err)
	}
	if err := walkHolderDir(dir, func(int, string) (bool, error) { return false, syscall.EIO }); !errors.Is(err, syscall.EIO) {
		t.Fatalf("reader failure hidden: %v", err)
	}
}

func TestHolderLeaderGenerationAtEachBoundary(t *testing.T) {
	for _, stage := range []string{"enumeration", "descriptor scan", "membership recheck"} {
		t.Run(stage, func(t *testing.T) {
			f := holderFixture()
			p := f.proc()
			originalTasks := p.tasks
			lists := 0
			p.tasks = func(pid, max int) ([]int, error) {
				ids, err := originalTasks(pid, max)
				lists++
				if (stage == "enumeration" && lists == 1) || (stage == "membership recheck" && lists == 2) {
					f.groups[10][10].start = "replacement"
				}
				return ids, err
			}
			if stage == "descriptor scan" {
				f.onFDs = func(gid, tid int) { f.groups[10][10].start = "replacement" }
			}
			total, fds := 0, 0
			_, code := p.scanStableGroup(10, censusWanted, defaultHolderLimits, &total, &fds)
			if code != "group_changed" && code != "membership_changed" {
				t.Fatalf("replacement accepted at %s: %q", stage, code)
			}
		})
	}
}

func BenchmarkHolderLeaderStat(b *testing.B) {
	pid := os.Getpid()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, _, err := procHolders().stat(pid, pid); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHolderDescriptorScan(b *testing.B) {
	pid := os.Getpid()
	table := procHolders()
	visit := func(string, string) bool { return true }
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := table.fds(pid, pid, visit); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHolderStableGroup(b *testing.B) {
	pid := os.Getpid()
	p := procHolders()
	wanted := map[string]bool{"socket:[0]": true}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		total, fds := 0, 0
		if _, code := p.scanStableGroup(pid, wanted, defaultHolderLimits, &total, &fds); code != "" {
			b.Fatal("scan failed", code)
		}
	}
}

func TestHolderLeaderFileResamplesLiveTask(t *testing.T) {
	child := exec.Command("/bin/cat")
	in, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		if child.ProcessState == nil {
			child.Wait()
		}
	}()
	pid := child.Process.Pid
	p := procHolders()
	if fd, err := p.bindLeader(os.Getpid()); err != nil || fd >= 0 {
		t.Fatal("observer changed its own descriptor table", fd, err)
	}
	first, zombie, err := p.stat(pid, pid)
	if err != nil || zombie {
		t.Fatal(first, zombie, err)
	}
	// Simulate a current path that can still resolve the original tick.
	// It must never mask disappearance of the bound task.
	reads := 0
	p.stat = func(gid, tid int) (string, bool, error) { reads++; return first, false, nil }
	fd, err := p.bindLeader(pid)
	if err != nil || fd < 0 {
		t.Fatal(fd, err)
	}
	defer unix.Close(fd)
	if s, z, err := p.stat(pid, pid); err != nil || s != first || z {
		t.Fatal("live", s, z, err)
	}
	if err = in.Close(); err != nil {
		t.Fatal(err)
	}
	var status unix.Siginfo
	for {
		err = unix.Waitid(unix.P_PID, pid, &status, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if s, z, err := p.stat(pid, pid); err != nil || s != first || !z || reads != 0 {
		t.Fatal("zombie", s, z, err, reads)
	}
	if err = child.Wait(); err != nil {
		t.Fatal(err)
	}
	if s, _, err := p.stat(pid, pid); err == nil || holderGone(err) || s != "" || reads != 1 {
		t.Fatal("same-tick replacement accepted", s, err, reads)
	}
}

func TestHolderLeaderFileScope(t *testing.T) {
	f := holderFixture()
	p := f.proc()
	path := filepath.Join(t.TempDir(), "stat")
	write := func(tick string) {
		if err := os.WriteFile(path, []byte("10 (leader) R"+strings.Repeat(" 7", 18)+" "+tick+" 0\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("1000")
	opens := 0
	p.openLeader = func(pid int) (int, error) {
		if pid != 10 {
			t.Fatal("unexpected leader", pid)
		}
		opens++
		return openHolderFile(path, 0)
	}
	var tasks, fds int
	g, code := p.scanStableGroup(10, censusWanted, defaultHolderLimits, &tasks, &fds)
	if code != "" || g == nil || len(g.tasks) != 3 || opens != 1 {
		t.Fatal(code, opens)
	}
	write("2000")
	if err := p.sameTopology(10, g); err == nil || err.Error() != "group_changed" || opens != 2 {
		t.Fatal("stale topology", err, opens)
	}
	write("1000")
	f.onFDs = func(_, _ int) { write("3000") }
	if _, code := p.scanStableGroup(10, censusWanted, defaultHolderLimits, &tasks, &fds); code != "group_changed" || opens != 3 {
		t.Fatal("stale FD walk", code, opens)
	}
	p.openLeader = func(int) (int, error) { return -1, unix.EACCES }
	if _, code := p.scanStableGroup(10, censusWanted, defaultHolderLimits, &tasks, &fds); code != "group_unreadable" {
		t.Fatal(code)
	}
	if err := p.sameTopology(10, g); err == nil || err.Error() != "group_unreadable" {
		t.Fatal(err)
	}
}

func TestHolderGroupsNumericOrderAndErrors(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"2", "11", "10", "self", "3a", "18446744073709551616"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := holderGroups(dir)
	if err != nil || !slices.Equal(groups, []int{10, 11, 2}) {
		t.Fatal(groups, err)
	}
	if got, err := holderGroups(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) || got != nil {
		t.Fatalf("unreadable list: %v, %v", got, err)
	}
}

func TestHolderStatDelimiterAndFieldBoundaries(t *testing.T) {
	fields := strings.Repeat(" 7", 18)
	head := "13 ( ) R 1 ) ))) \n) Z"
	for _, tail := range []string{" 4 5\n", " 4 5)", " 4 5))\n"} {
		s, z, err := parseHolderStat([]byte(head + fields + " 42" + tail))
		if err != nil || !z || s != "42" {
			t.Fatalf("delimiter: %q, zombie=%t, err=%v", s, z, err)
		}
	}
	for i := range 19 {
		prefix := head + fields[:i*2]
		for _, data := range []string{prefix, prefix + " ", prefix + " " + fields[i*2:] + " 42 4\n"} {
			if s, z, err := parseHolderStat([]byte(data)); err == nil || z || s != "" {
				t.Fatalf("accepted malformed field %d in %q", i, data)
			}
		}
	}
}

func BenchmarkHolderParseGeneration(b *testing.B) {
	raw, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := parseHolderStat(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func TestHolderDirectoryBatches(t *testing.T) {
	dir := t.TempDir()
	var want []string
	for i := 1; i <= 513; i++ {
		name := strconv.Itoa(i)
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
		want = append(want, name)
	}
	slices.Sort(want)
	got, err := holderGroups(dir)
	if err != nil || len(got) != len(want) {
		t.Fatalf("groups: %d %v", len(got), err)
	}
	for i, v := range got {
		if strconv.Itoa(v) != want[i] {
			t.Fatalf("out of order or lost entry at %d: %d, want %s", i, v, want[i])
		}
	}
	for _, at := range []int{31, 32, 33, 64, 129, 513} {
		for _, failure := range []error{nil, syscall.EACCES} {
			n := 0
			err = walkHolderDir(dir, func(_ int, _ string) (bool, error) {
				n++
				if n == at {
					return false, failure
				}
				return true, nil
			})
			if n != at || err != failure {
				t.Fatalf("stop %d: %d visits, error %v, want %v", at, n, err, failure)
			}
		}
	}
}
