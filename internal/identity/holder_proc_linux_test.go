package identity

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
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
