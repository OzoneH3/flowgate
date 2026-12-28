package identity

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func legacyStat(data []byte) (procStatRecord, error) {
	s := string(data)
	end := strings.LastIndex(s, ") ")
	if end < 0 {
		return procStatRecord{}, errors.New("missing command")
	}
	fields := strings.Fields(s[end+2:])
	if len(fields) < 20 {
		return procStatRecord{}, errors.New("missing start time")
	}
	parent, _ := strconv.Atoi(fields[1])
	return procStatRecord{start: fields[19], parent: parent, zombie: fields[0] == "Z"}, nil
}

func TestProcStatMatchesLegacyFields(t *testing.T) {
	live, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{
		string(live), "", "42 (missing delimiter)", "42 (short) R 1 2",
		"42 (x ) \ny)) Z 7 " + strings.Repeat("0 ", 17) + "123456 0\n",
		"42 (x) R\tbad\u2003" + strings.Repeat("0 ", 17) + "42\n",
		"42 (" + strings.Repeat("large ) comm \n", 800) + ") S 1 " + strings.Repeat("0 ", 17) + "77",
	} {
		got, gotErr := parseProcStat([]byte(data))
		want, wantErr := legacyStat([]byte(data))
		if (gotErr != nil) != (wantErr != nil) || got != want {
			t.Fatalf("length %d: %+v %v, want %+v %v", len(data), got, gotErr, want, wantErr)
		}
	}
}

func TestProcStatFreshReadBoundAndExit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stat")
	for _, size := range []int{4096, 223, 8192, 8193, 250} {
		start := strconv.Itoa(size)
		row := "42 (x ) \ny) S 31 " + strings.Repeat("0 ", 17) + start + " "
		row += strings.Repeat("0", size-len(row))
		// Replace the inode between reads, including a shorter generation.
		replacement := path + ".new"
		if err := os.WriteFile(replacement, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, path); err != nil {
			t.Fatal(err)
		}
		got, err := readProcStat(path)
		if size > 8192 {
			if err == nil {
				t.Fatal("over-bound process record returned authority")
			}
		} else if err != nil || got.start != start || got.parent != 31 || got.zombie {
			t.Fatal(got, err)
		}

	}
	if _, err := readProcStat(dir); err == nil {
		t.Fatal("read error treated as a snapshot")
	}
	child := exec.Command("cat")
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid
	live := fmt.Sprintf("/proc/%d/task/%d/stat", pid, pid)
	first, err := readProcStat(live)
	input.Close()
	waitErr := child.Wait()
	if err != nil || first.start == "" || waitErr != nil {
		t.Fatal(first, err, waitErr)
	}
	after, err := readProcStat(live)
	if err == nil && after.start == first.start {
		t.Fatal("reaped process donated its old generation")
	}
}

func BenchmarkFreshProcessStat(b *testing.B) {
	for _, mode := range []string{"RC24", "candidate"} {
		b.Run(mode, func(b *testing.B) {
			pid := os.Getpid()
			path := fmt.Sprintf("/proc/%d/task/%d/stat", pid, pid)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var record procStatRecord
				var err error
				if mode == "RC24" {
					var raw []byte
					raw, err = os.ReadFile(path)
					if err == nil {
						record, err = legacyStat(raw)
					}
				} else {
					record, err = readProcStat(path)
				}
				if err != nil || record.start == "" {
					b.Fatal(record, err)
				}
			}
		})
	}
}

func TestProcStatFieldBoundaries(t *testing.T) {
	for _, sep := range []string{" ", "  ", "\t", "\u00a0", "\u3000\n", "\u2007 \v", "\r\f"} {
		for _, suffix := range []string{"", " " + strings.Repeat("x", 1300), "\xff"} {
			s := "9 (name ) with\n) " + sep + "Z" + sep + "31" + strings.Repeat(sep+"0", 17) + sep + "9876" + suffix
			for i := range len(s) + 1 {
				if i > 100 && i < len(s)-2 {
					continue
				}
				got, err := parseProcStat([]byte(s[:i]))
				want, oldErr := legacyStat([]byte(s[:i]))
				if got != want || (err != nil) != (oldErr != nil) {
					t.Fatalf("prefix %d, separator %q: %+v %v, want %+v %v", i, sep, got, err, want, oldErr)
				}
			}
		}
	}
}

func FuzzProcCommandEnd(f *testing.F) {
	for _, s := range []string{"", ") ", "x (a) b) Z )x)", "\xff)\u2003) \n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got := procCommandEnd([]byte(s)); got != strings.LastIndex(s, ") ") {
			t.Fatalf("offset %d", got)
		}
	})
}
