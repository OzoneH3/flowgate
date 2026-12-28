package identity

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestHolderCredentialsReadWholeStatus(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte("72 (worker) S 31 "+strings.Repeat("0 ", 17)+"1234 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const header = "Tgid:\t72\nUid:\t1\t2\t3\t4\nGid:\t5\t6\t7\t8\n"
	const rest = "Groups:\t9 10\n"
	observe := func() (holderTaskFacts, error) {
		return holderCredentials(dir, 72, holderTaskFacts{Start: "1234"})
	}
	for _, size := range []int{4095, 4096, 4097, 65536, 65537, 120} {
		write(header + strings.Repeat(" ", size-len(header+rest)) + rest)
		f, err := observe()
		if size > 65536 {
			if err == nil {
				t.Fatal("accepted oversized status")
			}
		} else if err != nil || f.Credentials != "1:2:3:4/5:6:7:8/groups:9:10" || f.UID != 2 || f.Group != 72 {
			t.Fatalf("status length %d: %+v %v", size, f, err)
		}
	}
	for _, tail := range []string{"", "Groups:\t99 -1\n", rest + "State:\tZ\n", rest + "Gid:\t1 2 3\n", rest + "Tgid:\t73\n"} {
		write(header + strings.Repeat("ignored\n", 800) + tail)
		if _, err := observe(); err == nil {
			t.Fatalf("accepted tail %q", tail)
		}
	}
	write(header + rest)
	if _, err := holderCredentials(dir, 72, holderTaskFacts{Start: "1235"}); err == nil {
		t.Fatal("accepted changed generation")
	}
	if err := os.Remove(filepath.Join(dir, "status")); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(); err == nil {
		t.Fatal("accepted missing status")
	}
}

func BenchmarkHolderCredentials(b *testing.B) {
	pid := os.Getpid()
	base := "/proc/" + strconv.Itoa(pid)
	s, _, err := processStat(base)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := holderCredentials(base, pid, holderTaskFacts{Start: s}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestHolderCredentialsLongAndDuplicateFields(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte("72 (worker) S 31 "+strings.Repeat("0 ", 17)+"1234 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ line, groups string }{
		{"Groups:", "groups:"},
		{"Groups: 11 22 33 44 55 66 77", "groups:11:22:33:44:55:66:77"},
		{"Groups: 1 2 3 4 5 6 7 4294967296", ""},
	} {
		record := "Tgid: 72\nUid: 5 6 7 8\nUid:\u200300 02 3 4\nGid: 5 6 7 8\n" + test.line + "\n"
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(record), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := holderCredentials(dir, 72, holderTaskFacts{Start: "1234"})
		if test.groups == "" {
			if err == nil {
				t.Fatal("invalid trailing group")
			}
			continue
		}
		if err != nil || f.UID != 2 || f.Credentials != "00:02:3:4/5:6:7:8/"+test.groups {
			t.Fatal(f, err)
		}
	}
}
