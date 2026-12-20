package identity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProcSocketFilter(t *testing.T) {
	dir := t.TempDir()
	const wanted = "socket:[12345]"
	for name, target := range map[string]string{"0": "pipe:[12345]", "1": "socket:[123456]", "2": wanted, "3": wanted} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	walk := func(w map[string]bool) map[string]string {
		got := map[string]string{}
		count := 0
		err := readFDTable(dir, func(fd int, name string) (string, error) { return wantedSocketLink(fd, name, w) }, func(path, target string) bool {
			count++
			if target != "" {
				got[filepath.Base(path)] = target
			}
			return true
		})
		if err != nil || count != 4 {
			t.Fatalf("charged %d: %v", count, err)
		}
		return got
	}
	if got := walk(map[string]bool{wanted: true}); len(got) != 2 || got["2"] != wanted || got["3"] != wanted {
		t.Fatal(got)
	}
	for _, w := range []map[string]bool{nil, {"": true}} {
		if got := walk(w); len(got) != 3 || got["1"] != "socket:[123456]" {
			t.Fatal(got)
		}
	}
}
