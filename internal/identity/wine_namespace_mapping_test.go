package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestObserverMappingRequiresMappedInodeAndSameFile(t *testing.T) {
	dir := t.TempDir()
	makeFile := func(name string) os.FileInfo {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	helper := makeFile("helper")
	other := makeFile("other")
	inode := strconv.FormatUint(helper.Sys().(*syscall.Stat_t).Ino, 10)
	cases := []struct {
		name, rowInode, path string
		file                 os.FileInfo
		want                 bool
		stats                int
	}{
		{"namespace alias", inode, "/alias", helper, true, 1},
		{"other backing file", inode, "/alias", other, false, 1},
		{"unavailable backing file", inode, "/alias", nil, false, 1},
		{"unrelated row with inode in pathname", "0", "/" + inode, helper, false, 0},
		{"deleted", inode, "/alias (deleted)", helper, false, 0},
		{"relative", inode, "alias", helper, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			maps := fmt.Sprintf("1000-2000 r-xp 0 00:01 %s %s\n", tc.rowInode, tc.path)
			calls := 0
			got := observerMappingMatches("/proc/42", maps, helper, func(path string) (os.FileInfo, error) {
				calls++
				if path != "/proc/42/root"+tc.path {
					t.Fatalf("opened %q", path)
				}
				if tc.file == nil {
					return nil, os.ErrNotExist
				}
				return tc.file, nil
			})
			if got != tc.want || calls != tc.stats {
				t.Fatalf("match=%t stats=%d, want %t/%d", got, calls, tc.want, tc.stats)
			}
		})
	}
}
