package identity

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestWineEnvironmentSharedDerivation(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "prefix-a")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(dir, "broken")
	if err := os.Symlink(filepath.Join(dir, "missing"), broken); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, raw, want string }{
		{"last duplicate", "WINEPREFIX=/first\x00WINEPREFIX=/last\x00", "/last"},
		{"precedence", "STEAM_COMPAT_DATA_PATH=/data\x00WINEPREFIX=/explicit\x00", "/explicit"},
		{"empty last prefix", "WINEPREFIX=/first\x00WINEPREFIX=\x00STEAM_COMPAT_DATA_PATH=/data\x00", "/data/pfx"},
		{"symlink", "WINEPREFIX=" + alias + "\x00", real},
		{"broken symlink", "WINEPREFIX=" + broken + "\x00", broken},
		{"missing", "OTHER=value\x00", ""},
		{"bare variable ignored", "WINEPREFIX=/explicit\x00WINEPREFIX\x00", "/explicit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, id := wineEnvironmentIdentity(tc.raw + "SteamAppId=1\x00SteamAppId=2\x00")
			if got != tc.want || id != "2" {
				t.Fatalf("%q %q", got, id)
			}
		})
	}
}

func TestWinePrefixFilterKeepsUnknownAndChangedProcesses(t *testing.T) {
	for _, mode := range []string{"match", "other-prefix", "missing", "unreadable", "truncated", "start-change", "exe-change", "gone", "exe-unreadable"} {
		t.Run(mode, func(t *testing.T) {
			calls, links := 0, 0
			stat := func(string) (string, int, error) {
				calls++
				if mode == "gone" {
					return "", 0, errors.New("gone")
				}
				if mode == "start-change" && calls > 1 {
					return "2", 0, nil
				}
				return "1", 0, nil
			}
			link := func(string) string {
				links++
				if mode == "exe-unreadable" {
					return ""
				}
				if mode == "exe-change" && links > 1 {
					return "new"
				}
				return "runtime"
			}
			read := func(string) ([]byte, error) {
				if mode == "unreadable" {
					return nil, errors.New("denied")
				}
				if mode == "truncated" {
					return []byte(strings.Repeat("x", 1<<20)), nil
				}
				if mode == "missing" {
					return nil, nil
				}
				if mode == "match" {
					return []byte("WINEPREFIX=/prefix-a\x00"), nil
				}
				return []byte("WINEPREFIX=/prefix-b\x00"), nil
			}
			got := winePrefixCandidate(123, "/prefix-a", stat, link, read)
			want := mode != "other-prefix" && mode != "missing"
			if got != want {
				t.Fatalf("candidate=%v want=%v", got, want)
			}
		})
	}
}

func TestWinePrefixFilterDoesNotExcludeMatchingDeletedImageOrNativeCandidate(t *testing.T) {
	// The filter has no maps/name predicate: a same-prefix deleted image must
	// reach imageRevisionVisible's negative check, and native-looking candidates
	// must still reach Inspect. Distinct applications in one prefix are not merged.
	for _, exe := range []string{"runtime", "runtime (deleted)", "native"} {
		if !winePrefixCandidate(1, "/prefix-a", func(string) (string, int, error) { return "1", 0, nil }, func(string) string { return exe }, func(string) ([]byte, error) { return []byte("WINEPREFIX=/prefix-a\x00"), nil }) {
			t.Fatal(exe)
		}
	}
}

func TestWineAbsentPrefixFilterDoesNotResolvePaths(t *testing.T) {
	// A symlink-like or remote-looking value must go to the scoped path; only
	// absent/empty prefix variables can be excluded without filesystem work.
	for _, raw := range []string{"WINEPREFIX=/untrusted/path\x00", "WINEPREFIX=relative\x00", "STEAM_COMPAT_DATA_PATH=/untrusted/data\x00"} {
		if !wineEnvironmentCandidate(1, func(raw string) bool { p, _ := wineEnvironmentRaw(raw); return p != "" }, func(string) (string, int, error) { return "1", 0, nil }, func(string) string { return "exe" }, func(string) ([]byte, error) { return []byte(raw), nil }) {
			t.Fatal("nonempty prefix was excluded", raw)
		}
	}
	if wineEnvironmentCandidate(1, func(raw string) bool { p, _ := wineEnvironmentRaw(raw); return p != "" }, func(string) (string, int, error) { return "1", 0, nil }, func(string) string { return "exe" }, func(string) ([]byte, error) { return []byte("OTHER=value\x00"), nil }) {
		t.Fatal("stable absent prefix not excluded")
	}
}

func TestDefaultWinePrefixDiscoveryInputs(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"HOME=/home/user\x00", "/home/user/.wine"},
		{"HOME=/first\x00HOME=/second\x00", "/second/.wine"},
		{"HOME=relative\x00", ""}, {"", ""},
		{"HOME=/home/user\x00WINEPREFIX=\x00", ""},
		{"HOME=/home/user\x00WINEPREFIX=relative\x00", ""},
		{"HOME=/home/user\x00WINEPREFIX=/other\x00", ""},
		{"HOME=/home/user\x00STEAM_COMPAT_DATA_PATH=/steam\x00", ""},
	} {
		if got := defaultWinePath(tc.raw); got != tc.want {
			t.Errorf("defaultWinePath(%q) = %q; want %q", tc.raw, got, tc.want)
		}
	}
}

func TestWineLiteralPrefixRequiresIndependentInspection(t *testing.T) {
	// A native process may deliberately name this actual directory. The fast
	// positive only nominates it; its independently inspected app has no prefix.
	prefix := t.TempDir()
	child := exec.Command("cat")
	child.Env = []string{"WINEPREFIX=" + prefix}
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { input.Close(); child.Wait() }()
	p, err := Inspect(child.Process.Pid)
	if err != nil || p.Application.Prefix != "" {
		t.Fatal(p.Application, err)
	}
	for _, mount := range []bool{false, true} {
		if !wineScanCandidate(p.PID, &p, prefix, mount) {
			t.Fatal("literal prefix missed candidate")
		}
		if wineScanCandidate(p.PID, &p, prefix+"-other", mount) {
			t.Fatal("different explicit prefix nominated unexpectedly")
		}
		foreign := p
		foreign.UID++
		if wineScanCandidate(p.PID, &foreign, prefix, mount) {
			t.Fatal("literal nomination bypassed scope filter")
		}
	}
	if p.Application.Kind != "native" || p.Application.Prefix == prefix {
		t.Fatal("nomination became Wine identity", p)
	}
}

func TestWineNamedRuntimeNominatesWithoutMaps(t *testing.T) {
	if !enableWinePrefixProbe {
		t.Skip("requires wineprefixprobe")
	}
	for _, exe := range []string{"/test/wine64", "/test/wine-preloader (deleted)"} {
		if !wineProcessCandidate(1, func(string) (string, int, error) { return "1", 0, nil },
			func(string) string { return exe }, func(string, string) (string, bool, error) {
				t.Fatal("redundant classification maps read")
				return "", false, nil
			}) {
			t.Fatal("named runtime excluded")
		}
	}
}

func TestPinnedWinePrefixHintAfterExitAndUncertainEvidence(t *testing.T) {
	child := exec.Command("cat")
	child.Env = []string{"HOME=" + t.TempDir()}
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { input.Close(); child.Wait() }()
	dir, err := unix.Open(fmt.Sprintf("/proc/%d", child.Process.Pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dir)
	if possible, _ := pinnedWinePrefixHint(dir, "/expected"); possible {
		t.Fatal("stable unrelated native process nominated")
	}
	input.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	if possible, exact := pinnedWinePrefixHint(dir, "/expected"); !possible || exact {
		t.Fatal("reaped PID treated as a stable exclusion or confirmed prefix")
	}

	// Directory fixture also covers a bounded executable link and environment.
	files := t.TempDir()
	root, err := unix.Open(files, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	for _, c := range []struct {
		exe, raw        string
		possible, exact bool
	}{
		{"unrelated", "WINEPREFIX=/expected", true, true},
		{"unrelated", "WINEPREFIX=/different", true, false},
		{"unrelated", "HOME=/tmp", false, false},
		{"wine64", "HOME=/tmp", true, false},
		{strings.Repeat("x", 512), "", true, false},
		{"unrelated", strings.Repeat("x", 1<<20), true, false},
	} {
		exe := filepath.Join(files, "exe")
		if err := os.Symlink(c.exe, exe); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(files, "environ"), []byte(c.raw), 0600); err != nil {
			t.Fatal(err)
		}
		possible, exact := pinnedWinePrefixHint(root, "/expected")
		if possible != c.possible || exact != c.exact {
			t.Fatalf("lengths %d/%d hint=%v/%v", len(c.exe), len(c.raw), possible, exact)
		}
		if err := os.Remove(exe); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPinnedWinePrefixHintExecDuringEnvironmentRead(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	exe := filepath.Join(dir, "exe")
	if err := os.Symlink("/native-a", exe); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(dir, "environ")
	if err := unix.Mkfifo(env, 0600); err != nil {
		t.Fatal(err)
	}
	type hint struct{ possible, exact bool }
	done := make(chan hint, 1)
	go func() {
		possible, exact := pinnedWinePrefixHint(fd, "/expected")
		done <- hint{possible, exact}
	}()
	// Opening the writing end confirms the first exe read has finished.
	writer, err := os.OpenFile(env, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := os.Symlink("/native-b", exe+".new"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(exe+".new", exe); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.WriteString("HOME=/tmp"); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if result := <-done; !result.possible || result.exact {
		t.Fatalf("unstable executable excluded: %+v", result)
	}
}
