package identity

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// wineEnvironmentRaw is shared with Inspect: last duplicate wins and
// WINEPREFIX takes precedence. It performs no filesystem operations.
func wineEnvironmentRaw(raw string) (prefix, steamAppID string) {
	var compat string
	for v := range strings.SplitSeq(raw, "\x00") {
		k, val, ok := strings.Cut(v, "=")
		if !ok {
			continue
		}
		switch k {
		case "WINEPREFIX":
			prefix = val
		case "STEAM_COMPAT_DATA_PATH":
			compat = val
		case "SteamAppId":
			steamAppID = val
		}
	}
	if prefix == "" && compat != "" {
		prefix = filepath.Join(compat, "pfx")
	}
	return prefix, steamAppID
}

func wineEnvironmentIdentity(raw string) (prefix, steamAppID string) {
	prefix, steamAppID = wineEnvironmentRaw(raw)
	if !filepath.IsAbs(prefix) {
		return "", steamAppID
	}
	if canonical, err := filepath.EvalSymlinks(prefix); err == nil {
		prefix = canonical
	}
	return prefix, steamAppID
}

// This fresh negative filter never identifies an application. Unknown reads or
// exec/generation changes reach full Inspect. Environment and symlink changes
// without exec retain the existing non-atomic /proc snapshot window.
func readWineEnvironment(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, (1<<20)+1))
}

func mayShareWinePrefix(pid int, prefix string) bool {
	return winePrefixCandidate(pid, prefix, processStat, link, readWineEnvironment)
}

// Before checking UID and namespaces, keep explicit prefix candidates and
// Wine loaders that could be using the default. Do not resolve their paths here.
func mayHaveWinePrefix(pid int, prefix string) bool {
	if prefix == "" || prefix == "." {
		return true
	}
	return wineEnvironmentCandidate(pid, func(raw string) bool {
		p, _ := wineEnvironmentRaw(raw)
		return p != "" || (defaultWinePath(raw) != "" && wineRuntimeHint(link(fmt.Sprintf("/proc/%d/exe", pid)), ""))
	}, processStat, link, readWineEnvironment)
}

// A literal prefix match can only nominate a process for full inspection. It
// skips a second negative prefilter. Inspect still reads and canonicalizes the
// current environment independently before any helper/image evidence counts.
func wineScanCandidate(pid int, broker *Process, prefix string, mount bool) bool {
	if !enableWinePrefixProbe {
		return mayHaveWinePrefix(pid, prefix) && mayShareWineScope(pid, broker, mount) && mayShareWinePrefix(pid, prefix)
	}
	possible, exact := true, false
	if prefix != "" && prefix != "." {
		fd, err := unix.Open("/proc/"+strconv.Itoa(pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err == nil {
			possible, exact = pinnedWinePrefixHint(fd, prefix)
			unix.Close(fd)
		}
	}
	return possible && mayShareWineScope(pid, broker, mount) && (exact || mayShareWinePrefix(pid, prefix))
}

// A proc PID directory descriptor cannot retarget to a different process when
// its numeric PID is reused. Bookend the environment with the executable link
// on that same directory to detect an exec. Any missing read nominates the PID
// for the existing scope/prefix checks; no fd or evidence outlives this call.
func pinnedWinePrefixHint(dir int, prefix string) (possible, exact bool) {
	var before, after [512]byte
	n, err := unix.Readlinkat(dir, "exe", before[:])
	if err != nil || n <= 0 || n >= len(before) {
		return true, false
	}
	fd, err := unix.Openat(dir, "environ", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return true, false
	}
	f := os.NewFile(uintptr(fd), "environ")
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	f.Close()
	if err != nil || len(raw) >= 1<<20 {
		return true, false
	}
	env := string(raw)
	p, _ := wineEnvironmentRaw(env)
	if p != "" || (wineRuntimeHint(string(before[:n]), "") && defaultWinePath(env) != "") {
		return true, p == prefix
	}
	end, err := unix.Readlinkat(dir, "exe", after[:])
	return err != nil || end != n || !bytes.Equal(before[:n], after[:end]), false
}

func winePrefixCandidate(pid int, prefix string, stat func(string) (string, int, error), readLink func(string) string, read func(string) ([]byte, error)) bool {
	if prefix == "" {
		return true
	}
	return wineEnvironmentCandidate(pid, func(raw string) bool {
		observed, _ := wineEnvironmentIdentity(raw)
		if observed == "" {
			if candidate := defaultWinePath(raw); candidate != "" {
				observed, _ = filepath.EvalSymlinks(candidate)
			}
		}
		return observed == prefix
	}, stat, readLink, read)
}

func wineEnvironmentCandidate(pid int, matches func(string) bool, stat func(string) (string, int, error), readLink func(string) string, read func(string) ([]byte, error)) bool {
	base := fmt.Sprintf("/proc/%d", pid)
	start, _, err := stat(base)
	if err != nil {
		return true
	}
	exe := readLink(base + "/exe")
	if exe == "" {
		return true
	}
	raw, err := read(base + "/environ")
	if err != nil || len(raw) >= 1<<20 {
		return true
	}
	if matches(string(raw)) {
		return true
	}
	end, _, err := stat(base)
	return err != nil || start != end || exe != readLink(base+"/exe")
}
