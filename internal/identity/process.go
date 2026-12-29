// Package identity provides conservative, host-side observations, not security attestations.
package identity

import (
	"crypto/sha256"
	"encoding/hex"
	diagnostics "flowgate/internal/serveprofile"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

type Application struct {
	AppImage           *AppImageIdentity `json:"appimage,omitempty"`
	bestEffortElectron bool              // resolver-issued; never restored from client or stored JSON

	DisplayName       string `json:"display_name,omitempty"`
	DisplayExecutable string `json:"display_executable,omitempty"`
	ExecutableStatus  string `json:"executable_status,omitempty"`
	Key               string `json:"key"`
	Name              string `json:"name"`
	Kind              string `json:"kind"`
	Executable        string `json:"executable"`
	// HostExecutable is set only for a process in another mount namespace whose
	// namespace-local Executable is not the same file on the host: the
	// host-visible backing path proven by device+inode. The key derives from it
	// so every sandbox instance of that file shares one application identity.
	HostExecutable string   `json:"host_executable,omitempty"`
	Revision       string   `json:"revision"`
	Runtime        string   `json:"runtime,omitempty"`
	Prefix         string   `json:"prefix,omitempty"`
	SteamAppID     string   `json:"steam_app_id,omitempty"`
	Evidence       []string `json:"evidence"`
	// Hosted describes shared-runtime matching. Only the private resolver receipt
	// enables best-effort rules; serialized or legacy verified labels do not.
	Hosted *Hosted `json:"hosted,omitempty"`
}
type Process struct {
	activityName string // Proc comm, for Activity presentation only.
	// HolderWitness pins a newly supported worker/private-table owner set.
	// It is snapshot evidence, never an application or process permission key.
	HolderWitness      string      `json:"holder_witness,omitempty"`
	BootID             string      `json:"boot_id,omitempty"`
	PIDNS              string      `json:"pidns,omitempty"`
	ThreadGroup        int         `json:"thread_group_pid,omitempty"`
	ExecutableRevision string      `json:"executable_revision"`
	PID                int         `json:"pid"`
	Start              string      `json:"start_ticks"`
	UID                uint32      `json:"uid"`
	NetNS              string      `json:"netns"`
	MountNS            string      `json:"mountns"`
	Parent             int         `json:"parent_pid"`
	Executable         string      `json:"executable"`
	Cgroup             string      `json:"cgroup,omitempty"`
	Application        Application `json:"application"`
	// Launch provenance captured at observation time (display only).
	Provenance *Provenance `json:"provenance,omitempty"`
}

func readBound(path string, n int64) []byte {
	b, _ := readBoundWithError(path, n)
	return b
}
func readBoundWithError(path string, n int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, n))
}

// Short proc links fit on the stack. A full buffer is never identity
// evidence: use the expanding reader, including for an exact fit.
func link(path string) string {
	var buf [256]byte
	for {
		n, err := syscall.Readlink(path, buf[:])
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return ""
		}
		if n < len(buf) {
			return string(buf[:n])
		}
		s, _ := os.Readlink(path)
		return s
	}
}

func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func stamp(path string) string {
	st, e := os.Stat(path)
	if e != nil {
		return ""
	}
	return statStamp(st)
}
func processStat(base string) (string, int, error) {
	record, err := readProcStat(base + "/stat")
	return record.start, record.parent, err
}

func parseProcessStat(s string) (string, int, error) {
	record, err := parseProcStat([]byte(s))
	return record.start, record.parent, err
}

func Inspect(pid int) (Process, error) {
	defer diagnostics.Begin(diagnostics.FullInspect).End()
	base := fmt.Sprintf("/proc/%d", pid)
	start, parent, e := processStat(base)
	if e != nil {
		return Process{}, e
	}
	p := Process{BootID: BootID(), PIDNS: link(base + "/ns/pid"), ThreadGroup: threadGroup(base), PID: pid, Start: start, Parent: parent, NetNS: link(base + "/ns/net"), MountNS: link(base + "/ns/mnt"), Executable: link(base + "/exe")}
	if p.Executable == "" {
		return p, fmt.Errorf("executable unreadable")
	}
	st, e := os.Stat(base)
	if e != nil {
		return p, e
	}
	p.UID = st.Sys().(*syscall.Stat_t).Uid
	exeInfo, _ := executableStat(base + "/exe")
	if exeInfo != nil {
		p.ExecutableRevision = statStamp(exeInfo)
	}
	p.Cgroup = strings.TrimSpace(string(readBound(base+"/cgroup", 4096)))
	a := Application{Kind: "native", Name: filepath.Base(p.Executable), Executable: p.Executable, Revision: p.ExecutableRevision, Evidence: []string{"proc exe; PID plus start time"}}
	if _, ok := exeInfo.(ownerExeInfo); ok {
		a.Evidence = append(a.Evidence, "owner-credential-fuse-read; mapped inode and process generation bookended")
	}
	// Loader names are conservative refusal hints, not permission evidence.
	// A directory containing "wine" says nothing about the executable in it.
	maps, wine, err := inspectProcessMaps(base+"/maps", p.Executable)
	if err != nil {
		return p, fmt.Errorf("process mappings unavailable: %w", err)
	}
	if wine {
		a.Kind = "wine-unresolved"
		a.Runtime = p.Executable
		a.Executable = ""
		a.Revision = ""
		a.Name = "Unresolved Wine process"
		raw := string(readBound(base+"/environ", 1<<20))
		prefix, steamAppID := wineEnvironmentIdentity(raw)
		prefixEvidence := "explicit prefix"
		if prefix == "" && len(raw) < 1<<20 && wineRuntimeHint(p.Executable, "") {
			prefix = verifiedDefaultWinePrefix(p, raw)
			prefixEvidence = "default prefix corroborated by the live Wine server"
		}
		a.SteamAppID = steamAppID
		a.Prefix = prefix
		// Only argv[0], corroborated by an executable mapping, identifies the image. Arguments may name another program.
		args := strings.Split(string(readBound(base+"/cmdline", 65536)), "\x00")
		candidates := map[string]string{}
		for line := range strings.SplitSeq(maps, "\n") {
			var scratch [8]string
			f := mappingFields(line, scratch[:0])
			if len(f) < 6 {
				continue
			}
			path := strings.Join(f[5:], " ")
			lower := strings.ToLower(path)
			if strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".exe.so") {
				candidates[path] = f[4]
			}
		}
		if len(args) > 0 {
			arg := strings.ReplaceAll(args[0], "\\", "/")
			if len(arg) > 2 && arg[1] == ':' && prefix != "" {
				drive := strings.ToLower(arg[:1]) + ":"
				arg = filepath.Join(prefix, "dosdevices", drive, arg[2:])
			}
			if !filepath.IsAbs(arg) {
				arg = filepath.Join(link(base+"/cwd"), arg)
			}
			arg, _ = filepath.EvalSymlinks(arg)
			for path, mappedInode := range candidates {
				resolved, _ := filepath.EvalSymlinks(path)
				if (resolved == arg || resolved == arg+".so") && prefix != "" {
					st, err := os.Stat(base + "/root" + resolved)
					if err != nil || fmt.Sprint(st.Sys().(*syscall.Stat_t).Ino) != mappedInode {
						continue
					}
					a.Kind = "wine"
					a.Executable = resolved
					a.Revision = stamp(base + "/root" + resolved)
					a.Name = filepath.Base(resolved)
					a.Evidence = []string{"Wine runtime mapping", "argv[0] corroborated by mapped Windows image", prefixEvidence}
				}
			}
			if a.Kind == "wine-unresolved" && prefix != "" && wineMemfdImage(base, arg, maps, start) {
				a.Kind = "wine"
				a.Executable = arg
				a.Revision = stamp(base + "/root" + arg)
				a.Name = filepath.Base(arg)
				a.Evidence = []string{"Wine anonymous PE image: mapped executable memfd and complete PE headers match argv[0] file", "source inode/revision unchanged since before process creation", prefixEvidence, "ordinary non-adversarial snapshot model"}
			}

		}
	}
	if a.Kind == "native" && a.Revision != "" {
		if host := sandboxKeyPath(pid, p.MountNS, a.Executable, exeInfo); host != "" {
			a.HostExecutable = host
			a.Evidence = append(a.Evidence, "sandbox executable; host backing path proven by device/inode")
			// Only deployment-backed hard links use content revisions. Ordinary
			// native and Wine identities retain their existing revision contract.
			dev, ino := devIno(exeInfo)
			if raw, _, _ := hostBackingPath(pid, p.MountNS, a.Executable, dev, ino); raw == host && isRuntimeDeploymentFile(host) {
				if rev := runtimeContentRevision(base + "/exe"); rev != "" {
					a.Revision = rev
					a.Evidence = append(a.Evidence, "runtime deployment backing inode; content revision independent of temporary hard links")
				}
			}
		}
	}
	if a.Kind == "native" && IsElectronRuntime(p.Executable) {
		// Command lines and bundle metadata do not prove which code executes.
		// Retain the actual executable and only attach an unverified display hint.
		a.Hosted = ResolveElectronApp(pid, start)
		if a.Hosted != nil && a.Hosted.matched {
			a.bestEffortElectron = true
			a.Kind, a.Runtime, a.Executable, a.Revision = "electron", p.Executable, a.Hosted.Bundle, a.Hosted.revision
			a.HostExecutable = ""
			a.Name = a.Hosted.ProductName
			if a.Name == "" {
				a.Name = a.Hosted.PackageName
			}
			a.Evidence = append(a.Evidence, "best-effort Electron application match; launch/package evidence is not verified code execution")
		}
	}
	// The inode link count distinguishes a replaced native image from a file
	// literally named with the kernel deletion suffix. Its revision stays exact.
	a.DisplayName, a.DisplayExecutable, a.ExecutableStatus = a.Name, a.Executable, "unavailable"
	if a.Kind == "electron" {
		a.ExecutableStatus = "linked"
	}
	if a.Kind == "native" {
		if st := exeInfo; st != nil {
			a.ExecutableStatus = "linked"
			if st.Sys().(*syscall.Stat_t).Nlink == 0 {
				a.ExecutableStatus = "deleted"
				a.DisplayExecutable = strings.TrimSuffix(a.Executable, " (deleted)")
				a.DisplayName = filepath.Base(a.DisplayExecutable)
			}
		}
	}
	if a.Kind == "native" && a.Revision != "" {
		if _, ownerFuse := exeInfo.(ownerExeInfo); ownerFuse {
			if bound, err := observeAppImage(pid, exeInfo); err == nil {
				a.AppImage = bound
				a.Evidence = append(a.Evidence, "AppImage: validated runtime, self-archive descriptor and FUSE task census; UID and inner executable remain separate")
			} else {
				a.Evidence = append(a.Evidence, "AppImage persistent identity unavailable: "+err.Error())
			}
		}
	}
	if a.Executable != "" && a.Revision != "" {
		a.Key = ApplicationKey(p.UID, a)
	}
	applyServiceDisplay(&a, p.Cgroup)
	p.Application = a
	end, _, e := processStat(base)
	if e != nil || end != start {
		return Process{}, fmt.Errorf("process changed during inspection")
	}
	return p, nil
}

func wineRuntimeHint(executable, maps string) bool {
	switch strings.ToLower(filepath.Base(strings.TrimSuffix(executable, " (deleted)"))) {
	case "wine", "wine64", "wine-preloader", "wine64-preloader", "wineserver":
		return true
	}
	return strings.Contains(maps, "/ntdll.so") || strings.Contains(maps, "/ntdll.dll")
}

func fingerprint(owners []Process, sockets []Socket) string {
	var f []string
	for _, p := range owners {
		f = append(f, fmt.Sprintf("%d:%s:%d:%s:%s:%s:%s:%s:%s", p.PID, p.Start, p.UID, p.BootID, p.PIDNS, p.NetNS, p.MountNS, p.Application.Key, p.Application.Revision+":"+p.ExecutableRevision))
		if p.HolderWitness != "" {
			f = append(f, "holder:"+p.HolderWitness)
		}
	}
	for _, s := range sockets {
		f = append(f, fmt.Sprintf("%s:%d:%s", s.NetNS, s.Inode, s.Cookie))
	}
	sort.Strings(f)
	return digest(strings.Join(f, "|"))
}
