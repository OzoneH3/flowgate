package identity

import (
	"bytes"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Instance is server-issued immutable native identity. Session prevents replay
// after daemon restart; a pidfd additionally pins the actual process lifetime.
type Instance struct {
	ID         string `json:"instance_id"`
	Session    string `json:"session"`
	BootID     string `json:"boot_id"`
	PID        int    `json:"pid"`
	Start      string `json:"start_ticks"`
	UID        uint32 `json:"uid"`
	NetNS      string `json:"netns"`
	MountNS    string `json:"mountns"`
	PIDNS      string `json:"pidns"`
	Executable string `json:"executable"`
	Revision   string `json:"revision"`
	// ExecutableRevision: the running file's stamp when it differs from the
	// application revision (a verified Electron app: runtime file vs bundle).
	// Empty for native processes, whose Revision is the running file's stamp.
	ExecutableRevision string `json:"executable_revision,omitempty"`
}

// fileRevision is the stamp the live /proc/PID/exe must have.
func (i Instance) fileRevision() string {
	if i.ExecutableRevision != "" {
		return i.ExecutableRevision
	}
	return i.Revision
}

func (i Instance) IsZero() bool { return i == Instance{} }

var bootOnce sync.Once
var bootID string

func BootID() string {
	bootOnce.Do(func() { bootID = strings.TrimSpace(string(readBound("/proc/sys/kernel/random/boot_id", 128))) })
	return bootID
}
func threadGroup(base string) int {
	for line := range bytes.SplitSeq(readBound(base+"/status", 8192), []byte("\n")) {
		if bytes.HasPrefix(line, []byte("Tgid:")) {
			v, _ := strconv.Atoi(strings.TrimSpace(string(line[len("Tgid:"):])))
			return v
		}
	}
	return 0
}
func BindInstance(session string, p Process) (Instance, error) {
	if session == "" || p.PID <= 0 || p.ThreadGroup != p.PID || p.BootID == "" || p.Start == "" || p.PIDNS == "" || p.NetNS == "" || p.MountNS == "" || !instanceIdentity(p) {
		return Instance{}, fmt.Errorf("live native thread-group leader with boot/namespace/executable identity required")
	}
	i := Instance{Session: session, BootID: p.BootID, PID: p.PID, Start: p.Start, UID: p.UID, NetNS: p.NetNS, MountNS: p.MountNS, PIDNS: p.PIDNS, Executable: p.Executable, Revision: p.ExecutableRevision}
	if p.Application.Kind == "electron" || contentRevision(p.Application) {
		i.Revision, i.ExecutableRevision = p.Application.Revision, p.ExecutableRevision
	}
	return i, nil
}
func (i Instance) Matches(p Process) bool {
	return i.PID == p.PID && i.Start == p.Start && i.UID == p.UID && i.BootID == p.BootID && i.NetNS == p.NetNS && i.MountNS == p.MountNS && i.PIDNS == p.PIDNS && i.Executable == p.Executable && i.fileRevision() == p.ExecutableRevision && i.Revision == p.Application.Revision && instanceIdentity(p) && p.ThreadGroup == i.PID
}

// instanceIdentity excludes merged/private holder evidence, even if its canonical
// representative is the leader. A process whose instance may bind a process rule. Native:
// the application is the running file (same stamp). Verified Electron app: the
// instance pins the runtime file's own stamp; the bundle is the application.
func instanceIdentity(p Process) bool {
	if p.HolderWitness != "" || p.ExecutableRevision == "" || (!LiveRuleable(p.Application) && !nativeProcessIdentity(p)) {
		return false
	}
	return p.Application.Kind == "electron" || contentRevision(p.Application) || p.ExecutableRevision == p.Application.Revision
}

var errProcessIdentityRetired = errors.New("process identity retired")

// Check only confirms a change when the relevant observations were readable.
// Missing /proc fields remain an inspection failure, not proof of retirement.
func (i Instance) Check() error {
	base := fmt.Sprintf("/proc/%d", i.PID)
	start, _, err := processStat(base)
	if err != nil {
		return fmt.Errorf("process exited or became inaccessible")
	}
	st, err := os.Stat(base)
	if err != nil {
		return err
	}
	status := string(readBound(base+"/status", 8192))
	group := threadGroup(base)
	netns, mountns, pidns := link(base+"/ns/net"), link(base+"/ns/mnt"), link(base+"/ns/pid")
	executable, revision, boot := link(base+"/exe"), stamp(base+"/exe"), BootID()
	last, _, err := processStat(base)
	if err != nil {
		return fmt.Errorf("process changed or became inaccessible during inspection")
	}
	if start != last || start != i.Start || (boot != "" && boot != i.BootID) || st.Sys().(*syscall.Stat_t).Uid != i.UID ||
		(status != "" && strings.Contains(status, "State:\tZ")) || (group != 0 && group != i.PID) ||
		(netns != "" && netns != i.NetNS) || (mountns != "" && mountns != i.MountNS) ||
		(pidns != "" && pidns != i.PIDNS) || (executable != "" && executable != i.Executable) ||
		(revision != "" && revision != i.fileRevision()) {
		return fmt.Errorf("%w: process generation, executable, credentials or namespace changed", errProcessIdentityRetired)
	}
	if status == "" || group == 0 || boot == "" || netns == "" || mountns == "" || pidns == "" || executable == "" || revision == "" {
		return fmt.Errorf("process identity inspection incomplete")
	}
	return nil
}

type ProcessHandle struct {
	mu     sync.Mutex
	fd     int
	Target Instance
	reason string
}

func PinInstance(i Instance) (*ProcessHandle, error) {
	fd, err := unix.PidfdOpen(i.PID, 0)
	if err != nil {
		return nil, fmt.Errorf("pidfd unavailable: %w", err)
	}
	h := &ProcessHandle{fd: fd, Target: i}
	if err = h.Check(); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

// CheckState distinguishes pidfd-confirmed retirement from temporary inspection
// failures. Only confirmed retirement is cached; unavailable evidence is retried.
func (h *ProcessHandle) CheckState() (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.reason != "" {
		return "retired", fmt.Errorf("%s", h.reason)
	}
	if h.fd < 0 {
		return "unavailable", fmt.Errorf("process target handle closed")
	}
	fds := []unix.PollFd{{Fd: int32(h.fd), Events: unix.POLLIN}}
	if _, err := unix.Poll(fds, 0); err != nil {
		return "unavailable", fmt.Errorf("process liveness unavailable: %w", err)
	}
	if fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
		h.reason = "process exited; this binding cannot be reused"
		return "retired", fmt.Errorf("%s", h.reason)
	}
	if fds[0].Revents != 0 {
		return "unavailable", fmt.Errorf("process liveness poll failed")
	}
	inspectErr := h.Target.Check()
	fds[0].Revents = 0
	if _, err := unix.Poll(fds, 0); err != nil {
		return "unavailable", fmt.Errorf("process liveness unavailable: %w", err)
	}
	if fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
		h.reason = "process exited during identity inspection"
		return "retired", fmt.Errorf("%s", h.reason)
	}
	if fds[0].Revents != 0 {
		return "unavailable", fmt.Errorf("process liveness poll failed")
	}
	if inspectErr != nil {
		if errors.Is(inspectErr, errProcessIdentityRetired) {
			h.reason = inspectErr.Error()
			return "retired", inspectErr
		}
		return "unavailable", inspectErr
	}
	return "active", nil
}
func (h *ProcessHandle) Check() error { _, err := h.CheckState(); return err }
func (h *ProcessHandle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd >= 0 {
		unix.Close(h.fd)
		h.fd = -1
	}

}

// NativeProcessAuthority verifies the executable identity of one native process.
// Hosted metadata is deliberately not authority: this grants no bundle, parent,
// sibling or future-process permissions.
func NativeProcessAuthority(a Attribution) bool {
	if a.Table != nil || !a.VisibilityComplete || len(a.Owners) != 1 || a.Application == nil {
		return false
	}
	p := a.Owners[0]
	app := a.Application
	return p.Application.Key == app.Key && p.Application.Revision == app.Revision &&
		app.Kind == "native" && app.Executable == p.Executable &&
		app.Key == ApplicationKey(p.UID, *app) && nativeProcessIdentity(p) &&
		p.PID > 0 && p.ThreadGroup == p.PID && p.Start != "" && p.BootID != "" &&
		p.NetNS != "" && p.PIDNS != "" && p.MountNS != ""
}
func nativeProcessIdentity(p Process) bool {
	a := p.Application
	return p.HolderWitness == "" && a.Kind == "native" && a.Executable == p.Executable &&
		p.ExecutableRevision != "" && a.Revision == p.ExecutableRevision &&
		a.Key == ApplicationKey(p.UID, a) && (a.Hosted == nil || a.Hosted.Runtime == p.Executable)
}
