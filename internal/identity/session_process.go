package identity

import (
	"errors"

	"golang.org/x/sys/unix"
)

// SessionProcess is a lifetime witness, never a socket ownership proof. Its
// caller must still verify the current attribution, including runtime identity.
// Only the daemon owns it. Do not copy, persist, or rebuild it from IPC.
type SessionProcess struct {
	handle *ProcessHandle
	facts  holderTaskFacts
	app    Application
}

func SessionOwner(p Process) bool {
	a := p.Application
	if p.ThreadGroup != p.PID || p.PID <= 0 || p.HolderWitness != "" || a.Key == "" || a.Key != ApplicationKey(p.UID, a) || a.Revision == "" || a.Hosted != nil || a.AppImage != nil {
		return false
	}
	switch a.Kind {
	case "native":
		_, err := BindInstance("check", p)
		return err == nil && a.Executable == p.Executable
	case "wine":
		return p.ExecutableRevision != "" && a.Executable != "" && a.Prefix != "" && a.Runtime == p.Executable
	}
	return false
}

func PinSessionProcess(generation string, p Process) (*SessionProcess, error) {
	if generation == "" || !SessionOwner(p) {
		return nil, errors.New("verified process leader required")
	}
	// Pin the Linux executable, never the Windows image in place of it.
	i := Instance{Session: generation, BootID: p.BootID, PID: p.PID, Start: p.Start, UID: p.UID, NetNS: p.NetNS, PIDNS: p.PIDNS, MountNS: p.MountNS, Executable: p.Executable, Revision: p.ExecutableRevision}
	h, err := PinInstance(i)
	if err != nil {
		return nil, err
	}
	f, err := ownerFacts(p.PID, p.Start)
	s := &SessionProcess{h, f, p.Application}
	if err != nil || !factsMatchProcess(f, p) || !s.Current() {
		h.Close()
		return nil, errors.New("process changed or its credentials could not be verified")
	}
	return s, nil
}

func (s *SessionProcess) Close() { s.handle.Close() }

// Alive is the final, inexpensive exit check on a queue write. Closing the
// handle also invalidates all outstanding copies of the event.
func (s *SessionProcess) Alive() bool {
	h := s.handle
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd < 0 || h.reason != "" {
		return false
	}
	fds := []unix.PollFd{{Fd: int32(h.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 0 && fds[0].Revents == 0
}

// Check the same leader facts as the holder census, including all UID/GID
// fields and supplementary groups. No global process or descriptor walk.
func (s *SessionProcess) Matches(p Process) bool {
	a := p.Application
	return factsMatchProcess(s.facts, p) && p.BootID == s.handle.Target.BootID &&
		a.Kind == s.app.Kind && a.Key == s.app.Key && a.Revision == s.app.Revision && a.Executable == s.app.Executable &&
		a.HostExecutable == s.app.HostExecutable && a.Runtime == s.app.Runtime && a.Prefix == s.app.Prefix
}

func (s *SessionProcess) Current() bool {
	i := s.handle.Target
	f, err := ownerFacts(i.PID, i.Start)
	if err != nil || s.facts != f {
		return false
	}
	if s.app.Kind == "wine" {
		p, err := Inspect(i.PID)
		if err != nil || !s.Matches(p) {
			return false
		}
	}
	return s.Alive()
}
