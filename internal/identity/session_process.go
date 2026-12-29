package identity

import (
	"errors"

	"golang.org/x/sys/unix"
)

// SessionProcess is a lifetime witness, never a socket ownership proof. Its
// caller must still verify the current attribution, including runtime identity.
// Only the daemon owns it. Do not copy, persist, or rebuild it from IPC.
type SessionProcess struct {
	wine   *wineWatch
	handle *ProcessHandle
	facts  holderTaskFacts
	app    Application

	// Set once under exclusive preview ownership, immutable thereafter.
	temporary   func() bool
	application bool
}

func SessionOwner(p Process) bool {
	if p.PID <= 0 || p.ThreadGroup != p.PID || p.HolderWitness != "" ||
		p.Start == "" || p.BootID == "" || p.PIDNS == "" || p.MountNS == "" ||
		p.NetNS == "" || p.Executable == "" || p.ExecutableRevision == "" {
		return false
	}
	a := p.Application
	if a.Key == "" || a.Revision == "" || a.Hosted != nil || a.AppImage != nil || a.Key != ApplicationKey(p.UID, a) {
		return false
	}
	switch a.Kind {
	case "native":
		_, err := BindInstance("check", p)
		return err == nil && a.Executable == p.Executable
	case "wine":
		return a.Executable != "" && a.Prefix != "" && a.Runtime == p.Executable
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
	s := &SessionProcess{handle: h, facts: f, app: p.Application}
	if err != nil || !factsMatchProcess(f, p) || !s.Current() {
		h.Close()
		return nil, errors.New("process changed or its credentials could not be verified")
	}
	return s, nil
}

func (s *SessionProcess) Close() {
	h := s.handle
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reason = "permission closed"
	s.releaseClientLocked()
	if w := s.wine; w != nil {
		w.broker.Close()
	}
}

func (s *SessionProcess) releaseClientLocked() {
	h := s.handle
	if h.fd >= 0 {
		unix.Close(h.fd)
		h.fd = -1
	}
	if w := s.wine; w != nil && w.fd >= 0 {
		unix.Close(w.fd)
		w.fd = -1
	}
}

// Alive checks all applicable exit and time bounds on a queue write.
// Closing the pin also invalidates all outstanding copies of the event.
func (s *SessionProcess) Alive() bool {
	s.handle.mu.Lock()
	defer s.handle.mu.Unlock()
	return s.aliveLocked()
}

func (s *SessionProcess) aliveLocked() bool {
	h := s.handle
	if h.reason != "" {
		return false
	}
	if s.temporary != nil && !s.temporary() {
		h.reason = "temporary permission expired"
		return false
	}
	var polls [3]unix.PollFd
	fds := polls[:0]
	if !s.application {
		if h.fd < 0 {
			return false
		}
		fds = append(fds, unix.PollFd{Fd: int32(h.fd), Events: unix.POLLIN})
	}
	if w := s.wine; w != nil {
		if !w.proof.available() || w.broker.fd < 0 {
			return false
		}
		if !s.application {
			if w.fd < 0 {
				return false
			}
			fds = append(fds, unix.PollFd{Fd: int32(w.fd), Events: unix.POLLIN | unix.POLLRDHUP})
		}
		fds = append(fds, unix.PollFd{Fd: int32(w.broker.fd), Events: unix.POLLIN})
	}
	if len(fds) == 0 {
		return true
	}
	for range 2 {
		n, err := unix.Poll(fds, 0)
		if err != unix.EINTR {
			return err == nil && n == 0 && fds[0].Revents == 0
		}
	}
	return false
}

// Matches compares one current, independently attributed holder to the pin.
// A worker or merged holder cannot inherit its leader's permission.
func (s *SessionProcess) Matches(p Process) bool {
	return !s.application && factsMatchProcess(s.facts, p) && p.BootID == s.handle.Target.BootID &&
		SessionOwner(p) && s.sameImage(p.Application)
}

// LeaderCurrent verifies the Linux leader including every UID/GID field and
// supplementary group. It requires separate fresh runtime evidence for Wine.
// For fixed application permissions the candidate leader is verified in
// MatchesApplication, so this check covers only the enduring subject.
func (s *SessionProcess) LeaderCurrent() bool {
	if s.application {
		return s.applicationCurrent() && s.Alive()
	}
	if s.wine != nil && !s.wine.proof.factsCurrent() {
		return false
	}
	i := s.handle.Target
	f, err := ownerFacts(i.PID, i.Start)
	return err == nil && s.facts == f && s.Alive()
}

// Current also re-establishes the runtime identity when no fresh socket
// attribution is available, for example during inventory maintenance.
func (s *SessionProcess) Current() bool {
	if !s.LeaderCurrent() {
		return false
	}
	if !s.application && s.app.Kind == "wine" {
		p, err := Inspect(s.handle.Target.PID)
		return err == nil && s.Matches(p) && s.Alive()
	}
	return true
}

// StaleSessionPins is for one locked inventory publication only. The result
// identifies permissions to retire and cannot establish a live connection
// right. No observations escape the call. Runtime identities are inspected
// separately because they can differ even with the same Linux executable.
func StaleSessionPins(pins []*SessionProcess) map[*SessionProcess]bool {
	return staleSessionPins(pins, ownerFacts)
}

func staleSessionPins(pins []*SessionProcess, read func(int, string) (holderTaskFacts, error)) map[*SessionProcess]bool {
	type leader struct {
		pid   int
		start string
	}
	type observation struct {
		facts holderTaskFacts
		err   error
	}
	observed := make(map[leader]observation)
	stale := make(map[*SessionProcess]bool)
	for _, s := range pins {
		if s.application || s.app.Kind != "native" {
			if !s.Current() {
				stale[s] = true
			}
			continue
		}
		i := s.handle.Target
		k := leader{i.PID, i.Start}
		v, ok := observed[k]
		if !ok {
			v.facts, v.err = read(k.pid, k.start)
			observed[k] = v
		}
		// An error is shared too. Check every pin against its own original
		// credentials and its own pidfd, even when the process IDs match.
		if v.err != nil || s.facts != v.facts || !s.Alive() {
			stale[s] = true
		}
	}
	return stale
}
