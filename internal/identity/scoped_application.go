package identity

import (
	"errors"
	"os"
	"path/filepath"
)

// CommitTemporary is the sole transition from an unpublished, process-pinned
// review to a fixed lifetime. Its caller owns the pin exclusively until this
// returns. live must read the fixed deadline without acquiring the policy lock
// or calling the pin. It is also consulted on every verdict write and retry.
func (s *SessionProcess) CommitTemporary(application bool, live func() bool) error {
	if s.temporary != nil || live == nil || !s.Current() || application && !s.applicationCurrent() {
		return errors.New("temporary permission identity is no longer available")
	}
	h := s.handle
	h.mu.Lock()
	defer h.mu.Unlock()
	if !s.aliveLocked() || !live() {
		return errors.New("temporary permission lifetime is no longer available")
	}
	s.temporary = live
	s.application = application
	if application {
		// Retain the broker lifetime and observer for Wine. All clients,
		// even the trigger, must independently qualify on future use.
		s.releaseClientLocked()
	}
	return nil
}

// ApplicationScopeAvailable is a review check. A direct, host-visible
// executable or a live Wine client with the exclusive provider proof is
// required. The application cannot be inferred from a broker or loader.
func (s *SessionProcess) ApplicationScopeAvailable() bool {
	return (s.temporary == nil || s.application) && s.Current() &&
		(s.application || s.applicationCurrent()) && s.Alive()
}

func currentHostImage(path, revision string) bool {
	if !filepath.IsAbs(path) || revision == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && statStamp(st) == revision
}

// No client PID is consulted here. After the trigger exits, a Wine
// application is still bounded by the same live broker, observer, prefix,
// runtime and image. Every socket independently needs a verified client.
func (s *SessionProcess) applicationCurrent() bool {
	a, f := s.app, s.facts
	if f.MountNS == "" || f.MountNS != SelfMountNS() || a.HostExecutable != "" ||
		a.Hosted != nil || a.AppImage != nil || a.Key != ApplicationKey(f.UID, a) ||
		!currentHostImage(a.Executable, a.Revision) {
		return false
	}
	if a.Kind == "native" {
		return s.wine == nil && a.Runtime == "" && a.Prefix == "" &&
			a.Executable == f.Exe && a.Revision == f.Revision
	}
	if a.Kind != "wine" || s.wine == nil || !s.wine.proof.available() {
		return false
	}
	x := s.wine.proof
	if x.clientFacts != f || x.prefix[1] == 0 || !filepath.IsAbs(a.Prefix) || x.prefix != prefixIdentity(a.Prefix) ||
		a.Runtime != f.Exe || !currentHostImage(f.Exe, f.Revision) {
		return false
	}
	b, err := ownerFacts(x.broker.PID, x.broker.Start)
	return err == nil && b == x.brokerFacts
}

func (s *SessionProcess) sameImage(a Application) bool {
	return a.Kind == s.app.Kind && a.Key == s.app.Key && a.Revision == s.app.Revision && a.Executable == s.app.Executable &&
		a.HostExecutable == s.app.HostExecutable && a.Runtime == s.app.Runtime && a.Prefix == s.app.Prefix
}

// MatchesApplication checks a single holder for preview counts and live
// matching. The caller must independently verify flow, socket and freshness
// on every decision. The reviewed process generation is NOT a wildcard:
// re-read all credentials and generation facts for this specific candidate.
func (s *SessionProcess) MatchesApplication(p Process, a Attribution) bool {
	if s.temporary != nil && !s.application || !s.sameImage(p.Application) || !SessionOwner(p) ||
		p.BootID != s.handle.Target.BootID || p.UID != s.facts.UID || p.Executable != s.facts.Exe ||
		p.ExecutableRevision != s.facts.Revision || p.NetNS != s.facts.NetNS || p.MountNS != s.facts.MountNS || p.PIDNS != s.facts.PIDNS {
		return false
	}
	if s.wine == nil {
		if a.Status != "directly-associated" || !NativeProcessAuthority(a) || a.ReportedWine != nil ||
			a.DescriptorReadFailure != nil || a.Association != nil || !sameExecutionLeader(p, a.Owners[0]) ||
			!s.sameImage(*a.Application) || a.Application.Hosted != nil || a.Application.AppImage != nil {
			return false
		}
	} else {
		// Compare the runtime generation, never require equality of the old
		// Windows PID, creation time, socket, channel or client PID.
		x, y := s.wine.proof, a.execution
		if !y.valid(a) || !sameExecutionLeader(p, y.client) || !sameExecutionLeader(x.broker, y.broker) ||
			x.lost != y.lost || x.stopping != y.stopping || x.prefix != y.prefix || x.brokerFacts != y.brokerFacts ||
			x.view.Generation != y.view.Generation || x.view.Runtime != y.view.Runtime ||
			x.view.Version != y.view.Version || x.view.ProviderSHA256 != y.view.ProviderSHA256 {
			return false
		}
	}
	f, err := ownerFacts(p.PID, p.Start)
	return err == nil && factsMatchProcess(f, p) && f.Credentials == s.facts.Credentials &&
		(s.wine == nil || f == a.execution.clientFacts) && s.applicationCurrent() && s.Alive()
}
