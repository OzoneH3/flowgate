package identity

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Recheck the configured helper before joining a broker, including on retries.
// A replacement requires a new configuration, even at the original path.
func wineHelperHash(path string) (string, error) {
	const limit = 2 << 20
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit || st.Mode().Perm()&0022 != 0 {
		return "", errors.New("bounded non-writable PE observer required")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("PE observer unavailable")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || opened.Mode().Perm()&0022 != 0 {
		return "", errors.New("PE observer changed")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != st.Size() || len(data) < 2 || string(data[:2]) != "MZ" {
		return "", errors.New("PE observer required")
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

type wineDemand uint8

// Keep OS errors and untrusted helper output out of the session cache and
// decision log. Only the timer sentinel can put a session on the retry path.
type wineStartupFailure string

const (
	wineStartupTimeout   wineStartupFailure = "initial_census_timeout"
	wineStartupCensus    wineStartupFailure = "initial_census_unavailable"
	wineStartupContract  wineStartupFailure = "initial_census_contract_mismatch"
	wineStartupLifetime  wineStartupFailure = "unsupported_observer_lifetime"
	wineStartupLoader    wineStartupFailure = "unsupported_observer_loader"
	wineStartupHelper    wineStartupFailure = "observer_helper_changed_or_unavailable"
	wineStartupBroker    wineStartupFailure = "broker_generation_changed"
	wineStartupUID       wineStartupFailure = "observer_account_unavailable"
	wineStartupNamespace wineStartupFailure = "observer_namespace_unavailable"
	wineStartupLaunch    wineStartupFailure = "observer_launch_failed"
	wineStartupJoin      wineStartupFailure = "broker_join_mismatch"
)

const (
	wineTry wineDemand = iota // Defer cold work to a bounded census worker.
	winePacket
	wineActivity // First discovery only.
	wineRecheck  // An explicit connection analysis.
)

const (
	maxWineStartupTimeouts = 4 // Initial attempt plus three demand-driven retries.
	wineRecheckCooldown    = 30 * time.Second
)

// Called only by setup, before publishing ready. A timeout on a subsequent
// query cannot restart an already running or intentionally stopped helper.
func (s *observedWine) initialFailure(err error) {
	switch {
	case errors.Is(err, errWineLifetime):
		s.failure = wineStartupLifetime
		return
	case errors.Is(err, errWineCensusContract), errors.Is(err, errWineCapability):
		s.failure = wineStartupContract
		return
	case !errors.Is(err, errWineCensusDeadline):
		s.failure = wineStartupCensus
		return
	}
	s.failure = wineStartupTimeout
	s.timeouts = min(s.timeouts+1, maxWineStartupTimeouts)
	delay := time.Second << (s.timeouts - 1)
	if s.timeouts == maxWineStartupTimeouts || s.manual {
		delay = wineRecheckCooldown
	}
	s.retryAt = time.Now().Add(delay)
}

func (s *observedWine) readyNow() bool {
	select {
	case <-s.ready:
		return true
	default:
		return false
	}
}

// Manual checks share the same deadline. A failed manual retry imposes a
// delay longer than a whole connection-analysis watch, even with live traffic.
func (s *observedWine) retryDue(d wineDemand) bool {
	if d == wineActivity || !s.readyNow() || s.failure != wineStartupTimeout || s.resolve != nil || s.table != nil ||
		s.retryAt.IsZero() || time.Now().Before(s.retryAt) {
		return false
	}
	return s.timeouts < maxWineStartupTimeouts || d == wineRecheck
}

func wineSessionKey(p Process) string {
	return fmt.Sprintf("%d:%s:%s:%s", p.PID, p.Start, p.ExecutableRevision, p.Application.Prefix)
}

func newObservedWine(broker Process) *observedWine {
	return &observedWine{broker: broker, ready: make(chan struct{}), turn: make(chan struct{}, 1)}
}

// The lookup key is only an index. Check the observer account and the whole
// broker identity on a hit, and again after any wait for setup or a slot.
func sameWineBroker(p, q Process) bool {
	return p.PID == q.PID && p.Start == q.Start && p.UID == q.UID && p.BootID == q.BootID &&
		p.PIDNS == q.PIDNS && p.MountNS == q.MountNS && p.NetNS == q.NetNS &&
		p.Executable == q.Executable && p.ExecutableRevision == q.ExecutableRevision &&
		p.Application.Prefix == q.Application.Prefix
}

// Reserve one setup under mu before waiting for a global slot. Contenders
// wait on ready without consuming either slot. A nil record with no refusal
// means deferred work and carries no evidence or verdict.
func (m *WineObservers) pinSession(broker Process, d wineDemand) (*observedWine, bool, string) {
	var retired []*observedWine
	defer func() { cleanupAll(retired) }()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, false, "stopped"
	}
	if broker.UID != m.options.UID {
		return nil, false, "broker account changed"
	}
	key := wineSessionKey(broker)
	if d == wineTry && m.sessions[key] == nil {
		return nil, false, ""
	}
	for k, s := range m.sessions {
		if (s.readyNow() && s.table != nil && s.table.lifecycleExited()) || !InstanceRunning(s.broker.PID, s.broker.Start) {
			retired = append(retired, m.retireLocked(k, s)...)
		}
	}
	s := m.sessions[key]
	if s != nil && !sameWineBroker(s.broker, broker) {
		return nil, false, "broker identity changed"
	}
	setup := s == nil || s.retryDue(d)
	if setup {
		if d == wineTry {
			return nil, false, ""
		}
		next := newObservedWine(broker)
		next.manual = d == wineRecheck
		if s != nil {
			next.timeouts = s.timeouts
			retired = append(retired, m.retireLocked(key, s)...)
		} else if len(m.sessions) >= 32 {
			return nil, false, "session limit"
		}
		s = next
		m.sessions[key] = s
	} else if !s.readyNow() && d != winePacket {
		return nil, false, ""
	}
	s.pins++
	return s, setup, ""
}

func (m *WineObservers) currentSession(s *observedWine, p Process) bool {
	if !sameWineBroker(s.broker, p) || !InstanceRunning(p.PID, p.Start) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.closed && !s.closed && m.sessions[wineSessionKey(p)] == s
}

func (m *WineObservers) startSession(s *observedWine, p *Process, bin string) {
	if !m.currentSession(s, *p) {
		s.failure = wineStartupBroker
		close(s.ready)
		return
	}
	if m.setupSession != nil {
		m.setupSession(s, p, bin)
	} else {
		m.setup(s, p, bin)
	}
}
