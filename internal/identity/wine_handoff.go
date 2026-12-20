package identity

import (
	"golang.org/x/sys/unix"
	"sync/atomic"
)

// A decision can contribute one fresh TCP observation to shaping. Keep this
// private, shared across value copies and absent from JSON and routing hints.
type wineDecision struct {
	used     atomic.Bool
	start    int64
	identity wineObservation
}

type wineObservation struct {
	socket                                         Socket
	key, revision, executable, prefix, fingerprint string
	generation, brokerStart                        string
	broker                                         int
	owner                                          WindowsOwner
}

func (a Attribution) wineTCP(f Flow) (wineObservation, bool) {
	if !a.freshConnectionProof || !positiveWineDispatch(a) || f.Direction != "outgoing" || f.Protocol != "tcp" || len(a.Sockets) != 1 || a.Fingerprint == "" {
		return wineObservation{}, false
	}
	s, app, t := a.Sockets[0], *a.Application, a.Table
	r := RuntimeApplication{Application: app, UID: s.UID, Evidence: *t}
	if !r.verifiedWineSetting(s) || s.State != 1 || s.Inode == 0 || s.NetNS == "" || f.NetNS != s.NetNS || f.Protocol != s.Protocol || f.Local != s.Local || f.Remote != s.Remote {
		return wineObservation{}, false
	}
	s.Counters = nil
	return wineObservation{s, app.Key, app.Revision, app.Executable, app.Prefix, a.Fingerprint, t.Generation, t.BrokerStart, t.BrokerPID, t.Owners[0]}, true
}

func wineDecisionStart(f Flow) int64 {
	var ts unix.Timespec
	if f.Protocol != "tcp" || f.Direction != "outgoing" || unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return ts.Nano()
}

func (a *Attribution) markWineDecision(f Flow, start int64) {
	if start > 0 {
		if w, ok := a.wineTCP(f); ok {
			a.wineDecision = &wineDecision{identity: w, start: start}
		}
	}
}

// TakeWineTCPStart consumes the original monotonic clock anchor, never a new
// deadline. The caller must enforce the original lease and publication checks.
func (a Attribution) TakeWineTCPStart(f Flow) int64 {
	d := a.wineDecision
	if d == nil || !d.used.CompareAndSwap(false, true) {
		return 0
	}
	if w, ok := a.wineTCP(f); ok && w == d.identity {
		return d.start
	}
	return 0
}
