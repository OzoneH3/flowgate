package daemon

import (
	"fmt"
	"time"

	"flowgate/internal/identity"
)

// Runtime-table attribution is never sufficient for a Linux process session.
// A client must explicitly request the Windows lifetime at BOTH steps.
const (
	WineProcessSessionCapability = "wine-process-session-v1"
	winePreview                  = "process-session-wine-preview"
	wineConfirm                  = "process-session-wine-confirm"
)

func windowsOwner(f identity.Flow, a identity.Attribution) (identity.Process, identity.WineExecution, bool) {
	p, w, ok := a.WineSessionOwner()
	return p, w, ok && len(a.Sockets) == 1 && p.NetNS == f.NetNS && a.Sockets[0].Protocol == f.Protocol
}

func (s *sessionBinding) windows() bool { return s.view.WineExecution != nil }

func (s *sessionBinding) describeExecution(w identity.WineExecution) {
	s.view.WineExecution = &w
	s.view.Lifetime = "windows-process"
	topology := "The client and server both hold the UDP socket."
	if s.view.Protocol == "tcp" {
		topology = "The server holds the TCP socket for the verified Windows handle."
	}
	s.view.Description = fmt.Sprintf("Only this %s Windows PID %d, creation time %s. %s Linux client PID %d. %s Snapshot checks cannot prevent hostile same-user handle transfers.", w.Runtime, w.WindowsPID, w.CreationTime, topology, w.LinuxPID, s.view.Description)
}

type wineOffer struct {
	why       string
	execution identity.WineExecution
}

func offerWineSession(v *Event) (wineOffer, bool) {
	a := v.Attribution
	if a.Table == nil && (a.Application == nil || a.Application.Kind != "wine") {
		return wineOffer{}, false
	}
	_, w, _ := windowsOwner(v.Flow, a)
	return wineOffer{why: sessionUnavailableFor(v, true), execution: w}, true
}

// Called only on a per-reader, UID-filtered decision snapshot. No authority
// is reconstructed from serialized information or a published offer.
func (r *Response) presentWineSessions(p *publishedList) {
	windows := make([]ProcessSession, 0)
	native := (*r.Sessions)[:0]
	for _, s := range *r.Sessions {
		if s.WineExecution != nil {
			windows = append(windows, s)
		} else {
			native = append(native, s)
		}
	}
	r.Sessions, r.WineSessions = &native, &windows
	// The configured build list alone cannot advertise a live provider.
	if len(windows) > 0 {
		r.WineSessionCapability = WineProcessSessionCapability
	}
	for i := range r.Events {
		v := &r.Events[i]
		if o, ok := p.wineOffers[v.ID]; ok && v.State == "awaiting-decision" {
			if o.why != "" {
				v.WineProcessSession = "unsupported"
				v.WineProcessSessionReason = o.why
				continue
			}
			r.WineSessionCapability = WineProcessSessionCapability
			v.WineProcessSession = "process"
			v.WineExecution = &o.execution
		}
	}
}

// An informational, generation-local history. No process handle, identity
// proof or permission data survives retirement in this projection.
type WineSessionEnd struct {
	ID     string    `json:"id"`
	UID    uint32    `json:"uid"`
	Ended  time.Time `json:"ended_at"`
	Reason string    `json:"reason"`
}

func (e *Engine) noteWineEndLocked(l *processLease, reason string) {
	if l.session.temporary != nil {
		if len(e.temporaryEnds) >= maxSessionsPerUser {
			copy(e.temporaryEnds, e.temporaryEnds[1:])
			e.temporaryEnds = e.temporaryEnds[:maxSessionsPerUser-1]
		}
		e.temporaryEnds = append(e.temporaryEnds, WineSessionEnd{ID: l.ID, UID: l.UID, Ended: e.Now(), Reason: reason})
		return
	}
	if !l.session.windows() {
		return
	}
	if len(e.wineRetirements) >= maxSessionsPerUser {
		copy(e.wineRetirements, e.wineRetirements[1:])
		e.wineRetirements = e.wineRetirements[:maxSessionsPerUser-1]
	}
	e.wineRetirements = append(e.wineRetirements, WineSessionEnd{ID: l.ID, UID: l.UID, Ended: e.Now(), Reason: reason})
}
