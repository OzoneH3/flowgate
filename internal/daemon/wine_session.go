package daemon

import (
	"flowgate/internal/identity"
	"fmt"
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
	return p, w, ok && p.NetNS == f.NetNS && a.Sockets[0].Protocol == f.Protocol
}

func (s *sessionBinding) windows() bool { return s.view.WineExecution != nil }

func (s *sessionBinding) describeExecution(w identity.WineExecution) {
	s.view.WineExecution = &w
	s.view.Lifetime = "windows-process"
	s.view.Description = fmt.Sprintf("Only this %s Windows PID %d, creation time %s. Linux client follows. %s Snapshot checks cannot prevent hostile same-user handle transfers.", w.Runtime, w.WindowsPID, w.CreationTime, s.view.Description)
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
	r.WineSessionCapability = WineProcessSessionCapability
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
	for i := range r.Events {
		v := &r.Events[i]
		if o, ok := p.wineOffers[v.ID]; ok && v.State == "awaiting-decision" {
			if o.why != "" {
				v.WineProcessSession = "unsupported"
				v.WineProcessSessionReason = o.why
				continue
			}
			v.WineProcessSession = "process"
			v.WineExecution = &o.execution
		}
	}
}
