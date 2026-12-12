package identity

import (
	"fmt"
	"path/filepath"
	"strconv"
	"time"
)

// WineOpening describes the program reported for this socket's outgoing SYN.
// It deliberately contains neither an Application nor a rule key. The current
// holder list, packet attribution and traffic accounting remain independent.
type WineOpening struct {
	Name         string    `json:"name"`
	Executable   string    `json:"executable"`
	Revision     string    `json:"revision"`
	Prefix       string    `json:"prefix"`
	UID          uint32    `json:"uid"`
	PID          uint32    `json:"pid"`
	CreationTime string    `json:"creation_time"`
	ObservedAt   time.Time `json:"observed_at"`
	Corroborated bool      `json:"corroborated"`
}

type wineOpeningStamp struct {
	info                     WineOpening
	key, session, generation string
	conflict                 bool
}

// The dispatch path only writes this display history. Even a verified opening
// is never an input to a later ownership check, a grant or a rule decision.
func (m *WineObservers) noteWineOpening(f Flow, a *Attribution) {
	if len(a.Sockets) != 1 {
		return
	}
	s := a.Sockets[0]
	var app Application
	var owner WindowsOwner
	var pid int
	var start, generation string
	verified := positiveWineDispatch(*a) && a.freshConnectionProof
	switch {
	case verified:
		t := a.Table
		if len(t.Owners) != 1 || t.SocketCookie != s.Cookie || t.UID != s.UID || t.Prefix != a.Application.Prefix {
			return
		}
		app, owner, pid, start, generation = *a.Application, t.Owners[0], t.BrokerPID, t.BrokerStart, t.Generation
	case a.ValidWineAlwaysReport(f):
		r := a.ReportedWine
		app, owner, pid, start, generation = r.Application, r.Row, r.BrokerPID, r.BrokerStart, r.Generation
	default:
		return
	}
	if generation == "" || s.UID != m.options.UID || s.Cookie == "" || app.Executable == "" ||
		app.Prefix == "" || app.Revision == "" || app.Key != ApplicationKey(s.UID, app) ||
		!owner.matchesOpeningTCP(f, s, s.UID) {
		return
	}
	o := wineOpeningStamp{key: app.Key, generation: generation, info: WineOpening{
		Name: filepath.Base(app.Executable), Executable: app.Executable, Revision: app.Revision,
		Prefix: app.Prefix, UID: s.UID, PID: owner.PID, CreationTime: strconv.FormatUint(owner.Created, 10),
		ObservedAt: time.Now(), Corroborated: verified,
	}}
	for _, b := range a.Owners {
		if b.PID == pid && b.Start == start && b.UID == s.UID && b.NetNS == s.NetNS &&
			b.ExecutableRevision != "" && b.Application.Prefix == app.Prefix && consistentWineHolders(a.Owners, b, app) {
			o.session = fmt.Sprintf("%d:%s:%s:%s", pid, start, b.ExecutableRevision, app.Prefix)
			break
		}
	}
	if o.session == "" {
		return
	}
	d := &m.activityDisplay
	id := activitySocketID(s)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.openings == nil {
		d.openings = make(map[string]wineOpeningStamp)
	}
	if old, ok := d.openings[id]; ok {
		// Different Windows owners on one socket cannot donate a label.
		if old.session != o.session || old.generation != generation || old.key != o.key || old.info.Revision != app.Revision ||
			old.info.PID != owner.PID || old.info.CreationTime != o.info.CreationTime {
			old.conflict = true
			d.openings[id] = old
		}
		return
	}
	if len(d.openings) < wineActivityDisplayMax {
		d.openings[id] = o
	}
}

func (o wineOpeningStamp) matches(row ActivityRow, processes map[string]ActivityProcess, broker Process) bool {
	s := row.Socket
	if o.conflict || s.UID != o.info.UID || s.Protocol != "tcp" || (s.State != 1 && s.State != 2 && s.State != 8) ||
		row.ID != activitySocketID(s) || len(row.Owners) == 0 || len(row.Owners) > 32 ||
		(row.OwnershipCategory != "visible-holder" && row.OwnershipCategory != "shared" && row.OwnershipCategory != "holder-metadata-unavailable") {
		return false
	}
	if a := row.RuntimeApplication; a != nil && (a.UID != s.UID || a.Application.Key != o.key || a.Application.Revision != o.info.Revision) {
		return false
	}
	found := false
	for _, id := range row.Owners {
		p, ok := processes[id]
		if !ok || p.UID != s.UID || p.NetNS != s.NetNS || p.MountNS != broker.MountNS || p.Application.Prefix != o.info.Prefix ||
			p.PID <= 0 || p.Start == "" || id != fmt.Sprintf("%d:%s", p.PID, p.Start) {
			return false
		}
		if p.PID == broker.PID {
			if found || p.Start != broker.Start || p.ExecutableRevision != broker.ExecutableRevision ||
				p.Executable != broker.Executable || p.BootID != broker.BootID || p.PIDNS != broker.PIDNS {
				return false
			}
			found = true
		} else if p.Application.Kind != "wine" || p.Application.Key != o.key || p.Application.Revision != o.info.Revision {
			return false
		}
	}
	return found
}

func (m *WineObservers) annotateWineOpenings(s *ActivitySnapshot) {
	// Copy only ready, live sessions without waiting for any observer query.
	live := make(map[string]Process)
	m.mu.Lock()
	for key, rec := range m.sessions {
		select {
		case <-rec.ready:
			if t := rec.table; !m.closed && !rec.closed && t != nil && !t.lost.Load() && !t.stopping.Load() && !t.lifecycleExited() {
				live[key+"\x00"+t.generation] = rec.broker
			}
		default:
		}
	}
	m.mu.Unlock()
	d := &m.activityDisplay
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || len(d.openings) == 0 {
		return
	}
	next := make(map[string]wineOpeningStamp)
	for i := range s.Rows {
		row := &s.Rows[i]
		o, ok := d.openings[row.ID]
		if !ok {
			continue
		}
		b, active := live[o.session+"\x00"+o.generation]
		if !active {
			continue
		}
		// An in-flight snapshot can predate the opening. Neither attach a
		// newer observation to it nor remove a connection it couldn't see.
		if o.info.ObservedAt.After(s.Started) {
			continue
		}
		if !o.matches(*row, s.Processes, b) {
			o.conflict = true
		} else if row.RuntimeApplication == nil {
			info := o.info
			row.WineOpening = &info
		}
		next[row.ID] = o
	}
	for id, o := range d.openings {
		if o.info.ObservedAt.After(s.Started) {
			next[id] = o
		}
	}
	d.openings = next
}
