package uploadshape

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"flowgate/internal/identity"
	"golang.org/x/sys/unix"
)

// Wine shaping uses only live, connected TCP sockets. A Windows handle census
// can disambiguate a wineserver and a client holding the same Linux socket.
// A Wine display name or a Linux holder list alone cannot do so.
func wineOwner(f identity.Flow, a identity.Attribution) (string, identity.Socket, bool) {
	if f.Protocol != "tcp" || f.Direction != "outgoing" || !a.FreshConnectionProof() ||
		!a.VisibilityComplete || a.Status != "corroborated-runtime-table" || len(a.Sockets) != 1 ||
		a.Application == nil || a.Table == nil || len(a.Table.Owners) != 1 || a.Fingerprint == "" {
		return "", identity.Socket{}, false
	}
	app, table, s := a.Application, a.Table, a.Sockets[0]
	if app.Kind != "wine" || app.Hosted != nil || app.Revision == "" || !filepath.IsAbs(app.Executable) ||
		!filepath.IsAbs(app.Prefix) || strings.ContainsAny(app.Prefix+app.Executable, "|") ||
		app.Prefix != table.Prefix || s.UID != table.UID || app.Key != identity.ApplicationKey(s.UID, *app) ||
		table.SocketCookie != s.Cookie || s.Cookie == "" || s.Inode == 0 || s.Protocol != f.Protocol ||
		s.State != 1 || s.NetNS == "" || s.NetNS != f.NetNS || s.Local != f.Local || s.Remote != f.Remote {
		return "", identity.Socket{}, false
	}
	return strconv.FormatUint(uint64(s.UID), 10) + ":" + app.Key, s, true
}

// Runtime-adjacent holders are an inexpensive discovery hint only.
func maybeWine(a identity.Attribution) bool {
	for _, owner := range a.Owners {
		if owner.Application.Kind == "wine" || owner.Application.Kind == "wine-unresolved" {
			return true
		}
	}
	return false
}

type wineProof struct {
	App         string          `json:"app"`
	Socket      identity.Socket `json:"socket"`
	Fingerprint string          `json:"fingerprint"`
	Until       int64           `json:"until_ns"`
}

func monotonicNS() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return ts.Nano()
}

func (m *Manager) proveWine(f identity.Flow) (string, *wineProof) {
	before := monotonicNS()
	if before == 0 || m.opts.WineResolve == nil {
		return "", nil
	}
	m.mu.Lock()
	m.snap.Discovery.WineIndependent++
	m.mu.Unlock()
	return wineLease(f, m.opts.WineResolve(f), before)
}

func wineLease(f identity.Flow, a identity.Attribution, before int64) (string, *wineProof) {
	app, s, ok := wineOwner(f, a)
	until := before + int64(5*time.Second)
	now := monotonicNS()
	if !ok || before <= 0 || now < before || now >= until {
		return "", nil
	}
	// Counters are irrelevant and must not be carried to the controller.
	s.Counters = nil
	return app, &wineProof{App: app, Socket: s, Fingerprint: a.Fingerprint, Until: until}
}

// Controller maintenance never extends these deadlines. A slow or unavailable
// resolver can leave the socket uncovered, but cannot lengthen a stale lease.
// A frozen list only nominates cookies. Yield to edits and new connections
// between groups. Each proof starts from a fresh observation, including
// the process generation and Windows handle table for its own prefix.
func (m *Manager) renewWine(t transport, bindings []Binding, version uint64, group int) (int, error) {
	start := time.Now()
	rows := make([]map[string]any, 0, 8)
	for _, b := range bindings {
		f, ok := bindingFlow(b)
		var proof *wineProof
		if ok {
			f.Protocol, f.Direction = "tcp", "outgoing"
			app, verified := m.proveWine(f)
			if app == b.App && verified != nil && verified.Socket.Cookie == b.Cookie {
				proof = verified
			}
		}
		if _, v, closed := m.current(); closed || v != version {
			return len(bindings), nil
		}
		if proof == nil {
			m.gap("wine_ownership_lost")
		}
		row := map[string]any{"cookie": b.Cookie, "proof": proof}
		if group != 8 {
			row["op"] = "renew_wine"
			if _, err := call(t, row); err != nil {
				return 0, err
			}
			continue
		}
		rows = append(rows, row)
		if len(rows) == group || time.Since(start) >= 100*time.Millisecond {
			break
		}
	}
	if len(rows) == 0 {
		return len(bindings), nil
	}
	_, err := call(t, map[string]any{"op": "renew_wine_group", "rows": rows})
	return len(rows), err
}
