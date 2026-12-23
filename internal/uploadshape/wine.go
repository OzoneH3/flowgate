package uploadshape

import (
	"path/filepath"
	"slices"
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
	var grouped []*wineProof
	if group == identity.MaxRuntimeObservationFlows && len(bindings) > 1 && m.opts.WineBatch != nil {
		bindings = bindings[:min(group, len(bindings))]
		grouped = m.renewalProofs(bindings)
	}
	for i, b := range bindings {
		f, ok := bindingFlow(b)
		var proof *wineProof
		if grouped != nil {
			proof = grouped[i]
		} else if ok {
			f.Protocol, f.Direction = "tcp", "outgoing"
			app, verified := m.proveWine(f)
			if app == b.App && verified != nil && verified.Socket.Cookie == b.Cookie {
				proof = verified
			}
		}
		if _, v, closed := m.current(); closed || v != version {
			// Only legacy single-row calls have acknowledged a prefix.
			// A grouped request is still entirely local at this point.
			if group == identity.MaxRuntimeObservationFlows {
				return 0, nil
			}
			return i, nil
		}
		if proof == nil {
			// Removing a binding also removes the old kernel observation.
			// Until another census, a failed proof cannot distinguish a
			// retired socket from an active one with unresolved ownership.
			m.mu.Lock()
			if m.snap.Version == version && !m.closed {
				m.snap.Gaps["wine_ownership_lost"]++
				m.tracking.unidentified++
				m.tracking.wineUnknown = true
			}
			m.mu.Unlock()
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
		if len(rows) == group || (grouped == nil && time.Since(start) >= 100*time.Millisecond) {
			break
		}
	}
	if len(rows) == 0 {
		return len(bindings), nil
	}
	_, err := call(t, map[string]any{"op": "renew_wine_group", "rows": rows})
	return len(rows), err
}

// A cursor is a scheduling position only. An edit discards the old round
// and every proof. Resume from the successor in the new kernel observation
// even if the previous socket has since disappeared.
type renewalCursor struct{ app, cookie string }

func renewalKey(b Binding) renewalCursor { return renewalCursor{b.App, b.Cookie} }

func (k renewalCursor) compare(other renewalCursor) int {
	if n := strings.Compare(k.app, other.app); n != 0 {
		return n
	}
	return strings.Compare(k.cookie, other.cookie)
}

func (k renewalCursor) order(rows []Binding) {
	slices.SortFunc(rows, func(a, b Binding) int { return renewalKey(a).compare(renewalKey(b)) })
	for i, b := range rows {
		if renewalKey(b).compare(k) > 0 {
			if i > 0 {
				slices.Reverse(rows[:i])
				slices.Reverse(rows[i:])
				slices.Reverse(rows)
			}
			return
		}
	}
}

// Keep each application's sockets together in a finite renewal round. The
// runtime can then share its image and server inspection within one frozen
// group even if the sockets were opened in alternating order. The sort key
// never participates in proof acceptance. Each row keeps its own deadline.
func groupRenewals(rows []Binding) {
	if len(rows) > identity.MaxRuntimeObservationFlows {
		slices.SortStableFunc(rows, func(a, b Binding) int {
			return strings.Compare(a.App, b.App)
		})
	}
}

// renewalProofs is all-or-nothing for framing. A failed proof for any member
// explicitly revokes that member. No missing row may borrow a sibling proof.
func (m *Manager) renewalProofs(bindings []Binding) []*wineProof {
	flows := make([]identity.Flow, len(bindings))
	for i, b := range bindings {
		f, ok := bindingFlow(b)
		if !ok || !b.Wine || b.Cookie == "" {
			return nil
		}
		f.Protocol, f.Direction = "tcp", "outgoing"
		flows[i] = f
	}
	start := monotonicNS()
	if start <= 0 {
		return nil
	}
	results := m.opts.WineBatch(flows)
	proofs := make([]*wineProof, len(bindings))
	var misses uint64
	for i, b := range bindings {
		if len(results) == len(flows) {
			app, p := wineLease(flows[i], results[i], start)
			if p != nil && app == b.App && p.Socket.Cookie == b.Cookie {
				proofs[i] = p
				continue
			}
		}
		misses++
	}
	m.mu.Lock()
	m.snap.Discovery.WineGroupCalls++
	m.snap.Discovery.WineGroupFlows += uint64(len(flows))
	m.snap.Discovery.WineGroupMisses += misses
	m.mu.Unlock()
	return proofs
}

// A discovery batch has at most MaxShapingBatch nominations. Never retain
// application identity, descriptor holders or Windows proofs across turns.
type wineCandidate struct {
	flow   identity.Flow
	cookie string
}
type wineDiscovery []wineCandidate

func (d *wineDiscovery) take(bound map[string]bool) []wineCandidate {
	var batch []wineCandidate
	for len(*d) > 0 && len(batch) < identity.MaxRuntimeObservationFlows {
		c := (*d)[0]
		*d = (*d)[1:]
		if !bound[c.cookie] {
			batch = append(batch, c)
		}
	}
	return batch
}

func (m *Manager) discoverWine(t transport, d *wineDiscovery, version uint64, width int, bound map[string]bool) {
	rows := d.take(bound)
	flows := make([]identity.Flow, len(rows))
	for i, r := range rows {
		flows[i] = r.flow
	}
	var answers []identity.Attribution
	start := monotonicNS()
	grouped := len(rows) > 1 && m.opts.WineBatch != nil && start > 0
	if grouped {
		answers = m.opts.WineBatch(flows)
	}
	var hints []hint
	var missed int
	for i, r := range rows {
		var app string
		var p *wineProof
		if !grouped {
			app, p = m.proveWine(r.flow)
		} else if len(answers) == len(rows) {
			app, p = wineLease(r.flow, answers[i], start)
		}
		if p == nil || p.Socket.Cookie != r.cookie {
			missed++
			continue
		}
		hints = append(hints, hint{flow: r.flow, app: app, cookie: r.cookie, wine: p})
	}
	m.mu.Lock()
	if grouped {
		m.snap.Discovery.WineGroupCalls++
		m.snap.Discovery.WineGroupFlows += uint64(len(rows))
		m.snap.Discovery.WineGroupMisses += uint64(missed)
	}
	stale := m.snap.Version != version || m.closed
	if !stale && missed > 0 {
		m.tracking.unidentified += missed
		m.tracking.wineUnknown = true
		m.snap.Gaps["unsupported_or_shared_discovery"] += uint64(missed)
	}
	m.mu.Unlock()
	if stale {
		return
	}
	n := m.bindGroup(t, hints, version, width)
	m.discovered(DiscoveryStats{EligibleCandidates: uint64(len(hints)), BindRequests: uint64(n)})
	m.mu.Lock()
	if m.snap.Version == version {
		m.tracking.winePending = len(*d)
	}
	m.mu.Unlock()
}

// The renewal schedule is one second. Spend at most its first half
// interleaving discovery. Always admit another discovery turn after the
// last group, even when every round overruns. Never move a lease deadline.
func renewalDebt(remaining int, untilNext time.Duration) bool {
	return remaining > 0 && untilNext <= 500*time.Millisecond
}
