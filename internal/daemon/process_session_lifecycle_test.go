package daemon

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
)

type sessionCase struct {
	*Engine
	p identity.Process
}

func newSessionCase(t *testing.T) *sessionCase {
	t.Helper()
	p, err := identity.Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	x := &sessionCase{New(time.Minute), p}
	t.Cleanup(x.CloseProcessTargets)
	x.Mode, x.LocalPeer = "host-enforcement", nil
	x.Zones, err = identity.NewNetworkZones([]string{"10.0.0.0/8"}, []string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	x.Resolve, x.ResolveBlockGroup = x.resolve, x.resolve
	return x
}
func (x *sessionCase) flow(i int) identity.Flow {
	f := groupFlow("udp", "outgoing", i)
	f.NetNS = x.p.NetNS
	return identity.WithQueueOutputInterface(f, 3)
}
func (x *sessionCase) resolve(f identity.Flow) identity.Attribution {
	a := groupFixture(f)
	a.Owners[0] = x.p
	a.Application = &a.Owners[0].Application
	a.Sockets[0].UID = x.p.UID
	a.Sockets[0].Inode = uint32(f.Local.Port())
	a.Sockets[0].Cookie = fmt.Sprintf("%016x", f.Local.Port())
	return a
}
func (x *sessionCase) preview(t *testing.T, v Event, action, addr, port string) Request {
	t.Helper()
	q := Request{Version: 1, Generation: x.Generation, ID: v.ID, Action: action, SessionMatch: &SessionMatch{Address: addr, Port: port}}
	review, err := x.previewSession(q, x.p.UID, x.administrator(x.p.UID))
	if err != nil {
		t.Fatal(v.State, v.Rule, err)
	}
	q.PreviewToken = review.Token
	return q
}
func (x *sessionCase) confirm(t *testing.T, q Request) *ProcessSession {
	t.Helper()
	v, rows, err := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID))
	if err != nil || len(rows) == 0 || rows[0].ID != q.ID {
		t.Fatal(rows, err)
	}
	return v
}
func (x *sessionCase) rule(action string) policy.Rule {
	return policy.Rule{ID: "scope", Schema: 2, Version: 1, Action: action, Executable: x.p.Application.Executable,
		Filter: policy.Filter{Application: x.p.Application.Key, Revision: x.p.Application.Revision, UID: x.p.UID, Protocol: "udp", Direction: "outgoing", RemoteAddress: "*"}}
}

func TestProcessSessionReplacementAndRevocation(t *testing.T) {
	for _, action := range []string{"allow", "block"} {
		t.Run(action, func(t *testing.T) {
			x := newSessionCase(t)
			_, s, _, _, m := wineGrantFixture(t)
			x.socketAuthorization = s
			clear(s.flows)
			f := x.flow(0)
			first := x.Observe(f, "udp")
			q := x.preview(t, first, action, "any", "any")
			l := x.confirm(t, q)
			expected := "allowed"
			if action == "block" {
				expected = "blocked"
			}
			var last Event
			for i := 1; i <= 500; i++ {
				g := x.flow(i)
				g.Remote = netip.AddrPortFrom(netip.MustParseAddr("10.0.0.3"), uint16(6000+i))
				last = x.Observe(g, "udp")
				if last.State != expected || last.Rule != sessionPrefix+l.ID || !last.historyOnly || last.capacity || last.decided != nil {
					t.Fatal(i, last.Rule, last.State, last.Reason)
				}
			}
			if len(s.flows)+len(m.values) != 0 || len(x.events) > x.Max || len(x.rules)+len(x.processLeases) != 0 {
				t.Fatal("unbounded state, persisted policy or socket acceleration")
			}
			guard := x.RetainedSessionGuard(first.ID)
			if guard == nil || !guard() {
				t.Fatal("missing session guard")
			}
			if action == "allow" && x.RetainedState(first.ID, first.Attribution.Fingerprint) != "allow" {
				t.Fatal("held request refused")
			}
			if err := x.revokeSession(l.ID, x.p.UID+1, false); err == nil {
				t.Fatal("foreign revocation")
			}
			if err := x.revokeSession(l.ID, x.p.UID, false); err != nil {
				t.Fatal(err)
			}
			if guard() || last.SessionLive() || x.RetainedState(first.ID, first.Attribution.Fingerprint) != "drop" {
				t.Fatal("live after revoke")
			}
			if v := x.Observe(last.Flow, "udp"); v.State != "awaiting-decision" {
				t.Fatal("same tuple outlived session", v.State)
			}
		})
	}
}

func TestProcessSessionScopedAskAndPolicy(t *testing.T) {
	x := newSessionCase(t)
	rule := x.rule("ask")
	rule.Filter.LocalPort = 45000
	x.rules = []policy.Rule{rule}
	first := x.Observe(x.flow(0), "udp")
	if first.Rule != rule.ID {
		t.Fatal(first.Rule)
	}
	x.confirm(t, x.preview(t, first, "allow", "any", "any"))
	if v := x.Observe(x.flow(1), "udp"); v.State != "awaiting-decision" {
		t.Fatal("ignored explicit local port")
	}
	g := x.flow(0)
	g.Remote = netip.MustParseAddrPort("10.0.0.7:3128")
	if v := x.Observe(g, "udp"); v.State != "allowed" {
		t.Fatal("matching remote", v.State)
	}
	for _, change := range []func(*identity.Flow){
		func(f *identity.Flow) { *f = identity.WithQueueOutputInterface(*f, 4) },
		func(f *identity.Flow) { f.Remote = netip.MustParseAddrPort("192.0.2.1:3128") },
		func(f *identity.Flow) { f.Local = netip.MustParseAddrPort("10.0.0.9:45000") },
		func(f *identity.Flow) { f.NetNS = "other" },
		func(f *identity.Flow) { f.Protocol = "tcp" },
		func(f *identity.Flow) { f.Direction = "incoming" },
	} {
		other := g
		change(&other)
		if v := x.Observe(other, "udp"); v.State == "allowed" {
			t.Fatal("broadened to", other)
		}
	}
	x.rules[0].Action = "block"
	if v := x.Observe(g, "udp"); v.State != "blocked" || v.Rule != rule.ID {
		t.Fatal("Block lost", v.State)
	}
	if err := x.SetRules(nil); err != nil || len(x.sessions) != 0 {
		t.Fatal("policy change did not retire permission", err)
	}
}

func TestProcessSessionConcurrencyAndOverlap(t *testing.T) {
	x := newSessionCase(t)
	v := x.Observe(x.flow(0), "udp")
	allow := x.preview(t, v, "allow", "current", "current")
	block := x.preview(t, v, "block", "current", "current")
	var wg sync.WaitGroup
	results := make(chan *ProcessSession, 2)
	for _, q := range []Request{allow, block} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, _, _ := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID))
			results <- l
		}()
	}
	wg.Wait()
	l, b := <-results, <-results
	if (l == nil) == (b == nil) || len(x.sessions) != 1 {
		t.Fatal("expected exactly one commit", l, b)
	}
	if l == nil {
		l = b
	}
	f := x.flow(1)
	f.Remote = netip.MustParseAddrPort("10.0.0.2:3128")
	other := x.Observe(f, "udp")
	if _, err := x.Decide(other.ID, "allow", ForAWhileScope, x.p.UID, false); err == nil {
		t.Fatal("timed permission replaced a session")
	}
	q := Request{ID: other.ID, Generation: x.Generation, Action: "allow", SessionMatch: &SessionMatch{"any", "any"}}
	if _, err := x.previewSession(q, x.p.UID, false); err == nil {
		t.Fatal("overlap accepted")
	}
	exact := x.confirm(t, x.preview(t, other, "allow", "current", "current"))
	if err := x.revokeSession(l.ID, x.p.UID, false); err != nil || len(x.sessions) != 1 {
		t.Fatal(err)
	}
	if got := x.Observe(f, "udp"); got.Rule != sessionPrefix+exact.ID {
		t.Fatal("unrelated permission retired")
	}
}

func TestProcessSessionRejectsDriftAtConfirmation(t *testing.T) {
	for name, change := range map[string]func(*sessionCase){
		"independent decision": func(x *sessionCase) {
			for _, v := range x.events {
				v.State = "blocked"
			}
		},
		"policy epoch":     func(x *sessionCase) { x.queuePolicyEpoch.Add(1) },
		"new block":        func(x *sessionCase) { x.rules = []policy.Rule{x.rule("block")} },
		"new ask":          func(x *sessionCase) { x.rules = []policy.Rule{x.rule("ask")} },
		"network revision": func(x *sessionCase) { x.Zones, _ = identity.NewNetworkZones(nil, []string{"10.0.0.0/8"}) },
		"expired":          func(x *sessionCase) { now := time.Now().Add(31 * time.Second); x.Now = func() time.Time { return now } },
	} {
		t.Run(name, func(t *testing.T) {
			x := newSessionCase(t)
			q := x.preview(t, x.Observe(x.flow(0), "udp"), "allow", "current", "current")
			x.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
				x.mu.Lock()
				change(x)
				x.mu.Unlock()
				return x.resolve(f)
			}
			if _, _, err := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID)); err == nil || len(x.sessions) != 0 {
				t.Fatal("stale confirmation committed")
			}
		})
	}
}

func TestProcessSessionReuseAndReplies(t *testing.T) {
	x := newSessionCase(t)
	f := x.flow(1)
	first := x.Observe(f, "udp")
	l := x.confirm(t, x.preview(t, first, "allow", "any", "any"))
	g := x.flow(2)
	if v := x.Observe(g, "udp"); v.State != "allowed" {
		t.Fatal("no session grant")
	}
	reply := g
	reply.Direction = "incoming"
	reply.NetworkScope = x.Zones.ClassifyFlow(reply)
	if _, ok := x.outgoingRightLocked(reply, x.resolve(g), x.Now()); !ok {
		t.Fatal("no exact response entitlement")
	}
	x.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
		a := x.resolve(f)
		a.Owners = append(a.Owners, identity.Process{PID: 123})
		a.Fingerprint = "shared"
		return a
	}
	if v := x.ObserveResolved(g, "udp", x.resolve(g)); v.State == "allowed" {
		t.Fatal("reused evidence authorized shared socket")
	}
	if v := x.RetainedState(first.ID, first.Attribution.Fingerprint); v != "drop" {
		t.Fatal("shared held packet received permission")
	}
	if err := x.revokeSession(l.ID, x.p.UID, false); err != nil {
		t.Fatal(err)
	}
	if _, ok := x.outgoingRightLocked(reply, x.resolve(g), x.Now()); ok {
		t.Fatal("orphaned return right")
	}
}

func TestProcessSessionTryHandoff(t *testing.T) {
	x := newSessionCase(t)
	x.TryResolve = func(f identity.Flow) (identity.Attribution, bool) { return x.resolve(f), true }
	next, ok := x.PrepareUDPBatch(x.flow(2), "udp", 4, false)
	if !ok {
		t.Fatal("pre-install batch")
	}
	x.confirm(t, x.preview(t, x.Observe(x.flow(1), "udp"), "allow", "current", "current"))
	x.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
		t.Fatal("blocking proof in general worker")
		return identity.Attribution{}
	}
	if _, ok := x.TryObserve(x.flow(1), "udp"); ok {
		t.Fatal("reused evidence did not defer")
	}
	if _, ok := x.PrepareUDPBatch(x.flow(2), "udp", 4, false); ok {
		t.Fatal("reused batch did not defer")
	}
	if v := next(); v.State != "blocked" || v.Rule != "unsafe-attribution" {
		t.Fatal(v.State, v.Rule)
	}
	other := x.flow(3)
	other.Remote = netip.AddrPortFrom(other.Remote.Addr(), 80)
	if _, ok := x.TryObserve(other, "udp"); !ok {
		t.Fatal("unrelated datagram deferred")
	}
}

// Pause confirmation at the exact boundary between installation and the
// unlocked, per-request revalidation pass. Never let a racing old dialog
// decide for an already covered request, nor rewrite a prior Once decision.
func TestProcessSessionSingleDecisionRace(t *testing.T) {
	for _, first := range []bool{false, true} {
		x := newSessionCase(t)
		seed := x.Observe(x.flow(1), "udp")
		second := x.Observe(x.flow(2), "udp")
		review := x.preview(t, seed, "block", "current", "current")
		once := func() error { _, err := x.Decide(second.ID, "allow", "once", x.p.UID, false); return err }
		if first {
			if err := once(); err != nil {
				t.Fatal(err)
			}
			x.confirm(t, review)
			if v := x.Observe(second.Flow, "udp"); v.State != "allowed" {
				t.Fatal("prior Once overwritten", v.Rule)
			}
			continue
		}
		l, ids, err := x.installSession(review, x.p.UID, x.administrator(x.p.UID))
		if err != nil || len(ids) != 1 || ids[0] != second.ID {
			t.Fatal(ids, err)
		}
		if err := once(); err == nil {
			t.Fatal("stale Once defeated process Block")
		}
		if !x.settleSessionMember(second.ID, l, x.p.UID, false) || x.RetainedState(second.ID, second.Attribution.Fingerprint) != "drop" {
			t.Fatal("second request failed to settle")
		}
		if v := x.Observe(second.Flow, "udp"); v.State != "blocked" || v.Rule != sessionPrefix+l.ID {
			t.Fatal(v.State, v.Rule)
		}
	}
}

func TestProcessSessionExpiryAndPartialVisibility(t *testing.T) {
	x := newSessionCase(t)
	now := time.Now()
	x.Now = func() time.Time { return now }
	r := x.rule("ask")
	r.Expires = now.Add(8 * time.Second)
	x.rules = []policy.Rule{r}
	f := x.flow(1)
	first := x.Observe(f, "udp")
	l := x.confirm(t, x.preview(t, first, "block", "current", "current"))
	pin := x.sessions[l.ID].session.pin
	if why := x.phaseVetoLocked(x.flow(2), identity.Attribution{}, now, true); why != "possible process session restriction" {
		t.Fatal("partial", why)
	}
	if why := x.phaseVetoLocked(x.flow(2), x.resolve(f), now, false); why != "restricted process session holder" {
		t.Fatal("known", why)
	}
	now = r.Expires
	x.pruneSessionsLocked(now)
	if pin.Alive() || len(x.sessions) != 0 || x.sessionActive.Load() {
		t.Fatal("expired permission remained active")
	}
	if v := x.Observe(f, "udp"); v.State != "awaiting-decision" {
		t.Fatal("expired session", v.State)
	}
}

// A runtime table can identify an endpoint before independent lifetime
// evidence becomes available. Model that transition here by withholding a
// pairing field without changing the socket fingerprint.
func TestProcessSessionNewEvidenceVeto(t *testing.T) {
	for _, tc := range []struct{ action, source string }{
		{"allow", "identity_changed"}, {"allow", "timeout"},
		{"block", "identity_changed"}, {"block", "timeout"},
	} {
		action, source := tc.action, tc.source
		x := newSessionCase(t)
		path := filepath.Join(t.TempDir(), "decisions.db")
		writer, err := decisionlog.Open(path, x.Generation, x.Mode, true)
		if err != nil {
			t.Fatal(err)
		}
		x.Decisions = writer
		t.Cleanup(func() {
			if x.Decisions != nil {
				x.Decisions.Close()
			}
		})
		first := x.Observe(x.flow(1), "udp")
		f := x.flow(2)
		old := x.resolve(f)
		old.Status = "unverified"
		x.Resolve = func(identity.Flow) identity.Attribution { return old }
		second := x.Observe(f, "udp")
		x.RecordPacketOutcome(second, VerdictHeld, nil)
		x.Resolve = x.resolve
		if second.State != "awaiting-decision" {
			t.Fatal(second.State)
		}
		q := x.preview(t, first, action, "current", "current")
		l, ids, err := x.installSession(q, x.p.UID, x.administrator(x.p.UID))
		if err != nil || len(ids) != 0 {
			t.Fatal(ids, err)
		}
		opposite := map[string]string{"allow": "block", "block": "allow"}[action]
		if _, err := x.Decide(second.ID, opposite, "once", x.p.UID, false); err == nil {
			t.Fatal("old dialog defeated a newly verified process permission")
		}
		if x.settleSessionMember(second.ID, l, x.p.UID, false) {
			t.Fatal("veto gave authority to old evidence")
		}
		if source == "timeout" {
			// expire() owns the original outcome at the exact boundary, even
			// when the same Observe replaces that expired entry immediately.
			x.Now = func() time.Time { return second.Deadline }
		}
		if v := x.Observe(f, "udp"); v.ID == second.ID || v.Rule != sessionPrefix+l.ID {
			t.Fatal(v.ID, v.Rule)
		}
		if got := x.RetainedState(second.ID, second.Attribution.Fingerprint); got != "drop" {
			t.Fatalf("weaker held packet: %s", got)
		}
		if err = writer.Close(); err != nil {
			t.Fatal(err)
		}
		x.Decisions = nil
		reader, err := decisionlog.Open(path, x.Generation, x.Mode, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reader.Close() })
		page, err := reader.Query(decisionlog.Query{}, x.p.UID, false)
		if err != nil {
			t.Fatal(err)
		}
		pending, final := 0, 0
		for _, row := range page.Records {
			if row.RequestID != second.ID {
				continue
			}
			switch row.Kind {
			case decisionlog.KindPending:
				pending++
			case decisionlog.KindFinal:
				final++
				if row.Decision == nil || row.Decision.Action != "block" || row.Decision.Source != source || row.Decision.LeaseID != "" {
					t.Fatal(row.Decision)
				}
			}
		}
		if pending != 1 || final != 1 {
			t.Fatalf("displaced request has %d pending and %d final records", pending, final)
		}
	}
}
