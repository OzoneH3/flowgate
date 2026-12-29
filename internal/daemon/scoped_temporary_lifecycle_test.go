package daemon

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/phasea"
	"flowgate/internal/policy"
	udp "flowgate/internal/temporaryudp"
)

func fixedRequest(v Event, subject, action string, seconds int64) Request {
	return Request{Version: 1, ID: v.ID, Operation: scopedPreview, DurationSeconds: seconds, Action: action, TemporaryMatch: &TemporaryMatch{Identity: subject, Protocol: "current", Address: "current", Port: "current", Network: "current"}}
}

func (x *sessionCase) reviewFixed(t *testing.T, q Request) Request {
	t.Helper()
	q.Generation = x.Generation
	r, err := x.previewSession(q, x.p.UID, x.administrator(x.p.UID))
	if err != nil {
		t.Fatal(err)
	}
	q.Operation, q.PreviewToken = scopedConfirm, r.Token
	return q
}

func TestScopedTemporaryDeadline(t *testing.T) {
	for _, seconds := range scopedDurations {
		t.Run(fmt.Sprint(seconds), func(t *testing.T) {
			x := newSessionCase(t)
			at := int64(time.Second)
			x.scopedClock = func() int64 { return at }
			now := time.Now()
			x.Now = func() time.Time { return now }
			f := x.flow(1)
			first := x.Observe(f, "udp")
			q := x.reviewFixed(t, fixedRequest(first, "process", "allow", seconds))
			at += int64(10 * time.Second)
			v := x.confirm(t, q)
			end := at + seconds*int64(time.Second)
			if *v.RemainingMS != seconds*1000 || !v.ExpiresAt.Equal(now.Add(time.Duration(seconds)*time.Second)) {
				t.Fatal(v)
			}
			guard := x.RetainedSessionGuard(q.ID)
			if guard == nil || !guard() {
				t.Fatal("no retained guard")
			}
			if err := x.listReads.publish(x.Engine); err != nil {
				t.Fatal(err)
			}
			old := x.listReads.published.Load()
			for _, delta := range []time.Duration{time.Second, 1} {
				at = end - int64(delta)
				send := x.Observe(x.flow(2), "udp")
				if send.Rule != sessionPrefix+v.ID || !send.SessionLive() || !guard() {
					t.Fatal("premature retirement")
				}
				if x.sessions[v.ID].session.temporary.end != end {
					t.Fatal("timer extended")
				}
			}
			// Advance only BOOTTIME. Neither wall clock nor packet traffic can renew it.
			at = end
			if guard() || x.RetainedState(first.ID, first.Attribution.Fingerprint) != "drop" {
				t.Fatal("expired retry admitted")
			}
			if snapshot, err := old.read(x.p.UID, false, now); err != nil || len(snapshot.Temporary) != 0 {
				t.Fatal("stale inventory", err)
			}
			for _, flow := range []identity.Flow{f, x.flow(2), x.flow(3)} {
				if retry := x.Observe(flow, "udp"); retry.State != "awaiting-decision" {
					t.Fatal("old tuple still authorized", retry.State, retry.Rule)
				}
			}
			x.pruneSessionsLocked(now)
			if len(x.sessions) != 0 || len(x.temporaryEnds) != 1 || x.temporaryEnds[0].ID != v.ID {
				t.Fatal(x.temporaryEnds)
			}
		})
	}
}

func TestScopedTemporaryTurnover(t *testing.T) {
	for _, subject := range []string{"process", "application"} {
		for _, action := range []string{"allow", "block"} {
			t.Run(subject+"/"+action, func(t *testing.T) {
				x := newSessionCase(t)
				q := fixedRequest(x.Observe(x.flow(0), "udp"), subject, action, 300)
				live := x.confirm(t, x.reviewFixed(t, q))
				want := map[string]string{"allow": "allowed", "block": "blocked"}[action]
				// Even a full inventory of non-evictable requests cannot charge
				// immediate scoped decisions against the prompt limit.
				for i := len(x.events); i < x.Max; i++ {
					x.events[fmt.Sprint(i)] = &Event{ID: fmt.Sprint(i), State: "awaiting-decision", Deadline: x.Now().Add(time.Minute)}
				}
				for i := 1; i <= 501; i++ {
					v := x.Observe(x.flow(i), "udp")
					if v.State != want || v.Rule != sessionPrefix+live.ID || v.capacity || v.decided != nil || !v.historyOnly || v.scopedTemporary == nil {
						t.Fatalf("%d: %s %s", i, v.State, v.Rule)
					}
				}
				if len(x.events) != x.Max || len(x.rules)+len(x.processLeases) != 0 || len(x.sessions) != 1 {
					t.Fatal("state grew or policy created")
				}
			})
		}
	}
}

func TestScopedTemporaryScope(t *testing.T) {
	for _, proto := range []string{"tcp", "udp", "both"} {
		for _, address := range []string{"current", "any"} {
			for _, port := range []string{"current", "any"} {
				for _, direction := range []string{"incoming", "outgoing"} {
					t.Run(proto+"/"+address+"/"+port+"/"+direction, func(t *testing.T) {
						x := newSessionCase(t)
						trigger := proto
						if trigger == "both" {
							trigger = "udp"
						}
						f := groupFlow(trigger, direction, 1)
						f.NetNS = x.p.NetNS
						if direction == "outgoing" {
							f = identity.WithQueueOutputInterface(f, f.Interface)
						}
						q := fixedRequest(x.Observe(f, trigger), "process", "block", 300)
						m := q.TemporaryMatch
						m.Protocol, m.Address, m.Port = proto, address, port
						live := x.confirm(t, x.reviewFixed(t, q))
						check := func(g identity.Flow, yes bool) {
							t.Helper()
							v := x.Observe(g, g.Protocol)
							if (v.Rule == sessionPrefix+live.ID) != yes {
								t.Fatalf("expected %v, got %s on %+v", yes, v.Rule, g)
							}
						}
						g := f
						if direction == "incoming" {
							g.Remote = netip.AddrPortFrom(g.Remote.Addr(), 45678)
						} else {
							g.Local = netip.AddrPortFrom(g.Local.Addr(), 45678)
						}
						check(g, true)
						g.Protocol = map[string]string{"udp": "tcp", "tcp": "udp"}[trigger]
						check(g, proto == "both")
						g = f
						g.Remote = netip.AddrPortFrom(netip.MustParseAddr("10.0.0.7"), g.Remote.Port())
						check(g, address == "any")
						g = f
						if direction == "incoming" {
							g.Local = netip.AddrPortFrom(g.Local.Addr(), 80)
						} else {
							g.Remote = netip.AddrPortFrom(g.Remote.Addr(), 80)
						}
						check(g, port == "any")
						g = f
						g.Direction = map[string]string{"outgoing": "incoming", "incoming": "outgoing"}[direction]
						check(g, false)
						g = f
						g.Remote = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), g.Remote.Port())
						check(g, false)
						s := x.sessions[live.ID].session
						g = s.flow
						g.Interface++
						if s.covers(g) {
							t.Fatal("interface widened")
						}
						g = s.flow
						g.Remote = netip.MustParseAddrPort("[2001:db8::3]:443")
						if s.covers(g) {
							t.Fatal("family widened")
						}
					})
				}
			}
		}
	}
}

func TestScopedTemporaryPolicy(t *testing.T) {
	x := newSessionCase(t)
	x.SaveRules = func([]policy.Rule) error { return nil }
	first := x.Observe(x.flow(1), "udp")
	q := fixedRequest(first, "application", "allow", 300)
	q.TemporaryMatch.Protocol = "both"
	v := x.confirm(t, x.reviewFixed(t, q))
	pin := x.sessions[v.ID].session.pin
	other := otherSessionRule(x, "block")
	x.publishSessionTestRules(t, other)
	if !pin.Alive() {
		t.Fatal("disjoint publication ended permission")
	}
	target := x.flow(2)
	target.Protocol = "tcp"
	if got := x.Observe(target, "syn"); got.Rule != sessionPrefix+v.ID {
		t.Fatal(got.Rule)
	}
	block := x.rule("block")
	block.Filter.Protocol = "tcp"
	x.publishSessionTestRules(t, other, block)
	if pin.Alive() || len(x.sessions) != 0 {
		t.Fatal("tcp restriction missed by union")
	}
	if got := x.Observe(target, "syn"); got.Rule != block.ID || got.State != "blocked" {
		t.Fatal(got.Rule)
	}
}

func TestScopedTemporaryPolicyCutoff(t *testing.T) {
	x := newSessionCase(t)
	now := time.Now()
	x.Now = func() time.Time { return now }
	at := int64(time.Second)
	x.scopedClock = func() int64 { return at }
	rule := x.rule("allow")
	rule.Filter.RemoteAddress = "10.0.0.7"
	rule.Expires = now.Add(8 * time.Second)
	x.rules = []policy.Rule{rule}
	q := fixedRequest(x.Observe(x.flow(0), "udp"), "process", "block", 300)
	q.TemporaryMatch.Address = "any"
	v := x.confirm(t, x.reviewFixed(t, q))
	if !v.PolicyExpiresAt.Equal(rule.Expires) || !v.ExpiresAt.Equal(rule.Expires) {
		t.Fatal("policy cutoff lost")
	}
	g := x.flow(2)
	g.Remote = netip.MustParseAddrPort("10.0.0.7:443")
	if got := x.Observe(g, "udp"); got.Rule != rule.ID || got.State != "allowed" {
		t.Fatal(got.Rule)
	}
	at += int64(8 * time.Second)
	if x.sessions[v.ID].session.pin.Alive() {
		t.Fatal("survived policy cutoff")
	}
}

type fixedGate struct {
	processReplyPlane
	active, proposal []udp.Scope
}

func (g *fixedGate) TemporaryUDP(string, udp.Request, string, udp.Principal) udp.Result {
	return udp.Result{}
}
func (g *fixedGate) TemporaryScopes(token string) []udp.Scope {
	if token == "" {
		return g.active
	}
	return g.proposal
}
func TestScopedTemporaryConflicts(t *testing.T) {
	x := newSessionCase(t)
	first := x.Observe(x.flow(1), "udp")
	second := x.Observe(x.flow(2), "udp")
	q := fixedRequest(first, "application", "allow", 300)
	g := &fixedGate{proposal: []udp.Scope{{Zone: "trusted", Port: 443, Protocol: "udp4"}}}
	prior := phasea.Live
	phasea.Live = g
	defer func() { phasea.Live = prior }()
	confirm := x.reviewFixed(t, q)
	g.active = g.proposal
	if _, _, err := x.confirmSession(confirm, x.p.UID, x.administrator(x.p.UID)); err == nil {
		t.Fatal("machine installed between review and commit")
	}
	g.active = nil
	live := x.confirm(t, x.reviewFixed(t, q))
	if !x.fixedConflictLocked(g, "token") {
		t.Fatal("machine confirmation allowed")
	}
	if _, err := x.newLeaseLocked(&second, second.Attribution, "block", x.Now(), time.Minute); err == nil {
		t.Fatal("conflicting broad lease")
	}
	if err := x.revokePermission(live.ID, x.p.UID, false, true); err != nil {
		t.Fatal(err)
	}
	l, err := x.newLeaseLocked(&second, second.Attribution, "block", x.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	x.storeLeaseLocked(l)
	if _, err := x.previewSession(q, x.p.UID, false); err == nil {
		t.Fatal("legacy overlap")
	}
}

func TestScopedTemporaryStaleAndClockErrors(t *testing.T) {
	for _, fail := range []string{"review", "clock", "action", "duration", "subject", "protocol", "counterpart", "network", "caller", "duplicate", "verdict", "restart", "identity"} {
		t.Run(fail, func(t *testing.T) {
			x := newSessionCase(t)
			at := int64(time.Second)
			x.scopedClock = func() int64 { return at }
			first := x.Observe(x.flow(1), "udp")
			q := x.reviewFixed(t, fixedRequest(first, "process", "allow", 30))
			uid := x.p.UID
			switch fail {
			case "review":
				at += int64(30 * time.Second)
			case "clock":
				at = 0
			case "action":
				q.Action = "block"
			case "duration":
				q.DurationSeconds = 60
			case "subject":
				q.TemporaryMatch.Identity = "application"
			case "protocol":
				q.TemporaryMatch.Protocol = "both"
			case "counterpart":
				q.Operation = "process-session-confirm"
				q.SessionMatch = &SessionMatch{"current", "current"}
			case "network":
				x.Zones, _ = identity.NewNetworkZones(nil, []string{"10.0.0.0/8"})
			case "caller":
				uid++
			case "identity":
				x.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
					a := x.resolve(f)
					a.Owners = append(a.Owners, x.p)
					return a
				}
			case "duplicate", "verdict", "restart":
				live := x.confirm(t, q)
				if fail != "duplicate" {
					pin := x.sessions[live.ID].session.pin
					guard := x.RetainedSessionGuard(q.ID)
					switch fail {
					case "restart":
						x.CloseProcessTargets()
					case "verdict":
						at = 0
					}
					if pin.Alive() || guard() {
						t.Fatal("permission survived")
					}
					at = int64(time.Second)
					if pin.Alive() {
						t.Fatal("permission revived")
					}
					return
				}
			}
			if _, _, err := x.confirmSession(q, uid, x.administrator(uid)); err == nil {
				t.Fatal("accepted stale or conflicting review")
			}
			if fail == "clock" {
				at = int64(time.Second)
				if _, _, err := x.confirmSession(q, uid, x.administrator(uid)); err == nil {
					t.Fatal("recovered a failed clock review")
				}
			}
		})
	}
}

func TestScopedTemporaryPartial(t *testing.T) {
	x := newSessionCase(t)
	first := x.Observe(x.flow(1), "udp")
	second := x.Observe(x.flow(2), "udp")
	q := x.reviewFixed(t, fixedRequest(first, "process", "block", 15))
	x.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
		a := x.resolve(f)
		if f.Local == second.Flow.Local {
			a.VisibilityComplete = false
		}
		return a
	}
	var missed []string
	_, done, err := x.confirmSessionWithReport(q, x.p.UID, x.administrator(x.p.UID), &missed)
	if err != nil || len(done) != 1 || done[0].ID != first.ID || len(missed) != 1 || missed[0] != second.ID {
		t.Fatal(err, done, missed)
	}
	if _, err := x.Decide(second.ID, "allow", "once", x.p.UID, x.administrator(x.p.UID)); err == nil {
		t.Fatal("stale Once defeated current permission")
	}
}

func TestScopedTemporaryIPv6(t *testing.T) {
	x := newSessionCase(t)
	x.Zones, _ = identity.NewNetworkZones([]string{"2001:db8::/32"}, nil)
	f := x.flow(1)
	f.Remote = netip.MustParseAddrPort("[2001:db8::1]:443")
	f.Local = netip.MustParseAddrPort("[2001:db8::2]:51000")
	q := fixedRequest(x.Observe(f, "udp"), "process", "allow", 60)
	q.TemporaryMatch.Address = "any"
	live := x.confirm(t, x.reviewFixed(t, q))
	f.Remote = netip.MustParseAddrPort("[2001:db8::3]:443")
	if v := x.Observe(f, "udp"); v.Rule != sessionPrefix+live.ID {
		t.Fatal(v.Rule)
	}
	f.Remote = netip.MustParseAddrPort("[2001:db8::3]:80")
	if v := x.Observe(f, "udp"); v.State != "awaiting-decision" {
		t.Fatal("permission expanded to other service")
	}
}
