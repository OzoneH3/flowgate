package daemon

import (
	"errors"
	"net/netip"
	"sync"
	"testing"

	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"flowgate/internal/uploadshape"
)

func otherSessionRule(x *sessionCase, action string) policy.Rule {
	r := x.rule(action)
	r.ID = "other:" + action
	r.Executable = "/opt/other-" + action
	r.Filter.Application = identity.ApplicationKey(x.p.UID, identity.Application{Kind: "native", Executable: r.Executable})
	return r
}

func TestProcessSessionIndependentEdits(t *testing.T) {
	for _, action := range []string{"allow", "block"} {
		t.Run(action, func(t *testing.T) {
			x := newSessionCase(t)
			x.SaveRules = func([]policy.Rule) error { return nil }
			trigger := x.rule("ask")
			x.rules = []policy.Rule{trigger}
			v := x.Observe(x.flow(1), "udp")
			l := x.confirm(t, x.preview(t, v, action, "any", "any"))
			guard := x.RetainedSessionGuard(v.ID)
			if guard == nil || !guard() {
				t.Fatal("missing initial retained guard")
			}
			original := x.sessions[l.ID]
			epoch := x.QueuePolicyEpoch()
			check := func(err error) {
				t.Helper()
				if err != nil || x.sessions[l.ID] != original || !x.sessionActive.Load() || !original.session.pin.Alive() {
					t.Fatal("unrelated edit retired permission", err)
				}
				if x.QueuePolicyEpoch() == epoch || guard() || x.RetainedState(v.ID, v.Attribution.Fingerprint) != "drop" {
					t.Fatal("retained verdict survived an epoch change")
				}
				epoch = x.QueuePolicyEpoch()
				if got := x.Observe(x.flow(2), "udp"); got.Rule != sessionPrefix+l.ID {
					t.Fatal("new proof did not find original permission", got.State, got.Rule)
				}
			}
			allow, block, ask := otherSessionRule(x, "allow"), otherSessionRule(x, "block"), otherSessionRule(x, "ask")
			tcp := x.rule("block")
			tcp.ID, tcp.Filter.Protocol = "same-app-tcp", "tcp"
			check(x.SetRules([]policy.Rule{allow, trigger}))
			check(x.SetRules([]policy.Rule{allow, trigger, block, ask}))
			check(x.SetRules([]policy.Rule{block, trigger, ask, allow}))
			check(x.SetRules([]policy.Rule{block, trigger, ask, allow, tcp}))
			ask.Priority++
			_, _, err := x.EditRule(ask.ID, "", &ask.Version, ask, x.p.UID, true, true)
			check(err)
			check(x.ChangeRule(x.Generation, allow.ID, "disable", &allow.Version, x.p.UID, true))
			_, err = x.DeleteRule(x.Generation, block.ID, &block.Version, x.p.UID, true)
			check(err)
			// A version bump on the actual Ask is never disjoint.
			_, _, err = x.EditRule(trigger.ID, "", &trigger.Version, trigger, x.p.UID, true, true)
			if err != nil || len(x.sessions) != 0 || original.session.pin.Alive() {
				t.Fatal("changed Ask retained authority", err)
			}
			if got := x.Observe(x.flow(2), "udp"); got.State != "awaiting-decision" {
				t.Fatal("same tuple did not return to Ask", got.Rule)
			}
		})
	}
}

func TestProcessSessionWildcardPolicy(t *testing.T) {
	for _, name := range []string{"add block", "remove restriction", "retarget away", "retarget here", "remove ask", "replace ask", "conflict", "zone-wide"} {
		t.Run(name, func(t *testing.T) {
			x := newSessionCase(t)
			trigger, restriction := x.rule("ask"), x.rule("block")
			restriction.ID, restriction.Priority, restriction.Filter.RemoteAddress = "restriction", 100, "10.0.0.7"
			other := otherSessionRule(x, "block")
			other.ID = restriction.ID
			before, next := []policy.Rule{trigger}, []policy.Rule{trigger}
			switch name {
			case "add block":
				next = append(next, restriction)
			case "remove restriction":
				before = append(before, restriction)
			case "retarget away":
				before, next = append(before, restriction), append(next, other)
			case "retarget here":
				before, next = append(before, other), append(next, restriction)
			case "remove ask":
				next = nil
			case "replace ask":
				next[0].ID = "replacement"
			case "conflict":
				restriction.Action, restriction.Priority, restriction.Filter.RemoteAddress = "ask", -10, "10.0.0.0/8"
				before, next = append(before, restriction), append(next, restriction)
				next[1].Version++
			case "zone-wide":
				restriction.Schema, restriction.Executable = 4, ""
				restriction.Filter = policy.Filter{AllPrograms: true, AllUIDs: true, NetworkZone: "local", Protocol: "*", Direction: "outgoing"}
				next = append(next, restriction)
			}
			if err := x.SetRules(before); err != nil {
				t.Fatal(err)
			}
			l := x.confirm(t, x.preview(t, x.Observe(x.flow(0), "udp"), "allow", "any", "any"))
			pin := x.sessions[l.ID].session.pin
			if err := x.SetRules(next); err != nil || len(x.sessions) != 0 || pin.Alive() {
				t.Fatal("potentially overlapping edit retained permission", err)
			}
			g := x.flow(1)
			g.Remote = netip.MustParseAddrPort("10.0.0.7:3128")
			v := x.Observe(g, "udp")
			if v.State == "allowed" || (name == "add block" || name == "retarget here") && v.State != "blocked" {
				t.Fatal("wrong outcome after policy edit", v.Rule, v.State)
			}
			if err := x.SetRules(before); err != nil || len(x.sessions) != 0 {
				t.Fatal("restoring policy resurrected a permission", err)
			}
		})
	}
}

func TestProcessSessionSelectivePublication(t *testing.T) {
	x := newSessionCase(t)
	f := []identity.Flow{x.flow(0), x.flow(1), x.flow(2)}
	f[1].Remote = netip.MustParseAddrPort("10.0.0.3:443")
	f[2].Remote = netip.MustParseAddrPort("10.0.0.2:3128")
	var sessions []*ProcessSession
	for _, flow := range f {
		sessions = append(sessions, x.confirm(t, x.preview(t, x.Observe(flow, "udp"), "allow", "current", "current")))
	}
	r := x.rule("block")
	r.Filter.RemoteAddress, r.Filter.RemotePort = f[0].Remote.Addr().String(), f[0].Remote.Port()
	publish := func() error {
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.publishRulesLocked([]policy.Rule{r})
	}
	x.SaveRules = func([]policy.Rule) error { return errors.New("injected") }
	if publish() == nil || len(x.sessions) != 3 || len(x.rules) != 0 {
		t.Fatal("failed transaction changed policy or permissions")
	}
	x.SaveRules = func([]policy.Rule) error { return nil }
	if err := publish(); err != nil || len(x.sessions) != 2 || x.sessions[sessions[0].ID] != nil {
		t.Fatal("expected only the first permission retired", err)
	}
	for i, flow := range f {
		v := x.Observe(flow, "udp")
		if i == 0 && v.State != "blocked" || i > 0 && v.Rule != sessionPrefix+sessions[i].ID {
			t.Fatal("incorrect scope", i, v.Rule, v.State)
		}
	}
	zones, err := identity.NewNetworkZones(nil, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if err := x.PublishNetworkZones(zones, func() {}); err != nil || x.sessionActive.Load() || len(x.sessions) != 0 {
		t.Fatal("network transition retained permissions", err)
	}
}

func TestProcessSessionPublicationDuringConfirm(t *testing.T) {
	x := newSessionCase(t)
	x.SaveRules = func([]policy.Rule) error { return nil }
	v := x.Observe(x.flow(0), "udp")
	q := x.preview(t, v, "allow", "any", "any")
	pin := x.sessionReviews[q.PreviewToken].lease.session.pin
	if x.blockScopeLocked(&v, v.Attribution) == "" {
		t.Fatal("fixture not eligible for grouped decisions")
	}
	x.ResolveBlockGroup = func(f identity.Flow) identity.Attribution {
		x.mu.Lock()
		defer x.mu.Unlock()
		if err := x.publishRulesLocked([]policy.Rule{otherSessionRule(x, "ask")}); err != nil {
			t.Fatal(err)
		}
		return x.resolve(f)
	}
	if _, _, err := x.confirmSession(q, x.p.UID, x.administrator(x.p.UID)); err == nil ||
		len(x.sessions)+len(x.sessionReviews) != 0 || pin.Alive() || x.blockScopeLocked(&v, v.Attribution) != "" {
		t.Fatal("stale confirmation or group survived disjoint edit")
	}
}

func TestProcessSessionConcurrentEdits(t *testing.T) {
	x := newSessionCase(t)
	l := x.confirm(t, x.preview(t, x.Observe(x.flow(0), "udp"), "allow", "any", "any"))
	r := otherSessionRule(x, "block")
	var workers sync.WaitGroup
	edit := func() {
		defer workers.Done()
		for i := range 12 {
			r.Priority = i
			if err := x.SetRules([]policy.Rule{r}); err != nil {
				t.Error(err)
			}
		}
	}
	workers.Add(1)
	go edit()
	for i := range 12 {
		if v := x.Observe(x.flow(i), "udp"); v.Rule != sessionPrefix+l.ID {
			t.Fatal("permission lost during edits", i, v.State, v.Rule)
		}
	}
	workers.Wait()
	workers.Add(1)
	go edit()
	err := x.revokeSession(l.ID, x.p.UID, false)
	workers.Wait()
	if err != nil || len(x.sessions) != 0 || x.Observe(x.flow(0), "udp").State != "awaiting-decision" {
		t.Fatal("revoke lost to publication", err)
	}
}

func TestProcessSessionPolicyDependencies(t *testing.T) {
	s := sessionBinding{flow: groupFlow("udp", "outgoing", 0), view: ProcessSession{
		Direction: "outgoing", Protocol: "udp", RemoteAddress: "10.0.0.2", ServicePort: 443, Application: "root-key",
	}}
	base := policy.Rule{ID: "base", Filter: policy.Filter{
		Direction: "outgoing", Protocol: "*", Application: "root-key", Revision: "stamp",
	}}
	for name, modify := range map[string]func(*policy.Rule){
		"ephemeral local port": func(r *policy.Rule) { r.Filter.LocalPort = 12345 },
		"CIDR":                 func(r *policy.Rule) { r.Filter.RemoteAddress = "10.0.0.0/8" },
		"mapped":               func(r *policy.Rule) { r.Filter.RemoteAddress = "::ffff:10.0.0.2" },
		"zone":                 func(r *policy.Rule) { r.Filter.AllPrograms, r.Filter.Application = true, "" },
		"global":               func(r *policy.Rule) { r.Filter.AllPrograms, r.Filter.AllUIDs, r.Filter.Application = true, true, "" },
		"preset":               func(r *policy.Rule) { r.Preset, r.Filter.Application = &policy.Preset{}, "" },
		"process":              func(r *policy.Rule) { r.Filter.Process.PID = 123 },
		"disabled":             func(r *policy.Rule) { r.Disabled = true },
		"paired root":          func(r *policy.Rule) { r.RootApplication, r.Filter.Application = "root-key", "user-key" },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			modify(&r)
			if s.unchangedPolicy(nil, []policy.Rule{r}) || s.unchangedPolicy([]policy.Rule{r}, nil) {
				t.Fatal("addition or removal incorrectly classed as independent")
			}
		})
	}
	// A shared rule and its non-shared superseder have the same original
	// application key. Removing the latter could restore the former.
	shared := base
	shared.Filter.UID, shared.Filter.Application = 1234, "user-key"
	shared.RootApplication, shared.ShareWithRoot = "root-key", true
	shared.Executable = "/opt/program"
	newer := shared
	newer.ID, newer.RootApplication, newer.ShareWithRoot, newer.Disabled = "new", "", false, true
	newer.Created = shared.Created.Add(1)
	if !newer.FollowsUpdates() || newer.ProgramScope() != shared.ProgramScope() ||
		s.unchangedPolicy([]policy.Rule{shared, newer}, []policy.Rule{shared}) {
		t.Fatal("non-shared superseder of inherited rule ignored")
	}
	s.view.Protocol = "tcp"
	endpoint := policy.Rule{NetworkEndpoint: true, Schema: policy.NetworkEndpointSchema, ID: "endpoint", Action: "block", Priority: 100,
		Filter: policy.Filter{AllPrograms: true, AllUIDs: true, Direction: "outgoing", Protocol: "tcp", RemoteAddress: "10.0.0.2", RemotePort: 443}}
	if err := endpoint.Validate(); err != nil || s.unchangedPolicy(nil, []policy.Rule{endpoint}) {
		t.Fatal("missed endpoint", err)
	}
	s.view.Direction, base.Filter.Direction = "incoming", "incoming"
	base.Filter.RemotePort = 12345
	if s.unchangedPolicy(nil, []policy.Rule{base}) {
		t.Fatal("remote ephemeral port excluded an incoming rule")
	}
}

func TestProcessSessionRememberPublication(t *testing.T) {
	x := newSessionCase(t)
	x.SaveRules = func([]policy.Rule) error { return nil }
	first := x.Observe(x.flow(0), "udp")
	l := x.confirm(t, x.preview(t, first, "allow", "any", "any"))
	guard := x.RetainedSessionGuard(first.ID)
	f := x.flow(1)
	f.Protocol = "tcp"
	trigger := x.Observe(f, "tcp")
	epoch := x.QueuePolicyEpoch()
	result, err := x.Decide(trigger.ID, "allow", "application", x.p.UID, false)
	if err != nil || result.State != "allowed" || x.RetainedState(trigger.ID, trigger.Attribution.Fingerprint) != "allow" {
		t.Fatal("Remember did not release its own held packet", err, result.State)
	}
	if x.QueuePolicyEpoch() == epoch || guard == nil || guard() || x.RetainedState(first.ID, first.Attribution.Fingerprint) != "drop" {
		t.Fatal("Remember preserved a prior session verdict")
	}
	if x.Observe(x.flow(2), "udp").Rule != sessionPrefix+l.ID {
		t.Fatal("Remember retired an independent session")
	}
}

// Keep shaping separate even when its configuration changes while an Ask
// overlay is installed. Exercise daemon routing without invoking a controller.
type sessionShapeStub struct {
	uploadshape.Service
	calls int
}

func (s *sessionShapeStub) Configure(uint64, uploadshape.Config) (uploadshape.Snapshot, error) {
	s.calls++
	return uploadshape.Snapshot{}, nil
}

func (s *sessionShapeStub) Offer(identity.Flow, identity.Attribution) {}

func TestProcessSessionIndependentShaping(t *testing.T) {
	x := newSessionCase(t)
	l := x.confirm(t, x.preview(t, x.Observe(x.flow(0), "udp"), "allow", "any", "any"))
	stub := &sessionShapeStub{}
	x.UploadShaping = stub
	epoch := x.QueuePolicyEpoch()
	for i, cap := range []uploadshape.Cap{
		{Application: x.p.Application.Key, UID: x.p.UID, BitsPerSecond: 1000000},
		{Application: otherSessionRule(x, "allow").Filter.Application, UID: x.p.UID, TrafficPriority: "high"},
	} {
		version := uint64(i + 1)
		_, err := x.uploadRequest(Request{Operation: "upload-configure", Generation: x.Generation, ExpectedVersion: &version,
			UploadConfig: &uploadshape.Config{Schema: 4, Caps: []uploadshape.Cap{cap}}}, true, false)
		if err != nil || stub.calls != i+1 || x.QueuePolicyEpoch() != epoch || x.Observe(x.flow(i+1), "udp").Rule != sessionPrefix+l.ID {
			t.Fatal("shaping mutation affected authorization", err)
		}
	}
}
