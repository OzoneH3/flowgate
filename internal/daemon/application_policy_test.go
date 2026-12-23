package daemon

import (
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"fmt"
	"os"
	"testing"
	"time"
)

func appPolicyDraft(direction, action string) ObservedDraft {
	zero := uint16(0)
	expiry := time.Time{}
	return ObservedDraft{Direction: direction, Protocol: "*", Action: action, RemoteAddress: "*", LocalPort: &zero, RemotePort: &zero, Expires: &expiry, ApplicationPolicy: true}
}

func TestApplicationSetterBeyondLegacyRuleLimit(t *testing.T) {
	for _, count := range []int{255, 256, 1024} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			a, _, _, _ := observedAPI(t)
			old := requirePreview(t, a, appPolicyDraft("outgoing", "allow")).Rule
			old.Version, old.Priority = 7, 125
			expected := make(map[string]policy.Rule, count)
			rules := []policy.Rule{old}
			for i := 1; i < count; i++ {
				scoped := old
				scoped.ID, scoped.Filter.RemotePort = fmt.Sprintf("other-%03d", i), uint16(10000+i)
				rules = append(rules, scoped)
				expected[scoped.ID] = scoped
			}
			if err := a.s.Replace(rules); err != nil {
				t.Fatal(err)
			}
			if err := a.e.SetRules(rules); err != nil {
				t.Fatal(err)
			}

			deny := appPolicyDraft("outgoing", "block")
			p := requirePreview(t, a, deny)
			if p.Replaces == nil || *p.Replaces != (RuleVersionRef{old.ID, old.Version}) {
				t.Fatalf("wrong replacement: %+v", p.Replaces)
			}
			want := old
			want.Action, want.Version = "block", old.Version+1
			expected[old.ID] = want
			for _, replay := range []bool{false, true} {
				r := callResponse(a.path, saveRequest(a, p, deny))
				if r.Error != "" || r.Replayed != replay || r.SavedRule == nil || *r.SavedRule != want {
					t.Fatalf("replay=%v: saved %+v, error %s", replay, r.SavedRule, r.Error)
				}
			}
			stored, err := a.s.Load()
			if err != nil || len(stored) != count {
				t.Fatalf("reloaded %d rules: %v", len(stored), err)
			}
			for _, rule := range stored {
				if rule != expected[rule.ID] {
					t.Fatalf("unexpected stored rule: %+v", rule)
				}
			}

			// A new direction and a separately reviewed scoped rule can cross
			// the former ceiling without overwriting the earlier entries.
			for _, draft := range []ObservedDraft{appPolicyDraft("incoming", "allow"), observedDraft("incoming")} {
				create := requirePreview(t, a, draft)
				r := callResponse(a.path, saveRequest(a, create, draft))
				if create.Replaces != nil || r.Error != "" || r.SavedRule == nil {
					t.Fatalf("new rule: %s", r.Error)
				}
				expected[r.SavedRule.ID] = *r.SavedRule
			}
			got, err := a.s.Load()
			if err != nil || len(got) != count+2 {
				t.Fatalf("final inventory: %d rules, %v", len(got), err)
			}
			for _, r := range got {
				if r != expected[r.ID] {
					t.Fatalf("unexpected stored rule: %+v", r)
				}
			}
			if err := a.e.SetRules(got); err != nil {
				t.Fatal(err)
			}
			view, err := a.e.PolicyView(a.e.Generation, "", uint32(os.Getuid()), true, nil)
			if err != nil || len(view.RuleEligibility) != len(got) {
				t.Fatalf("policy metadata for %d rules: %d, %v", len(got), len(view.RuleEligibility), err)
			}
			if err := boundedPolicyResponse(view); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// NetLimiter Blocker: Application → Out → Allow means all outgoing connections of
// that application. An existing remembered single-destination rule must neither
// become the setter's target nor be widened or deleted.
func TestApplicationSetterNeverEditsScopedRule(t *testing.T) {
	a, _, _, _ := observedAPI(t)
	uid := uint32(os.Getuid())
	// 1. A remembered single-destination rule (as left by a prompt).
	scoped := observedDraft("outgoing")
	scoped.Action, scoped.Protocol, scoped.RemoteAddress = "allow", "udp", "173.194.160.2"
	port := uint16(443)
	scoped.RemotePort = &port
	sp := requirePreview(t, a, scoped)
	if r := callResponse(a.path, saveRequest(a, sp, scoped)); r.Error != "" {
		t.Fatal(r)
	}
	// 2. Application → Out → Allow creates the whole-application rule.
	d := appPolicyDraft("outgoing", "allow")
	p := requirePreview(t, a, d)
	if p.Replaces != nil || p.Rule.ID == sp.Rule.ID || p.Rule.Filter.Protocol != "*" || p.Rule.Filter.RemoteAddress != "*" || p.Rule.Filter.RemotePort != 0 || p.Rule.Filter.NetworkZone != "" {
		t.Fatalf("setter targeted/derived from the scoped rule: %+v", p)
	}
	if r := callResponse(a.path, saveRequest(a, p, d)); r.Error != "" {
		t.Fatal(r)
	}
	// 3. Application → Out → Deny updates that same rule in place.
	deny := appPolicyDraft("outgoing", "block")
	dp := requirePreview(t, a, deny)
	if dp.Replaces == nil || dp.Replaces.ID != p.Rule.ID || dp.Rule.ID != p.Rule.ID || dp.Rule.Version != 2 {
		t.Fatalf("existing application rule not updated in place: %+v", dp)
	}
	if r := callResponse(a.path, saveRequest(a, dp, deny)); r.Error != "" {
		t.Fatal(r)
	}
	rules := a.e.Rules(uid, false)
	if len(rules) != 2 {
		t.Fatalf("want scoped + application rule, got %d", len(rules))
	}
	for _, r := range rules {
		if r.ID == sp.Rule.ID && (r.Version != 1 || r.Filter != sp.Rule.Filter || r.Action != "allow") {
			t.Fatal("scoped rule changed", r)
		}
		if r.ID == p.Rule.ID && (r.Action != "block" || r.Version != 2) {
			t.Fatal("application rule not updated", r)
		}
	}
	// 4. Rule Status data: whole-application rule separate from scoped rules; In untouched.
	view := callResponse(a.path, Request{Version: 1, Operation: "policy-view", Generation: a.e.Generation}).PolicyView
	out := view.Applications[0].Outgoing
	if out.ApplicationRule == nil || out.ApplicationRule.ID != p.Rule.ID || out.ApplicationRule.Kind != "application" || out.ScopedRules != 1 || view.Applications[0].Incoming.ApplicationRule != nil {
		t.Fatalf("policy view: %+v", out)
	}
	// 5. A stale update (rule changed after preview) is refused, never blind.
	allow := appPolicyDraft("outgoing", "allow")
	stale := requirePreview(t, a, allow)
	again := requirePreview(t, a, appPolicyDraft("outgoing", "allow"))
	if r := callResponse(a.path, saveRequest(a, again, appPolicyDraft("outgoing", "allow"))); r.Error != "" {
		t.Fatal(r)
	}
	if r := callResponse(a.path, saveRequest(a, stale, allow)); r.ErrorCode != "policy_conflict" {
		t.Fatalf("stale update accepted: %+v", r)
	}
	// 6. A non-canonical draft cannot claim application_policy.
	bad := appPolicyDraft("outgoing", "allow")
	bad.Protocol = "tcp"
	if r := callResponse(a.path, previewRequest(a, bad)); r.ErrorCode != "invalid_request" {
		t.Fatalf("scoped application_policy accepted: %+v", r)
	}
}

// After a rule covering waiting requests is published they settle through the
// normal identity/policy path; uncovered ones keep their own deadline; Once
// never fans out.
func TestPolicyChangeSettlesCoveredPendingOnly(t *testing.T) {
	e, f, a, now := fixture()
	e.Timeout = time.Minute
	e.SaveRules = func([]policy.Rule) error { return nil }
	covered := e.Observe(f, "udp")
	other, _ := identity.ParseFlow("tcp", "incoming", "127.0.0.1:81", "127.0.0.1:9001")
	uncovered := e.Observe(other, "tcp")
	if covered.State != "awaiting-decision" || uncovered.State != "awaiting-decision" || covered.RequestGroup == "" {
		t.Fatal("setup", covered, uncovered)
	}
	twin, _ := identity.ParseFlow("udp", "incoming", "127.0.0.1:80", "127.0.0.1:9002")
	if v := e.Observe(twin, "udp"); v.RequestGroup != covered.RequestGroup || v.ID == covered.ID {
		t.Fatal("equivalent repeated requests not grouped", v.RequestGroup, covered.RequestGroup)
	}
	// Once on one request does not decide its equivalent twin.
	if _, err := e.Decide(covered.ID, "allow", "once", 1000, false); err != nil {
		t.Fatal(err)
	}
	if e.Observe(twin, "udp").State != "awaiting-decision" {
		t.Fatal("Once fanned out to an equivalent request")
	}
	// An application-wide UDP incoming Allow covers the twin but not the TCP request.
	r := policy.Rule{Schema: 2, ID: "user:app", Version: 1, Priority: 100, Action: "allow", Filter: policy.Filter{Application: a.Application.Key, Revision: a.Application.Revision, UID: 1000, Direction: "incoming", Protocol: "udp", RemoteAddress: "*"}}
	if err := e.SetRules([]policy.Rule{r}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Second)
	twinEvent := e.Observe(twin, "udp")
	if twinEvent.State != "allowed" || twinEvent.Rule != "user:app" {
		t.Fatalf("covered request not settled by rule: %+v", twinEvent)
	}
	if e.RetainedState(twinEvent.ID, twinEvent.Attribution.Fingerprint) != "allow" {
		t.Fatal("held packet of settled request not released")
	}
	if v := e.Observe(other, "tcp"); v.ID != uncovered.ID || v.State != "awaiting-decision" {
		t.Fatalf("uncovered request dropped or changed: %+v", v)
	}
}

// Remember chooses which properties the rule keeps (source application always).
func TestRememberFieldsWidenOnlyChosenProperties(t *testing.T) {
	e, f, _, _ := fixture()
	e.Timeout = time.Minute
	e.SaveRules = func([]policy.Rule) error { return nil }
	v := e.Observe(f, "udp")
	p, err := e.PreviewDecision(e.Generation, v.ID, "allow", "persistent", "any", e.Zones.Revision, 1000, false, RememberOptions{Fields: &RememberFields{}})
	if err != nil {
		t.Fatal(err)
	}
	g := p.Rule.Filter
	if g.Application != "app" || g.UID != 1000 || g.Direction != "incoming" || g.Protocol != "*" || g.RemoteAddress != "*" || g.LocalPort != 0 || ruleKind(g) != "application" || p.Summary == "" {
		t.Fatalf("application remember: %+v %q", g, p.Summary)
	}
	// Submitting different fields than reviewed is refused.
	if _, _, _, err = e.DecideReviewed(e.Generation, v.ID, "allow", "persistent", "any", e.Zones.Revision, p.Token, 1000, false); err == nil {
		t.Fatal("decision with different remember fields accepted")
	}
	if _, saved, _, err := e.DecideReviewed(e.Generation, v.ID, "allow", "persistent", "any", e.Zones.Revision, p.Token, 1000, false, RememberOptions{Fields: &RememberFields{}}); err != nil || saved.Filter != g {
		t.Fatal(err, saved)
	}
	// Destination-only remember keeps the address, any port/protocol; temporary duration bound.
	v2 := e.Observe(f, "udp")
	if v2.State != "allowed" {
		t.Fatal("application remember did not cover the following request", v2.State)
	}
	other, _ := identity.ParseFlow("tcp", "outgoing", "127.0.0.1:5000", "192.0.2.9:443")
	v3 := e.Observe(other, "tcp")
	p3, err := e.PreviewDecision(e.Generation, v3.ID, "block", "application", "any", e.Zones.Revision, 1000, false, RememberOptions{Fields: &RememberFields{Address: true}, DurationSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	h := p3.Rule.Filter
	if h.RemoteAddress != "192.0.2.9" || h.RemotePort != 0 || h.Protocol != "*" || p3.DurationSeconds != 600 || !p3.Rule.Expires.Equal(e.Now().Add(10*time.Minute)) {
		t.Fatalf("destination remember: %+v", p3)
	}
	if _, err := e.PreviewDecision(e.Generation, v3.ID, "block", "application", "any", e.Zones.Revision, 1000, false, RememberOptions{DurationSeconds: 5}); err == nil {
		t.Fatal("out-of-range duration accepted")
	}
}

// A waiting request whose attempt ended (identity gone) is finalized at
// re-evaluation instead of lingering as an undecidable prompt.
func TestPolicyChangeExpiresEndedAttempts(t *testing.T) {
	e, f, a, _ := fixture()
	e.Timeout = time.Minute
	v := e.Observe(f, "udp")
	a.Fingerprint = "socket closed and reused"
	if err := e.SetRules(nil); err != nil {
		t.Fatal(err)
	}
	for _, x := range e.List(1000, false) {
		if x.ID == v.ID && x.State == "awaiting-decision" {
			t.Fatal("ended attempt still actionable after policy change")
		}
	}
}

// Remember "Process" (NetLimiter dialog option) binds the remembered rule to the
// requesting instance; refused without one verified owner or with a zone.
func TestRememberProcessBindsRequestingInstance(t *testing.T) {
	e, f, a, _ := fixture()
	e.Timeout = time.Minute
	e.SaveRules = func([]policy.Rule) error { return nil }
	v := e.Observe(f, "udp")
	opts := RememberOptions{Fields: &RememberFields{Process: true}}
	if _, err := e.PreviewDecision(e.Generation, v.ID, "allow", "persistent", "any", e.Zones.Revision, 1000, false, opts); err == nil {
		t.Fatal("process remember without a verified single owner accepted")
	}
	self, err := identity.Inspect(os.Getpid())
	if err != nil {
		t.Skip("own process identity unavailable:", err)
	}
	// Use a fresh request with one socket and its verified process. Reusing
	// the incomplete fixture above made the winner check reject every Allow.
	e, f, a, _ = fixture()
	defer e.CloseProcessTargets()
	e.Timeout = time.Minute
	e.SaveRules = func([]policy.Rule) error { return nil }
	a.VisibilityComplete, a.Owners = true, []identity.Process{self}
	a.Sockets = []identity.Socket{{}}
	a.Application = &self.Application
	v2 := e.Observe(f, "udp")
	p, err := e.PreviewDecision(e.Generation, v2.ID, "allow", "persistent", "any", e.Zones.Revision, self.UID, false, opts)
	if code(err) == "unsupported_process" {
		t.Skip("process binding unsupported in this environment:", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if p.Rule.Filter.Process.IsZero() || p.Rule.Filter.Process.PID != os.Getpid() || p.Rule.Filter.RemoteAddress != "*" {
		t.Fatalf("process remember not bound to the requesting instance: %+v", p.Rule.Filter)
	}
	if _, err := e.PreviewDecision(e.Generation, v2.ID, "allow", "persistent", "local", e.Zones.Revision, self.UID, false, opts); err == nil {
		t.Fatal("process remember with zone accepted")
	}
	_, saved, replayed, err := e.DecideReviewed(e.Generation, v2.ID, p.Action, p.Scope, p.NetworkZone, p.ZoneRevision, p.Token, self.UID, false, opts)
	if err != nil || replayed || saved.Filter.Process != p.Rule.Filter.Process {
		t.Fatal("process binding changed after review", saved.Filter.Process, err)
	}
}

// A stored Ask rule prompts through the normal pending path and is recorded as
// the source; Once covers only its own lease; Remember interacts by weight/order.
func TestStoredAskLifecycle(t *testing.T) {
	e, f, a, now := fixture()
	e.Timeout = time.Minute
	e.SaveRules = func([]policy.Rule) error { return nil }
	ask := policy.Rule{Schema: 2, ID: "user:ask", Version: 3, Priority: 100, Action: "ask", Filter: policy.Filter{Application: a.Application.Key, Revision: a.Application.Revision, UID: 1000, Direction: "incoming", Protocol: "*", RemoteAddress: "*"}}
	if err := e.SetRules([]policy.Rule{ask}); err != nil {
		t.Fatal(err)
	}
	v := e.Observe(f, "udp")
	if v.State != "awaiting-decision" || v.Rule != ask.ID || v.AskRule == nil || v.AskRule.ID != ask.ID || v.AskRule.Version != 3 {
		t.Fatalf("Ask rule did not produce an attributed pending request: %+v", v)
	}
	// Once: this tuple's lease is honoured, the Ask rule stays, a new attempt prompts again.
	if _, err := e.Decide(v.ID, "allow", "once", 1000, false); err != nil {
		t.Fatal(err)
	}
	if again := e.Observe(f, "udp"); again.State != "allowed" {
		t.Fatalf("valid Once lease re-prompted: %+v", again)
	}
	other, _ := identity.ParseFlow("udp", "incoming", "127.0.0.1:80", "127.0.0.1:9100")
	v2 := e.Observe(other, "udp")
	if v2.State != "awaiting-decision" || v2.Rule != ask.ID || len(e.Rules(1000, false)) != 1 || e.Rules(1000, false)[0].Action != "ask" {
		t.Fatalf("Once replaced the Ask rule or covered an independent attempt: %+v", v2)
	}
	// Outgoing is independent of an incoming Ask rule.
	out, _ := identity.ParseFlow("udp", "outgoing", "127.0.0.1:5000", "127.0.0.1:9000")
	if o := e.Observe(out, "udp"); o.Rule == ask.ID {
		t.Fatal("incoming Ask applied to outgoing")
	}
	// Narrow Remember (address only) beats the Ask rule at equal weight for its address only.
	*now = now.Add(time.Second)
	p, err := e.PreviewDecision(e.Generation, v2.ID, "allow", "persistent", "any", e.Zones.Revision, 1000, false, RememberOptions{Fields: &RememberFields{Address: true, Port: true, Protocol: true}})
	if err != nil {
		t.Fatal("narrow remember against broader Ask refused:", err)
	}
	if p.Replaces != nil {
		t.Fatal("narrow remember replaced the Ask rule")
	}
	if _, _, _, err := e.DecideReviewed(e.Generation, v2.ID, "allow", "persistent", "any", e.Zones.Revision, p.Token, 1000, false, RememberOptions{Fields: &RememberFields{Address: true, Port: true, Protocol: true}}); err != nil {
		t.Fatal(err)
	}
	third, _ := identity.ParseFlow("udp", "incoming", "127.0.0.1:81", "127.0.0.2:9200")
	v3 := e.Observe(third, "udp")
	if v3.State != "awaiting-decision" || v3.Rule != ask.ID {
		t.Fatalf("narrow remember widened beyond its address: %+v", v3)
	}
	// Application-only Remember replaces the Ask rule itself (exposed) and settles waiting requests.
	twin, _ := identity.ParseFlow("udp", "incoming", "127.0.0.1:82", "127.0.0.3:9300")
	waiting := e.Observe(twin, "udp")
	app := RememberOptions{Fields: &RememberFields{}}
	p3, err := e.PreviewDecision(e.Generation, v3.ID, "allow", "persistent", "any", e.Zones.Revision, 1000, false, app)
	if err != nil || p3.Replaces == nil || p3.Replaces.ID != ask.ID || p3.Rule.Action != "allow" || p3.Rule.Version != 4 {
		t.Fatalf("application remember did not replace the Ask rule: %+v %v", p3, err)
	}
	if _, _, _, err := e.DecideReviewed(e.Generation, v3.ID, "allow", "persistent", "any", e.Zones.Revision, p3.Token, 1000, false, app); err != nil {
		t.Fatal(err)
	}
	if w := e.Observe(twin, "udp"); w.ID != waiting.ID || w.State != "allowed" {
		t.Fatalf("waiting request not settled by the replacement: %+v", w)
	}
}

// A Remember that a higher-ranked Ask would still override is refused, not
// reported as success. (Weight-4 process Ask needs a live pinned instance; an
// explicit legacy priority above the remembered rule gives the same ranking.)
func TestRememberRefusedWhenAskStillWins(t *testing.T) {
	e, f, a, _ := fixture()
	e.Timeout = time.Minute
	e.SaveRules = func([]policy.Rule) error { return nil }
	hi := policy.Rule{Schema: 2, ID: "user:hiask", Version: 1, Priority: 500, Action: "ask", Filter: policy.Filter{Application: a.Application.Key, Revision: a.Application.Revision, UID: 1000, Direction: "incoming", Protocol: "udp", RemoteAddress: "*"}}
	if err := e.SetRules([]policy.Rule{hi}); err != nil {
		t.Fatal(err)
	}
	v := e.Observe(f, "udp")
	if _, err := e.PreviewDecision(e.Generation, v.ID, "allow", "persistent", "any", e.Zones.Revision, 1000, false, RememberOptions{Fields: &RememberFields{Address: true}}); err == nil {
		t.Fatal("ineffective remember accepted while a higher-ranked Ask still wins")
	}
}

// Ask through the application setter: persisted, summarised as the app's own rule.
func TestApplicationSetterAsk(t *testing.T) {
	a, _, _, _ := observedAPI(t)
	d := appPolicyDraft("outgoing", "ask")
	p := requirePreview(t, a, d)
	r := callResponse(a.path, saveRequest(a, p, d))
	if r.Error != "" || r.SavedRule.Action != "ask" {
		t.Fatal(r)
	}
	view := callResponse(a.path, Request{Version: 1, Operation: "policy-view", Generation: a.e.Generation}).PolicyView
	out := view.Applications[0].Outgoing
	if out.ApplicationRule == nil || out.ApplicationRule.Action != "ask" || out.Configured != "uniform" || out.Action != "ask" {
		t.Fatalf("Ask not shown as the application's own rule: %+v", out)
	}
	caps := callResponse(a.path, Request{Version: 1, Operation: "list"}).Capabilities
	found := false
	for _, c := range caps {
		found = found || c == StoredAskCapability
	}
	if !found {
		t.Fatal("stored-ask-v1 not advertised")
	}
}

func TestTemporaryRememberRestoresExactAskAtExpiry(t *testing.T) {
	for _, action := range []string{"allow", "block"} {
		t.Run(action, func(t *testing.T) {
			e, flow, a, now := fixture()
			a.Application.Executable = "/fixture/program"
			a.Application.Kind = "native"
			a.Application.Key = identity.ApplicationKey(1000, *a.Application)
			e.SaveRules = func([]policy.Rule) error { return nil }
			ask := policy.Rule{Schema: 2, ID: "user:ask", Version: 3, Priority: 135,
				Action: "ask", Created: now.Add(-time.Hour), Executable: a.Application.KeyPath(),
				Filter: policy.Filter{Application: a.Application.Key, Revision: a.Application.Revision, UID: 1000,
					Direction: "incoming", Protocol: "*", RemoteAddress: "*"}}
			if err := e.SetRules([]policy.Rule{ask}); err != nil {
				t.Fatal(err)
			}
			request := e.Observe(flow, "udp")
			opts := RememberOptions{Fields: &RememberFields{}, DurationSeconds: 60}
			preview, err := e.PreviewDecision(e.Generation, request.ID, action, "application", "any", e.Zones.Revision, 1000, false, opts)
			if err != nil || preview.Replaces != nil || preview.Rule.ID == ask.ID || preview.Rule.Priority != ask.Priority {
				t.Fatalf("temporary Remember must preserve the original Ask: %+v %v", preview, err)
			}
			_, saved, _, err := e.DecideReviewed(e.Generation, request.ID, action, "application", "any", e.Zones.Revision, preview.Token, 1000, false, opts)
			if err != nil {
				t.Fatal(err)
			}
			rules := e.Rules(1000, false)
			if len(rules) != 2 {
				t.Fatalf("expected temporary choice and original Ask, got %+v", rules)
			}
			if got := e.ruleLocked(ask.ID); got == nil || *got != ask {
				t.Fatalf("original Ask changed: %+v", got)
			}
			if err := e.SetRules(rules); err != nil || len(e.Rules(1000, false)) != 2 {
				t.Fatalf("loading the saved rules removed the fallback: %v", err)
			}
			if got := e.canonicalPolicyRuleLocked(ask, *a.Application); got == nil || got.ID != saved.ID {
				t.Fatalf("quick setter must target the current override: %+v", got)
			}
			for _, tc := range []struct {
				offset     time.Duration
				action, id string
			}{{-time.Nanosecond, action, saved.ID}, {0, "ask", ask.ID}, {time.Second, "ask", ask.ID}} {
				got, id, _ := policy.Evaluate(e.Rules(1000, false), flow, *a, saved.Expires.Add(tc.offset))
				if got != tc.action || id != tc.id {
					t.Fatalf("offset %s: got %s/%s; want %s/%s", tc.offset, got, id, tc.action, tc.id)
				}
			}
			*now = saved.Expires
			if got := e.canonicalPolicyRuleLocked(ask, *a.Application); got == nil || got.ID != ask.ID {
				t.Fatalf("quick setter must return to the original Ask: %+v", got)
			}
			if got := summaryFor(PolicyIdentity{Key: a.Application.Key, Revision: a.Application.Revision, UID: 1000},
				"incoming", e.Mode, nil, e.Rules(1000, false), *now, *a.Application).ApplicationRule; got == nil || got.ID != ask.ID {
				t.Fatalf("policy view must return to the original Ask: %+v", got)
			}
		})
	}
}
