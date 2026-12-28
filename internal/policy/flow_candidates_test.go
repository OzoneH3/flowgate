package policy

import (
	"flowgate/internal/identity"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestFlowCandidatesPreserveVerdictsAndProgramReplacement(t *testing.T) {
	now := time.Unix(1700000000, 0)
	app := identity.Application{Kind: "native", Executable: "/synthetic/app-a", Revision: "new"}
	app.Key = identity.ApplicationKey(1000, app)
	a := identity.Attribution{Application: &app, Owners: []identity.Process{{UID: 1000}}}
	var rules []Rule
	for _, direction := range []string{"incoming", "outgoing"} {
		for _, protocol := range []string{"*", "tcp", "udp"} {
			for _, port := range []uint16{0, 53, 443} {
				for _, action := range []string{"allow", "block", "ask"} {
					r := Rule{ID: fmt.Sprintf("%s-%s-%d-%s", direction, protocol, port, action), Schema: 2, Executable: app.Executable, Action: action, Created: now.Add(-time.Hour), Filter: Filter{Application: app.Key, Revision: "old", UID: 1000, Direction: direction, Protocol: protocol, RemotePort: port}}
					rules = append(rules, r)
					newer := r
					newer.ID += "-new-disabled"
					newer.Created = now.Add(-time.Minute)
					newer.Disabled = action == "allow"
					if !newer.FollowsUpdates() {
						t.Fatal("fixture must exercise update-following precedence")
					}
					rules = append(rules, newer)
				}
			}
		}
	}
	for _, direction := range []string{"incoming", "outgoing"} {
		for _, protocol := range []string{"tcp", "udp"} {
			for _, port := range []uint16{53, 443, 9999} {
				f, _ := identity.ParseFlow(protocol, direction, "192.0.2.1:40000", fmt.Sprintf("198.51.100.1:%d", port))
				for _, localhost := range []bool{false, true} {
					probe := func(identity.Flow) bool { return localhost }
					x, y, z := EvaluateSessionObserved(rules, f, a, now, "session", probe)
					u, v, w := EvaluateSessionObserved(FlowCandidates(rules, f), f, a, now, "session", probe)
					if x != u || y != v || !reflect.DeepEqual(z, w) {
						t.Fatalf("filter changed evaluation: %s %s %d localhost%v: %s/%s %v vs %s/%s %v", direction, protocol, port, localhost, x, y, z, u, v, w)
					}
				}
			}
		}
	}
}

func TestFlowCandidatesRetainEndpointRulesAndDoNotMutateInput(t *testing.T) {
	f, _ := identity.ParseFlow("udp", "outgoing", "192.0.2.1:40000", "198.51.100.1:443")
	rules := []Rule{{ID: "endpoint", NetworkEndpoint: true}, {ID: "dns", Filter: Filter{Direction: "outgoing", Protocol: "udp", RemotePort: 53}}, {ID: "local-port", Filter: Filter{Direction: "outgoing", Protocol: "udp", LocalPort: 1}}, {ID: "app", Filter: Filter{Direction: "outgoing", Protocol: "*"}}}
	got := FlowCandidates(rules, f)
	if len(got) != 2 || got[0].ID != "endpoint" || got[1].ID != "app" {
		t.Fatal(got)
	}
	got[1].Disabled = true
	if rules[3].Disabled {
		t.Fatal("mutated stored rules")
	}
}

func TestFlowCandidatesCanonicalRemoteReplacement(t *testing.T) {
	now := time.Unix(1700000000, 0)
	app := identity.Application{Kind: "native", Executable: "/synthetic/app-a", Revision: "new"}
	app.Key = identity.ApplicationKey(1000, app)
	a := identity.Attribution{Application: &app, Owners: []identity.Process{{UID: 1000}}}
	old := Rule{ID: "old", Schema: 2, Executable: app.Executable, Action: "allow", Created: now.Add(-time.Hour), Filter: Filter{Application: app.Key, Revision: "old", UID: 1000, Direction: "outgoing", Protocol: "udp", Remote: "198.51.100.1:443"}}
	newer := old
	newer.ID, newer.Created, newer.Disabled = "new", now.Add(-time.Minute), true
	newer.Filter.Remote, newer.Filter.RemoteAddress, newer.Filter.RemotePort = "", "198.51.100.1", 443
	rules := []Rule{old, newer}
	if !old.FollowsUpdates() || !newer.FollowsUpdates() {
		t.Fatal("fixture must follow updates")
	}
	if old.ProgramScope() != newer.ProgramScope() {
		t.Fatal("not a replacement scope")
	}
	for _, port := range []int{443, 444} {
		f, _ := identity.ParseFlow("udp", "outgoing", "192.0.2.1:40000", fmt.Sprintf("198.51.100.1:%d", port))
		probe := func(identity.Flow) bool { return false }
		x, y, z := EvaluateSessionObserved(rules, f, a, now, "session", probe)
		u, v, w := EvaluateSessionObserved(FlowCandidates(rules, f), f, a, now, "session", probe)
		if x != u || y != v || !reflect.DeepEqual(z, w) || x == "allow" {
			t.Fatal("revived old rule", port, x, y, z, u, v, w)
		}
	}
}

func TestFlowCandidatesCopiesOnlyMatchingRulesInOrder(t *testing.T) {
	f, err := identity.ParseFlow("udp", "incoming", "192.0.2.1:8000", "198.51.100.1:9999")
	if err != nil {
		t.Fatal(err)
	}
	for _, stride := range []int{0, 1, 2, 127, 256} {
		t.Run(fmt.Sprintf("stride%d", stride), func(t *testing.T) {
			rules := make([]Rule, 256)
			want := []Rule{}
			for i := range rules {
				r := &rules[i]
				r.ID = fmt.Sprint(i)
				r.Filter = Filter{Direction: "incoming", Protocol: "udp", LocalPort: 8000, RemotePort: 9999}
				if stride == 0 || (len(rules)-1-i)%stride != 0 {
					r.Filter.RemotePort++
					continue
				}
				// Even a disabled replacement or a separately evaluated endpoint
				// must survive prefiltering in its original position.
				r.Disabled = i%2 == 0
				if i%3 == 0 {
					r.NetworkEndpoint = true
					r.Filter.Direction = "outgoing"
				}
				want = append(want, *r)
			}
			got := FlowCandidates(rules, f)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %d candidates, want %d in input order", len(got), len(want))
			}
			if cap(got) != len(want) {
				t.Fatalf("reserved %d slots for %d candidates", cap(got), len(want))
			}
			if len(got) > 0 {
				got[len(got)-1].ID = "changed"
				if rules[len(rules)-1].ID == "changed" {
					t.Fatal("candidates alias the stored rules")
				}
			}
		})
	}
}

func TestEvaluationRulesMatchGeneralPath(t *testing.T) {
	now := time.Unix(1700000000, 0)
	f, _ := identity.ParseFlow("udp", "outgoing", "192.0.2.1:50001", "198.51.100.1:9999")
	for _, n := range []int{1, 8, 9, 40, 100} {
		base := make([]Rule, n)
		for i := range base {
			key := fmt.Sprint(i)
			base[i] = Rule{ID: key, Action: "ask", Executable: "/synthetic/" + key, Created: now, Filter: Filter{Application: key, Revision: "old", UID: 1000, Protocol: "*", Direction: "outgoing"}}
		}
		check := func(scenario string, rules []Rule) {
			t.Helper()
			stored := append([]Rule(nil), rules...)
			var scratch [8]Rule
			candidates := FlowCandidatesInto(scratch[:], rules, f)
			if !reflect.DeepEqual(candidates, rules) {
				t.Fatalf("%s/%d: candidates lost", scenario, n)
			}
			got, want := evaluationRules(candidates, now), EffectiveProgramRules(rules, now)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s/%d: got %d rules, want %d", scenario, n, len(got), len(want))
			}
			candidates[0].Disabled = true
			candidates[0].Filter.InterfaceIndex = 42
			if !reflect.DeepEqual(stored, rules) {
				t.Fatalf("%s/%d: aliased stored rules", scenario, n)
			}
		}
		check("unique", base)
		for _, at := range []int{0, n - 1} {
			overlay := base[at]
			overlay.ID = RememberAskPrefix(overlay.ID) + "choice"
			overlay.Created = now.Add(time.Minute)
			overlay.Action = "block"
			overlay.Filter.Revision = "new"
			for _, state := range []string{"live", "disabled", "expired"} {
				overlay.Disabled = state == "disabled"
				if state == "expired" {
					overlay.Expires = now
				}
				check(state, append(base, overlay))
				check(state, append([]Rule{overlay}, base...))
			}
		}
		for _, created := range []time.Time{{}, time.Time{}.Add(-time.Second)} {
			base[0].Created, base[0].Expires = created, now
			check("expired", base)
		}
	}
}
