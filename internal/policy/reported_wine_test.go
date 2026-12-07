package policy

import (
	"flowgate/internal/identity"
	"testing"
	"time"
)

func TestReportedWineBlocks(t *testing.T) {
	f, _ := identity.ParseFlow("tcp", "outgoing", "192.0.2.1:2345", "198.51.100.2:443")
	now := time.Now()
	app := identity.Application{Key: "alpha", Revision: "v1", Kind: "wine", Executable: "/games/alpha.exe", Prefix: "/a"}
	a := identity.Attribution{ReportedWine: &identity.WineConnectionReport{UID: 1000, Application: app}}
	base := Rule{ID: "B", Action: "block", Filter: Filter{Application: "alpha", UID: 1000, Direction: "outgoing", Protocol: "tcp", Revision: "v1"}}
	for _, tc := range []struct {
		name, expect string
		change       func(*Rule)
	}{
		{"reported", "block", func(*Rule) {}}, {"other app", "ask", func(r *Rule) { r.Filter.Application = "beta" }},
		{"other prefix", "ask", func(r *Rule) { r.Filter.Application = "alpha-B" }},
		{"saved allow", "ask", func(r *Rule) { r.Action = "allow" }},
		{"possible coholder", "block", func(r *Rule) {
			r.Filter.Application = "beta"
			r.Filter.Process = identity.Instance{ID: "pid", Session: "daemon", UID: 1000, PID: 42, Start: "99"}
		}},
		{"other user", "ask", func(r *Rule) { r.Filter.UID++ }}, {"other direction", "ask", func(r *Rule) { r.Filter.Direction = "incoming" }},
		{"expired", "ask", func(r *Rule) { r.Expires = now.Add(-time.Second) }}, {"other protocol", "ask", func(r *Rule) { r.Filter.Protocol = "udp" }},
		{"other address", "ask", func(r *Rule) { r.Filter.RemoteAddress = "203.0.113.1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.change(&r)
			result, win, _ := EvaluateSessionWithTargets([]Rule{r}, f, a, now, "daemon", identity.IsLoopbackFlow, nil, nil)
			if result != tc.expect || result == "block" && win != r.ID {
				t.Fatalf("%s %s", result, win)
			}
		})
	}
}
