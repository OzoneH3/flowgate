package hostfirewall

import (
	"errors"
	"testing"
)

// No real guard, host configuration or root privileges in this test.
func TestEarlyStopFinishesRecoveryGuard(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		continuous, requested, clean, fail bool
		desired                            string
		calls                              int
		cleanup                            string
	}{
		{"stop during recovered preflight", true, true, true, false, "monitoring", 1, "confirmed"},
		{"uncertain guard ownership", true, true, true, true, "monitoring", 1, "unconfirmed"},
		{"consumer ended", true, false, true, false, "both", 0, "unconfirmed"},
		{"uncertain earlier cleanup", true, true, false, false, "monitoring", 0, "unconfirmed"},
		{"bounded evaluation", false, true, true, false, "monitoring", 0, "confirmed"},
		{"compatibility refusal", true, false, true, false, "monitoring", 0, "confirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Evaluation{continuous: tc.continuous, stopRequested: tc.requested, desiredMode: tc.desired,
				dir: "fixture", done: make(chan struct{})}
			calls := 0
			m.removeStopGuard = func(dir string) error {
				if dir != "fixture" {
					t.Fatal("wrong lifecycle")
				}
				calls++
				if tc.fail {
					return errors.New("unverifiable guard")
				}
				return nil
			}
			var runErr error
			if !tc.requested && tc.desired == "both" {
				runErr = errors.New("lost consumer")
			}
			m.finish(runErr, tc.clean)
			if calls != tc.calls || m.status.Cleanup != tc.cleanup {
				t.Fatalf("calls=%d state=%s cleanup=%s", calls, m.status.State, m.status.Cleanup)
			}
			if tc.fail && m.status.State != "degraded" {
				t.Fatal("guard failure reported as clean")
			}
		})
	}
}
