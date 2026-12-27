package hostfirewall

import (
	"errors"
	"flowgate/internal/identity"
	"flowgate/internal/readiness"
	"fmt"
	"os"
	"strings"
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

func TestContinuousShutdownDuringPreflightIsNotStop(t *testing.T) {
	for _, mode := range []string{"incoming", "both"} {
		m := configuredProtection(t)
		m.desiredMode = mode
		entered := make(chan struct{})
		release := make(chan struct{})
		m.probe = func() []readiness.Check { close(entered); <-release; return nil }
		removed := false
		m.removeStopGuard = func(string) error { removed = true; return nil }
		if err := m.Restore(); err != nil {
			t.Fatal(err)
		}
		<-entered
		m.mu.Lock()
		m.cancel()
		m.mu.Unlock()
		close(release)
		m.Close()
		s := m.ProtectionStatus()
		if removed || s.DesiredMode != mode || s.State != "degraded" || s.Cleanup != "unconfirmed" || s.ReasonCode == "stopped" {
			t.Fatal(s)
		}
	}
}

func TestStopRetryRequiresClaimedRecord(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		m := configuredProtection(t)
		m.desiredMode = "both"
		m.continuous = true
		m.instanceSaved = claimed
		m.status.ID = "0123456789abcdef0123456789abcdef"
		m.status.State = "degraded"
		m.status.Cleanup = "unconfirmed"
		removed := false
		m.removeStopGuard = func(string) error { removed = true; return nil }
		if _, err := m.ProtectionStop(m.status.ID); err != nil {
			t.Fatal(err)
		}
		m.Close()
		s := m.ProtectionStatus()
		if s.DesiredMode != "monitoring" || removed == claimed || claimed && (s.Cleanup != "unconfirmed" || s.State != "degraded") || !claimed && (s.Cleanup != "confirmed" || s.State != "stopped") {
			t.Fatal(s)
		}
	}
}

// Requires a disposable guest namespace. Remove the fixture guard in the
// handover window, after the main table was committed but before publication.
func TestLostBootGuardDuringHandover(t *testing.T) {
	parent := os.Getenv("FLOWGATE_PARENT_NETNS")
	if os.Geteuid() != 0 || parent == "" || parent == identity.NetNS() {
		t.Skip("isolated receiver namespace required")
	}
	m := configuredProtection(t)
	defer m.Close()
	m.desiredMode = "both"
	m.probe = func() []readiness.Check { return nil }
	m.prepare = func() (string, error) { return "", nil }
	m.afterInstall = func() error {
		if owned, err := guardOwned(m.dir); err != nil || !owned {
			return fmt.Errorf("fixture guard missing: %v", err)
		}
		_, err := nft("delete", "table", "inet", GuardTable)
		return err
	}
	if err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	s := waitEvaluation(t, m, "degraded")
	if !strings.Contains(s.Reason, "activation guard disappeared") || s.Cleanup != "unconfirmed" || m.ProtectionStatus().DesiredMode != "both" {
		t.Fatal(s)
	}
	if yes, err := guardOwned(m.dir); err != nil || !yes {
		t.Fatal("failed handover did not re-guard", err)
	}
	if err := RemoveGuard(m.dir); err == nil {
		t.Fatal("released guard with main table present")
	}
	if _, err := m.ProtectionStop(s.ID); err != nil {
		t.Fatal(err)
	}
	if stopped := waitEvaluation(t, m, "stopped"); stopped.Cleanup != "confirmed" {
		t.Fatal(stopped)
	}
	for _, table := range []string{Table, GuardTable} {
		if present, err := phaseTablePresent(table); err != nil || present {
			t.Fatal("residual table", table, err)
		}
	}
}
