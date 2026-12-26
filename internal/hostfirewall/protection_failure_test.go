package hostfirewall

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestConsumerExitGuardDiagnostic(t *testing.T) {
	cause := errors.New("consumer failed")
	for _, err := range []error{nil, cause} {
		got := consumerExitError(err, syscall.ENOSPC)
		if !errors.Is(got, syscall.ENOSPC) || strings.Contains(got.Error(), "fail closed") {
			t.Fatalf("guard failure was hidden: %v", got)
		}
		if err != nil && !strings.Contains(got.Error(), cause.Error()) {
			t.Fatal("missing original failure", got)
		}
	}
	if consumerExitError(cause, nil) != cause || !strings.Contains(consumerExitError(nil, nil).Error(), "fail closed") {
		t.Fatal("unexpected change to successful guard handling")
	}
}

func TestProtectionStatusWithoutConfirmedEnforcement(t *testing.T) {
	m := &Evaluation{continuous: true, desiredMode: "both"}
	m.status.Cleanup = "unconfirmed"
	m.status.ReasonCode = "activation_failed"
	m.status.Reason = "no space left on device"
	for _, state := range []string{"failed", "degraded"} {
		m.status.State = state
		s := m.ProtectionStatus()
		if s.State != state || s.DesiredMode != "both" || s.Cleanup != "unconfirmed" || s.ReasonCode != m.status.ReasonCode || s.Reason != m.status.Reason {
			t.Fatalf("state changed: %+v", s)
		}
		if strings.Contains(s.FailurePolicy, "fail closed") || !strings.Contains(s.FailurePolicy, "Traffic may be unfiltered or blocked") {
			t.Fatalf("unconfirmed protection: %q", s.FailurePolicy)
		}
	}
	m.desiredMode = "monitoring"
	m.status.State = "degraded"
	if policy := m.ProtectionStatus().FailurePolicy; !strings.Contains(policy, "retry Stop") || strings.Contains(policy, "restart") {
		t.Fatalf("unexpected advice after failed cleanup: %q", policy)
	}
	m.desiredMode = "both"
	m.status.State = "active"
	if !strings.Contains(m.ProtectionStatus().FailurePolicy, "consumer loss") {
		t.Fatal("missing active policy")
	}
}

func TestFailedStartAfterConfirmedStop(t *testing.T) {
	removed := false
	m := &Evaluation{
		continuous:    true,
		desiredMode:   "monitoring",
		stopRequested: true,
		done:          make(chan struct{}),
		removeStopGuard: func(string) error {
			removed = true
			return nil
		},
	}
	m.mu.Lock()
	m.finishLocked(syscall.ENOSPC, true, false)
	m.mu.Unlock()
	s := m.ProtectionStatus()
	if !removed || s.State != "failed" || s.Cleanup != "confirmed" || s.DesiredMode != "monitoring" {
		t.Fatalf("unexpected Stop outcome: %+v", s)
	}
	if !strings.Contains(s.FailurePolicy, "Cleanup is confirmed") || strings.Contains(s.FailurePolicy, "retry Stop") {
		t.Fatalf("unexpected guidance after confirmed Stop: %q", s.FailurePolicy)
	}
}
