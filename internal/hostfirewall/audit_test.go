package hostfirewall

import (
	"context"
	"errors"
	"flowgate/internal/daemon"
	"flowgate/internal/readiness"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func auditFixture(fail string, cause error) readiness.Environment {
	return readiness.Environment{
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name+" "+strings.Join(args, " ") == fail {
				return []byte("private probe output"), cause
			}
			if name == "nft" {
				return []byte(`{"nftables":[{"table":{"family":"inet","name":"` + Table + `"}}]}`), nil
			}
			return []byte("[]"), nil
		},
		Read: func(path string) ([]byte, error) {
			if path == "/proc/net/netfilter/nfnetlink_queue" {
				return []byte("101 0 0"), nil
			}
			return nil, os.ErrNotExist
		},
	}
}

func TestRuntimeAuditReadsEntireProbe(t *testing.T) {
	ctx := context.Background()
	m := NewEvaluation(ctx, daemon.New(time.Second), "unused", "unused", "unused")
	env := auditFixture("", nil)
	run := env.Run
	// Both probes exit successfully. Their last bytes arrive after exit.
	prefix, suffix := `{"nftables":[]`, "}"
	env.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" && strings.Join(args, " ") == "-j list ruleset" {
			return readiness.Run(ctx, "sh", "-c",
				`printf %s "$1"; (sleep 0.25; printf %s "$2") &`, "probe", prefix, suffix)
		}
		return run(ctx, name, args...)
	}
	if _, err := m.auditEnvironment(ctx, "both", env); err != nil {
		t.Fatalf("complete ruleset refused: %v", err)
	}
	// A valid prefix alone must not make a malformed inspection usable.
	prefix, suffix = `{"nftables":[]}`, "invalid"
	checks, err := m.auditEnvironment(ctx, "both", env)
	var failure *readiness.Failure
	if !errors.As(err, &failure) || failure.Check.ID != "firewall.ruleset" || !strings.Contains(failure.Check.Detail, "invalid JSON") {
		t.Fatalf("invalid ruleset suffix was not reported: %v", err)
	}
	m.recordAuditFailure(err, checks)
	if s := m.Status(); s.State != "degraded" || s.Cleanup != "unconfirmed" {
		t.Fatalf("invalid probe did not degrade protection: %+v", s)
	}
}

func TestRuntimeAuditPublishesFailedInspection(t *testing.T) {
	for _, tc := range []struct {
		command, id, code, detail string
		cause                     error
	}{
		{"ip -j -d link show", "firewall.interfaces", "probe_failed", "output", exec.ErrWaitDelay},
		{"nft -j list ruleset", "firewall.ruleset", "probe_timeout", "timed out", context.DeadlineExceeded},
		{"ip -j -4 rule show", "firewall.mark_compatibility", "probe_failed", "IPv4 policy routing", errors.New("private diagnostic")},
		{"ip -j -6 rule show", "firewall.mark_compatibility", "permission_required", "IPv6 policy routing", os.ErrPermission},
	} {
		t.Run(tc.command, func(t *testing.T) {
			ctx := context.Background()
			m := NewEvaluation(ctx, daemon.New(time.Second), "unused", "unused", "unused")
			m.continuous = true
			m.desiredMode = "both"
			m.status.Profile = "both"
			m.status.State = "active"
			m.done = make(chan struct{})
			m.setChecks([]readiness.Check{{ID: "preflight", Status: readiness.Ready}})
			old := m.ProtectionStatus()
			checks, err := m.auditEnvironment(ctx, "both", auditFixture(tc.command, tc.cause))
			var failure *readiness.Failure
			if !errors.As(err, &failure) || failure.Check.ID != tc.id || failure.Check.Code != tc.code {
				t.Fatalf("wrong refusal %v", err)
			}
			m.recordAuditFailure(err, checks)
			for _, final := range []bool{false, true} {
				code := "runtime_compatibility_failed"
				if final {
					m.finish(err, false)
					code = tc.code
				}
				s := m.ProtectionStatus()
				if s.State != "degraded" || s.DesiredMode != "both" || s.Cleanup != "unconfirmed" || s.ReasonCode != code || !strings.Contains(s.Reason, tc.id) || !strings.Contains(s.Reason, tc.detail) || strings.Contains(s.Reason, "private") {
					t.Fatalf("incorrect degraded status %+v", s)
				}
				r := s.Readiness
				if r.State != "blocked" || r.CheckedAt.Before(old.Readiness.CheckedAt) || len(r.Checks) < 4 || blocked(r.Checks) == nil || blocked(r.Checks).Check != failure.Check {
					t.Fatalf("missing runtime inspection %+v", r)
				}
			}
		})
	}
}

func TestRuntimeAuditPreservesPriorChecksOnUnrelatedFailure(t *testing.T) {
	m := NewEvaluation(context.Background(), daemon.New(time.Second), "unused", "unused", "unused")
	m.setChecks([]readiness.Check{{ID: "preflight", Status: readiness.Ready}})
	old := m.Status().Readiness
	checks, err := m.auditEnvironment(context.Background(), "both", auditFixture("", nil))
	if err != nil || checks != nil {
		t.Fatalf("own table or queue blocked: %v", err)
	}
	m.recordAuditFailure(errors.New("digest failed"), checks)
	s := m.Status()
	if s.State != "degraded" || s.Reason != "digest failed" || s.Readiness.CheckedAt != old.CheckedAt || len(s.Readiness.Checks) != 1 || s.Readiness.Checks[0] != old.Checks[0] {
		t.Fatalf("incorrect inspection %+v", s)
	}
}
