package readiness

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestProbeDrainsCombinedOutputAfterExit(t *testing.T) {
	// The leader exits immediately. Only the inherited stderr stays open
	// for longer than the old 100 ms post-exit copy timeout.
	got, err := Run(context.Background(), "sh", "-c",
		`printf 'start'; (sleep 0.25; printf ' end' >&2) >/dev/null &`)
	if err != nil || string(got) != "start end" {
		t.Fatalf("late output = %q, %v", got, err)
	}
}

func TestProbeCancellationTakesPrecedenceOverStartError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := Run(ctx, "missing-flowgate-probe-for-test")
	if !errors.Is(err, context.Canceled) || len(got) != 0 {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestProbeDeadlineCoversExitAndOutput(t *testing.T) {
	for _, tc := range []struct{ name, script string }{
		{"exit before EOF", `printf '[]'; sleep 5 >/dev/null &`},
		{"EOF before exit", `printf '[]'; exec sleep 5 >/dev/null 2>&1`},
		// Killing the probe's process group cannot unblock this reader.
		{"writer outside group", `printf '[]'; setsid sleep 3 >/dev/null &`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.script, "setsid") {
				if _, err := exec.LookPath("setsid"); err != nil {
					t.Skip("setsid unavailable")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			got, err := Run(ctx, "sh", "-c", tc.script)
			if !errors.Is(err, context.DeadlineExceeded) || len(got) != 0 || time.Since(start) > 2*time.Second {
				t.Fatalf("got %q, %v after %v", got, err, time.Since(start))
			}
		})
	}
}

func TestProbeOutputBound(t *testing.T) {
	const limit = 1 << 20
	for _, tc := range []struct {
		size string
		ok   bool
	}{{"1048576", true}, {"1048577", false}} {
		t.Run(tc.size, func(t *testing.T) {
			got, err := Run(context.Background(), "head", "-c", tc.size, "/dev/zero")
			if tc.ok {
				if err != nil || len(got) != limit {
					t.Fatalf("got %d bytes, %v", len(got), err)
				}
			} else if err == nil || len(got) != 0 || !strings.Contains(ProbeFailure("test", err).Detail, "output limit") {
				t.Fatalf("oversized probe returned %d bytes, %v", len(got), err)
			}
		})
	}
	t.Run("combined", func(t *testing.T) {
		got, err := Run(context.Background(), "sh", "-c",
			`head -c 1048576 /dev/zero; printf x >&2`)
		if !errors.Is(err, errProbeOutputLimit) || len(got) != 0 {
			t.Fatalf("combined probe returned %d bytes, %v", len(got), err)
		}
	})
}

func TestProbeFailuresKeepSafeDiagnostics(t *testing.T) {
	out, exit := Run(context.Background(), "sh", "-c", "echo private-data >&2; exit 42")
	if len(out) > 0 || exit == nil {
		t.Fatal("failed command returned usable data")
	}
	for _, tc := range []struct {
		err          error
		code, detail string
	}{
		{exit, "probe_failed", "42"},
		{exec.ErrWaitDelay, "probe_failed", "output"},
		{context.DeadlineExceeded, "probe_timeout", "timed out"},
		{syscall.EAGAIN, "probe_failed", "resources"},
		{os.ErrPermission, "permission_required", "denied"},
		{json.Unmarshal([]byte("private-data"), new(any)), "probe_failed", "JSON"},
		{errors.New("private-data"), "probe_failed", "failed"},
	} {
		c := ProbeFailure("firewall.interfaces", tc.err)
		if c.ID != "firewall.interfaces" || c.Status != Unchecked || c.Code != tc.code || !strings.Contains(c.Detail, tc.detail) || strings.Contains(c.Detail, "private-data") || strings.Contains(c.Next, ".workspace") {
			t.Errorf("%v yielded %+v", tc.err, c)
		}
	}
}
