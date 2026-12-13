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
)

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
