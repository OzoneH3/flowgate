package main

import (
	"flowgate/internal/daemon"
	"strings"
	"testing"
)

func TestProtectionWarning(t *testing.T) {
	for _, tc := range []struct {
		mode, state, reason, code string
		warn                      bool
	}{
		{"both", "degraded", "cannot save guard metadata", "activation_failed", true},
		{"both", "degraded", "cannot copy controller", "activation_failed", true},
		{"incoming", "failed", "", "consumer_lost", true},
		{"both", "failed", "", "", true},
		{"both", "starting", "", "", false},
		{"both", "active", "", "", false},
		{"monitoring", "degraded", "", "", false},
		{"monitoring", "stopped", "", "", false},
	} {
		got := protectionWarning(daemon.ProtectionStatus{DesiredMode: tc.mode, State: tc.state, Reason: tc.reason, ReasonCode: tc.code})
		if !tc.warn {
			if got != "" {
				t.Errorf("%s/%s unexpected warning %q", tc.mode, tc.state, got)
			}
			continue
		}
		detail := tc.reason
		if detail == "" {
			detail = tc.code
		}
		if !strings.Contains(got, "Traffic may be unfiltered or blocked") || !strings.Contains(got, "Stop protection") || !strings.Contains(got, detail) || strings.Contains(got, "resources retained") {
			t.Errorf("%s/%s unexpected warning %q", tc.mode, tc.state, got)
		}
	}
}
