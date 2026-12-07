package identity

import (
	"os"
	"strings"
	"testing"
)

func TestWineRefusalKeepsFailedNativeObservation(t *testing.T) {
	w := WineTable{broker: "/proc/self/exe", prefix: "/fixture"}
	for _, tc := range []struct{ code, reason string }{
		{ReasonSocketCensusUnavailable, "socket recheck unavailable"},
		{ReasonSocketChanged, "listener changed during attribution"},
		{ReasonProcessVisibilityIncomplete, "incomplete process visibility; cannot exclude another owner"},
	} {
		a := Attribution{Reason: tc.reason, ReasonCode: tc.code, Owners: []Process{{PID: os.Getpid()}}, Sockets: []Socket{{Inode: 1}}, Application: &Application{}, Association: &Association{}, diagnosticIssues: []string{"fd_table_unreadable"}}
		p, got := w.prepareCensusLocked(Flow{Direction: "outgoing"}, a, nil)
		if p != nil || got.Application != nil || got.Association != nil || got.Status != "unidentified" || got.VisibilityComplete || got.ReasonCode != tc.code || !strings.Contains(got.Reason, tc.reason) {
			t.Fatalf("lost refusal evidence for %s: %+v", tc.code, got)
		}
		if strings.Contains(got.Reason, "fd_table_unreadable") != (tc.code == ReasonProcessVisibilityIncomplete) {
			t.Fatalf("holder issue reported at wrong stage: %s", got.Reason)
		}
	}
}
