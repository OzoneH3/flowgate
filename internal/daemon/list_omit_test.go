package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"flowgate/internal/identity"
)

func TestControlListOmitActivity(t *testing.T) {
	for _, tc := range []struct {
		mode     string
		readOnly bool
		canOmit  bool
	}{
		{"daemon-monitor", false, true},
		{"host-enforcement", false, true},
		{"daemon-monitor", true, false},
		{"host-enforcement", true, false},
		{"host-monitor", true, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			e, flow, owner, _ := fixture()
			e.Now = time.Now
			e.Mode = tc.mode
			e.LocalPeer = nil
			owner.Owners[0].UID = uint32(os.Getuid())
			if tc.canOmit {
				event := e.Observe(flow, "udp")
				for i := range 7 {
					copy := event
					copy.ID = fmt.Sprintf("event-%d", i)
					e.events[copy.ID] = &copy
				}
			}
			var calls atomic.Int32
			e.Activity = func() identity.ActivitySnapshot {
				calls.Add(1)
				return identity.ActivitySnapshot{Sequence: 17, Complete: false, Issues: []string{"partial"}}
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "s")
			l, err := Serve(path, e, tc.readOnly)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			for _, omit := range []bool{false, true, false} {
				before := calls.Load()
				r, err := Call(path, Request{Version: 1, Operation: "list", OmitActivity: omit})
				if err != nil || r.Error != "" || r.Generation != e.Generation || r.ReadOnly != tc.readOnly {
					t.Fatal("list", err, r.Error)
				}
				if slices.Contains(r.Capabilities, ListOmitActivityCapability) != tc.canOmit {
					t.Fatal("capability mismatch")
				}
				if tc.canOmit && len(r.Events) != 8 {
					t.Fatal("control event count", len(r.Events))
				}
				if tc.mode != "host-monitor" && (r.NetworkZones == nil || r.ProcessLeases == nil || r.SnapshotRevision == "") {
					t.Fatal("control snapshot missing")
				}
				if tc.canOmit && omit {
					if r.Activity != nil || calls.Load() != before {
						t.Fatal("requested Activity omission still collected or sent data")
					}
				} else if r.Activity == nil || r.Activity.Sequence != 17 || !slices.Contains(r.Activity.Issues, "partial") {
					t.Fatal("legacy or read-only Activity lost")
				}
			}
		})
	}
}

func TestActivityOmissionCapabilityBound(t *testing.T) {
	for _, n := range []int{63, 64} {
		r := Response{Mode: "daemon-monitor", Capabilities: make([]string, n)}
		offered := r.offerActivityOmission()
		if offered != (n == 63) || len(r.Capabilities) != 64 || slices.Contains(r.Capabilities, ListOmitActivityCapability) != offered {
			t.Fatal("incorrect fallback at", n)
		}
	}
}
