package daemon

import (
	"os"
	"slices"
	"testing"

	"flowgate/internal/accounting"
	"flowgate/internal/decisionlog"
	"flowgate/internal/essential"
	"flowgate/internal/identity"
	"flowgate/internal/serveprofile"
	"flowgate/internal/store"
	"flowgate/internal/uploadshape"
)

// Only capability discovery should touch this service on a list request.
type listWineDiscovery struct{ uploadshape.Service }

func (listWineDiscovery) HasWineResolver() bool { return true }

func TestFullListCapabilityBudget(t *testing.T) {
	a := newDeleteAPI(t, func(e *Engine, _ *store.Store) {
		e.Mode = "daemon-monitor"
		e.StopMonitoring = func() {}
		e.Activity = func() identity.ActivitySnapshot { return identity.ActivitySnapshot{Complete: true} }
		e.ConnectionSample = func(uint16) identity.ConnectionSample { return identity.ConnectionSample{} }
		e.Zones.Model = identity.AutomaticZoneModel
		e.saveConnectionChecks = func(bool, uint64) error { return nil }
		e.saveDecisionTimeout = func(int, uint64) error { return nil }
		e.Evaluation = &fakeEvaluation{}
		e.Protection = &fakeProtection{}
		e.Traffic = &fixtureTraffic{}
		e.Essential = &essential.Manager{}
		e.Decisions = &decisionlog.Log{}
		e.UsageHistory = &accounting.History{}
		e.ObservedUsage = &accounting.Ledger{}
		e.Profiler = &serveprofile.Recorder{}
		e.UploadShaping = listWineDiscovery{}
	})
	for _, omit := range []bool{false, true} {
		r := callResponse(a.path, Request{Version: 1, Operation: "list", OmitActivity: omit})
		if r.Error != "" || (r.Activity == nil) != omit || !slices.Contains(r.Capabilities, ListOmitActivityCapability) {
			t.Fatalf("omit=%v error=%q capabilities=%v", omit, r.Error, r.Capabilities)
		}
		// The root peer also gets the profile and machine endpoint capabilities.
		want := 62
		if os.Geteuid() == 0 {
			want = 64
		}
		slices.Sort(r.Capabilities)
		if len(r.Capabilities) != want || len(slices.Compact(slices.Clone(r.Capabilities))) != want {
			t.Fatalf("expected %d distinct capabilities, got %v", want, r.Capabilities)
		}
	}
}

func TestZoneCapabilitiesAdvertisedOnce(t *testing.T) {
	a := newDeleteAPI(t, func(e *Engine, _ *store.Store) {
		e.Mode = "daemon-monitor"
		e.Evaluation = &fakeEvaluation{}
		e.Traffic = &fixtureTraffic{}
	})
	for _, op := range []string{"list", "traffic-status", "evaluation-readiness"} {
		r := callResponse(a.path, Request{Version: 1, Operation: op, Generation: a.e.Generation, Profile: "incoming"})
		seen := map[string]bool{}
		for _, c := range r.Capabilities {
			if seen[c] {
				t.Fatalf("%s duplicated %s", op, c)
			}
			seen[c] = true
		}
		if r.Error != "" || r.NetworkZones == nil || !seen[NetworkZoneCapability] || len(r.Capabilities) > 64 {
			t.Fatalf("%s invalid zone response %q (%d capabilities)", op, r.Error, len(r.Capabilities))
		}
	}
}
