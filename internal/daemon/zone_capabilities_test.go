package daemon

import (
	"flowgate/internal/store"
	"testing"
)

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
