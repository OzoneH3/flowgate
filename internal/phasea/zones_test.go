package phasea

import (
	"flowgate/internal/identity"
	"testing"
)

func TestPhaseADestinationIsIndependent(t *testing.T) {
	for _, z := range []struct {
		name string
		code uint32
	}{{"internet", Internet}, {"local", Local}, {"", 0}, {"any-network", 0}, {"ens18", 0}, {"both", 0}} {
		if zoneValue(z.name) != z.code {
			t.Fatal(z)
		}
		p := Item{Zone: z.code}
		for _, state := range []string{"known", "unavailable"} {
			if p.InZone(identity.NetworkScope{State: state, Zone: z.name}) != (state == "known" && z.code != 0) {
				t.Fatal(state, z)
			}
		}
	}
}
