package monitor

import (
	"encoding/json"
	"flowgate/internal/identity"
	"strings"
	"testing"
)

func TestSnapshotSizeMatchesWire(t *testing.T) {
	for _, s := range []string{"", "<>&\nλ", strings.Repeat("x", 3<<20)} {
		snap := identity.ActivitySnapshot{Error: s, Rows: []identity.ActivityRow{{ID: s}}}
		b, err := json.Marshal(snap)
		size, e := snapshotSize(snap)
		if err != nil || e != nil || size != len(b) {
			t.Fatalf("size %d, want %d, errors %v %v", size, len(b), err, e)
		}
	}
}

func snapshotSize(s identity.ActivitySnapshot) (int, error) {
	var costs snapshotCosts
	return costs.measure(s)
}
