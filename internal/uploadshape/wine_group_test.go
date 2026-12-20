package uploadshape

import (
	"flowgate/internal/identity"
	"testing"
	"time"
)

func TestWineRenewalRejectsTruncationAndUnverifiedJSONFields(t *testing.T) {
	var rows []Binding
	for _, port := range []string{"4001", "4002"} {
		b := Binding{Wine: true, App: "1:a", Cookie: port}
		b.Descriptor.Local = "192.0.2.1:" + port
		b.Descriptor.Remote = "192.0.2.2:443"
		b.Descriptor.NetNS = "n"
		rows = append(rows, b)
	}
	for _, n := range []int{0, 1, 2, 3} {
		m := newManager(Options{WineBatch: func(f []identity.Flow) []identity.Attribution {
			if len(f) != 2 || f[0].Protocol != "tcp" || f[1].Direction != "outgoing" {
				t.Fatal(f)
			}
			out := make([]identity.Attribution, n)
			for i := range out {
				out[i].Status = "corroborated-runtime-table"
				out[i].VisibilityComplete = true
			}
			return out
		}})
		proofs := m.renewalProofs(rows)
		if len(proofs) != 2 || proofs[0] != nil || proofs[1] != nil || m.snap.Discovery.WineGroupMisses != 2 {
			t.Fatal("failed to revoke unverified members")
		}
	}
}

func TestWineDiscoveryProgressAcrossUncappedPrefix(t *testing.T) {
	var d wineDiscovery
	for i := 0; i < identity.MaxShapingBatch; i++ {
		d = append(d, wineCandidate{cookie: string(rune(100 + i))})
	}
	bound := map[string]bool{d[21].cookie: true}
	seen := map[string]bool{}
	for len(d) > 0 {
		group := d.take(bound)
		if len(group) > 8 {
			t.Fatal("unbounded observer work")
		}
		for _, row := range group {
			if bound[row.cookie] || seen[row.cookie] {
				t.Fatalf("repeated %q", row.cookie)
			}
			seen[row.cookie] = true
		}
	}
	if len(seen) != identity.MaxShapingBatch-1 {
		t.Fatal("starved later candidate")
	}
}

func TestSlowWineRoundYieldsAfterLastRenewal(t *testing.T) {
	if renewalDebt(8, time.Second) || !renewalDebt(1, 500*time.Millisecond) || !renewalDebt(8, -time.Second) || renewalDebt(0, -time.Second) {
		t.Fatal("late renewals must precede discovery without starving new candidates")
	}
}
