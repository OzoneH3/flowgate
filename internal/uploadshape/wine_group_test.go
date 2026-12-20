package uploadshape

import (
	"flowgate/internal/identity"
	"testing"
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
