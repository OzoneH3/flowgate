package identity

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// This is descriptor/identity evidence, not packet-delivery evidence. The
// existing fixtures exercise additional holders, file-table splits, surviving
// threads, transfers, generation changes and ambiguity through shared code.
func TestFDIteratorRealHolderMatrix(t *testing.T) {
	helper := os.Getenv("FLOWGATE_ITERATOR_TEST_HELPER")
	if helper == "" {
		t.Skip("explicit isolated iterator test helper required")
	}
	if os.Getenv("FLOWGATE_PARENT_NETNS") == "" || os.Getenv("FLOWGATE_PARENT_NETNS") == NetNS() {
		t.Fatal("separate network namespace required")
	}
	if os.Getenv("FLOWGATE_PARENT_PIDNS_ID") == "" || link("/proc/self/ns/pid") == os.Getenv("FLOWGATE_PARENT_PIDNS_ID") {
		t.Fatal("separate PID namespace required")
	}
	image, err := os.ReadFile(helper)
	if err != nil {
		t.Fatal(err)
	}
	close, err := EnableHolderIterator(helper, fmt.Sprintf("%x", sha256.Sum256(image)))
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	if holderIterator.Load() == nil {
		t.Fatal("iterator not enabled")
	}
	r := holderIterator.Load()
	before, _ := r.Stats()
	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"topology", TestHolderCensusRealTopologies},
		{"group-negative-and-private-worker", checkIteratorGroupExclusion},
		{"large-shared-and-private", checkLargeIteratorGroups},
		{"identity", TestHolderIdentityRealTopologies},
		{"transfers-and-churn", TestHolderChurnRealTopologies},
	} {
		t.Run(tc.name, tc.run)
	}
	after, failures := r.Stats()
	if after <= before {
		t.Fatal("no successful kernel enumeration during matrix")
	}
	fmt.Printf("Iterator matrix fresh tables=%d fallback requests=%d\n", after-before, failures)
	if failures != 0 {
		t.Fatalf("matrix used %d fallback requests; cannot claim iterator-only coverage", failures)
	}
}

func checkLargeIteratorGroups(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "large-holder")
	if b, err := exec.Command("cc", "-Wall", "-O2", "-DLARGE_HOLDER_GROUP", "-pthread", "../../fixtures/ownership/holder-census.c", "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	shared := startHolderFixture(t, bin, "control", "4", "tcp")
	private := startHolderFixture(t, bin, "private-live", "6", "udp")
	p := procHolders()
	p.sameFiles = func(int, int) (bool, error) { return false, syscall.EPERM }
	c := p.census(map[string]bool{shared.socket: true, private.socket: true}, defaultHolderLimits)
	if !c.Complete || len(c.Holders) != 2 {
		t.Fatalf("holders=%d issues=%v fds=%d", len(c.Holders), c.Issues, c.budget.fds)
	}
	for _, h := range c.Holders {
		switch h.Socket {
		case shared.socket:
			if h.TGID != shared.tgid || !h.Proven || len(h.Members) != 130 {
				t.Fatalf("shared class: %+v", h)
			}
		case private.socket:
			if h.TGID != private.tgid || h.Proven || len(h.Members) != 1 || h.Members[0].TID != private.worker0 {
				t.Fatalf("private worker: %+v", h)
			}
		default:
			t.Fatalf("unexpected socket: %+v", h)
		}
	}
	if err := c.Recheck(); err != nil {
		t.Fatal(err)
	}
	t.Logf("shared and private sockets verified with %d charged descriptors", c.budget.fds)
}

func checkIteratorGroupExclusion(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "holder-census")
	if b, e := exec.Command("cc", "-Wall", "-O2", "-pthread", "../../fixtures/ownership/holder-census.c", "-o", bin).CombinedOutput(); e != nil {
		t.Fatalf("%v: %s", e, b)
	}
	owner := startHolderFixture(t, bin, "private-live", "4", "udp")
	other := startHolderFixture(t, bin, "control", "4", "udp")
	p := procHolders()
	p.sameFiles = func(a, b int) (bool, error) { return false, syscall.EPERM }
	c := p.census(map[string]bool{owner.socket: true}, defaultHolderLimits)
	if !c.Complete || len(c.Holders) != 1 || c.Holders[0].TGID != owner.tgid || len(c.Holders[0].Members) != 1 || c.Holders[0].Members[0].TID != owner.worker0 || c.Holders[0].Proven {
		t.Fatalf("private holder: %+v %v", c.Holders, c.Issues)
	}
	if g := c.groups[other.tgid]; g == nil || !g.excludedByGroupScan {
		t.Fatal("did not exclude unrelated group")
	}
	if err := c.Recheck(); err != nil {
		t.Fatal(err)
	}
	// Reusing the negative result for a different socket would leak authority.
	// The final scan must report this previously excluded group as a new holder.
	c.wanted[other.socket] = true
	if d := c.RecheckDetail(); !slices.Contains(d.Appeared, other.socket) {
		t.Fatalf("new matching socket omitted: %+v", d)
	}
}
