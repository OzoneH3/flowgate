package identity

import (
	"flowgate/internal/fditer"
	"syscall"
	"testing"
)

func TestBulkNegativeRequiresVisibleUnchangedSingleton(t *testing.T) {
	for _, name := range []string{"stable", "private worker", "hidden", "replaced", "exited", "stat error", "budget", "limit", "deadline"} {
		t.Run(name, func(t *testing.T) {
			f := holderFixture()
			p := f.proc()
			lim := defaultHolderLimits
			b := &holderBudget{deadline: p.now().Add(lim.Time)}
			p.deadline = b.deadline
			switch name {
			case "private worker":
				f.groups[60][61] = &censusTask{"6100", false, 9}
			case "hidden":
				f.hidden = map[int]bool{60: true}
			case "replaced":
				f.groups[60][60].start = "6001"
			case "exited":
				f.groups[60][60].zombie = true
			case "stat error":
				f.statErr[60] = syscall.EACCES
			case "budget":
				lim.FDs = 0
			case "limit":
				lim.Tasks = 0
			case "deadline":
				p.deadline = p.now().Add(-1)
			}
			g := p.confirmNegative(60, fditer.Singleton{Born: 60_000_000_000, Descriptors: 1}, lim, b)
			if name == "stable" {
				if g == nil || !g.single || len(g.holders(60)) != 0 || b.tasks != 1 || b.fds != 1 {
					t.Fatal(g, b)
				}
				if err := p.sameTopology(60, g); err != nil {
					t.Fatal(err)
				}
			} else if g != nil || b.tasks != 0 || b.fds != 0 {
				t.Fatal("admitted unsupported evidence", g, b)
			}
		})
	}
}
