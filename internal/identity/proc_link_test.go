package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProcLinkBoundaries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "target")
	if link(path) != "" {
		t.Fatal("missing link accepted")
	}
	for _, n := range []int{1, 127, 128, 255, 256, 257, 1024} {
		target := strings.Repeat("x", n)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		got := link(path)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if got != target || link(path) != "" {
			t.Fatal(n, "truncated or reused observation")
		}
	}
}

func TestLinkQueryPoolBusyDeadline(t *testing.T) {
	p := newLinkQueryPool(1)
	p.busy <- struct{}{}
	_, err := p.query(1, "ns", time.Now().Add(-time.Second), func() (linkQueryConnection, error) { t.Fatal("busy pool admitted"); return nil, nil })
	if err == nil || len(p.busy) != 1 {
		t.Fatal("lost occupied slot or deadline")
	}
}
