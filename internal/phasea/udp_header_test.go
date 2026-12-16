//go:build linux && cgo

package phasea

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// Exercise the same header reader as the TCX program with controlled skb
// layouts. Actual driver and selected-socket behavior require guest coverage.
func TestUDPArrivalHeader(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "udp-header")
	if out, err := exec.Command("cc", "-O2", "-Wall", "-Werror", "-o", bin, "testdata/udp_header.c").CombinedOutput(); err != nil {
		t.Fatalf("compile header fixture: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin).CombinedOutput(); err != nil {
		t.Fatalf("header fixture: %v\n%s", err, out)
	}
}
