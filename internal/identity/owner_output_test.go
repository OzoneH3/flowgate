package identity

import (
	"os/exec"
	"testing"
)

func TestOwnerHelperOutputBound(t *testing.T) {
	// Exercise the real pipe copy path, including io.Copy's method selection.
	for _, size := range []string{"4096", "4097"} {
		t.Run(size, func(t *testing.T) {
			out := &ownerBoundBuffer{max: 4096}
			cmd := exec.Command("head", "-c", size, "/dev/zero")
			cmd.Stdout = out
			err := cmd.Run()
			if (err == nil) != (size == "4096") {
				t.Fatalf("size %s returned %v", size, err)
			}
		})
	}
}
