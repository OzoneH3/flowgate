package phasea

import (
	"errors"
	"os"
)

const pins = "/sys/fs/bpf/fg_phase_a"
const root = "/run/flowgate-phase-a"

// CheckUnenrolled prevents a service with a removed enrollment (or a build
// without the gate) from claiming ordinary monitoring over orphaned hooks.
// The negative retirement ledger may outlive Stop and is checked separately
// before preserving connections.
func CheckUnenrolled() error {
	for _, path := range []string{root + "/ids", root + "/boundary", pins} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			if err != nil {
				return err
			}
			return errors.New("UDP receiver cleanup pending, restore the enrolled service or use its matching local recovery command")
		}
	}
	return nil
}
