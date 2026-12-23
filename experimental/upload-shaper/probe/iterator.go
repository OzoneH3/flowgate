package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"flowgate/internal/identity"
)

// Supplied by the standalone build from the exact packaged loader. A loose
// probe build has no pin and therefore cannot select the iterator.
var holderIteratorSHA256 string

// Only the explicitly selected proof process starts an iterator. Its startup
// clock is separate from the proof deadline. No flow is accepted until the
// controller has received the readiness response.
func serveIterator(in io.Reader, out io.Writer) error {
	var request [8]byte
	if _, err := io.ReadFull(in, request[:]); err != nil || string(request[:]) != "start 1\n" {
		return fmt.Errorf("invalid iterator handshake")
	}
	exe, err := os.Executable()
	if err != nil || holderIteratorSHA256 == "" {
		return fmt.Errorf("unavailable matched loader")
	}
	// The standalone packager flattens the shaping directory into backend/.
	// Never search PATH, a parent directory or a client-supplied location.
	cleanup, err := identity.EnableHolderIterator(packagedIterator(exe), holderIteratorSHA256)
	if err != nil {
		return err
	}
	defer cleanup()
	if _, err := io.WriteString(out, "ready\n\x1eOK\n"); err != nil {
		return err
	}
	return serveProofMode(in, out, true)
}

func packagedIterator(exe string) string { return filepath.Join(filepath.Dir(exe), "holder-iterator") }
