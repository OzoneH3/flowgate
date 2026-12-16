package daemon

import (
	"context"
	"encoding/json"
	"errors"
	udp "flowgate/internal/temporaryudp"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTemporaryUDPWaitCancellationClosesOnlyTheRead(t *testing.T) {
	// Keep the socket pathname short even when a builder supplies a long TMPDIR.
	dir, err := os.MkdirTemp("", "fgwait-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "w")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client := TemporaryUDPClient{socket: path, generation: "current", wake: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := client.WaitContext(ctx, "901"); result <- err }()
	until := time.Now().Add(2 * time.Second)
	l.SetDeadline(until)
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(until)
	var q Request
	if err := json.NewDecoder(peer).Decode(&q); err != nil || q.Operation != udp.Prefix+"wait" || q.Generation != "current" || q.TemporaryUDP == nil || q.TemporaryUDP.After != "901" {
		t.Fatal(q, err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation left notification read outstanding")
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("transient connection still open: %v", err)
	}
	if _, err := client.WaitContext(ctx, "901"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	client.wake = false
	if _, err := client.WaitContext(context.Background(), "901"); !errors.Is(err, ErrTemporaryUDPUnsupported) {
		t.Fatal(err)
	}
}
