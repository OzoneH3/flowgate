package uploadshape

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestControllerDeadlineWithStalledInput(t *testing.T) {
	// Keep the child alive without consuming stdin. Its pipe is smaller than
	// a full rezone on a system with limited per-user pipe pages.
	cmd := exec.Command("sleep", "5")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	size, err := unix.FcntlInt(in.(*os.File).Fd(), unix.F_SETPIPE_SZ, 4096)
	if err != nil {
		t.Fatal(err)
	}
	zones := map[string]string{}
	for i := 1; i <= 2048; i++ {
		zones[fmt.Sprintf("%016x", i)] = "internet"
	}
	q := map[string]any{"op": "rezone", "bindings": zones}
	data, err := json.Marshal(q)
	if err != nil || len(data) <= size {
		t.Fatalf("invalid fixture: %d bytes in %d pipe, %v", len(data), size, err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	p := process{cmd: cmd, in: in, lines: make(chan json.RawMessage), generation: "generation"}
	start := time.Now()
	_, err = p.callWithin(q, 50*time.Millisecond)
	elapsed := time.Since(start)
	exit := cmd.Wait()
	if err == nil || !p.killed.Load() || elapsed >= 2*time.Second || exit == nil {
		t.Fatalf("deadline: err=%v killed=%v after %v exit=%v", err, p.killed.Load(), elapsed, exit)
	}
	p.disconnected = true
	if p.lostGeneration(exit) != "" {
		t.Fatal("write timeout authorized takeover")
	}
	if _, err = p.Call(q); err == nil || err.Error() != "controller stopped" {
		t.Fatalf("accepted replay: %v", err)
	}
}

func TestControllerDoesNotRetainWriteTimer(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	p := process{in: w, lines: make(chan json.RawMessage, 2)}
	for i := 0; i < 2; i++ {
		p.lines <- json.RawMessage(`{"status":"Partial"}`)
		if _, err := p.callWithin(map[string]any{"op": "status"}, 50*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond)
	}
	if p.killed.Load() {
		t.Fatal("late timeout")
	}
}
