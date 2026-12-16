package identity

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The child's /proc/PID/exe can still refer to the test runner just after
// Start. Take the initial pin only once the shell itself signals readiness.
func pinnedTestShell(t *testing.T) (*exec.Cmd, io.Writer) {
	t.Helper()
	c := exec.Command("/bin/sh", "-c", "printf R && read x && exec /bin/sleep 30")
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if c.ProcessState == nil {
			c.Process.Kill()
			c.Wait()
		}
	})
	var ready [1]byte
	if _, err := io.ReadFull(out, ready[:]); err != nil || ready[0] != 'R' {
		t.Fatalf("shell readiness %q, error %v", ready, err)
	}
	return c, in
}

func TestPinnedProcessLifetime(t *testing.T) {
	c, _ := pinnedTestShell(t)
	p, e := Inspect(c.Process.Pid)
	if e != nil {
		t.Fatal(e)
	}
	b, e := BindInstance("session", p)
	if e != nil {
		t.Fatal(e)
	}
	b.ID = "0123456789abcdef0123456789abcdef"
	h, e := PinInstance(b)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	if e = h.Check(); e != nil {
		t.Fatal(e)
	}
	// Simulated generation/namespace/exec changes; this is not an actual PID reuse.
	for _, kind := range []string{"start", "exe", "namespace", "uid", "thread"} {
		q := p
		switch kind {
		case "start":
			q.Start = "0"
		case "exe":
			q.ExecutableRevision = "new"
		case "namespace":
			q.NetNS = "other"
		case "uid":
			q.UID++
		case "thread":
			q.ThreadGroup++
		}
		if b.Matches(q) {
			t.Fatal(kind)
		}
	}
	c.Process.Kill()
	c.Wait()
	if e = h.Check(); e == nil {
		t.Fatal("exited pin live")
	}
	if e = h.Check(); e == nil {
		t.Fatal("retired pin revived")
	}
}

func TestPinnedDifferentExec(t *testing.T) {
	c, in := pinnedTestShell(t)
	p, e := Inspect(c.Process.Pid)
	if e != nil {
		t.Fatal(e)
	}
	b, e := BindInstance("session", p)
	if e != nil {
		t.Fatal(e)
	}
	h, e := PinInstance(b)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	target := stamp("/bin/sleep")
	if target == "" || target == p.ExecutableRevision {
		t.Fatal("expected a distinct sleep executable")
	}
	if _, err := io.WriteString(in, "go\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		next, err := Inspect(c.Process.Pid)
		if err == nil && next.ExecutableRevision == target {
			if next.Start != p.Start {
				t.Fatal("process generation changed")
			}
			if err := h.Check(); !errors.Is(err, errProcessIdentityRetired) {
				t.Fatalf("exec did not retire pin: %v", err)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("shell did not exec sleep")
}

// A failed inspection does not permanently retire a live pinned process.
func TestProcessHandleRetriesUnavailableInspection(t *testing.T) {
	p, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	binding, err := BindInstance("session", p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := PinInstance(binding)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.Target.PID = -1
	state, err := h.CheckState()
	if state != "unavailable" || err == nil {
		t.Fatalf("inspection: %s %v", state, err)
	}
	h.Target = binding
	state, err = h.CheckState()
	if state != "active" || err != nil {
		t.Fatalf("retry: %s %v", state, err)
	}
}
