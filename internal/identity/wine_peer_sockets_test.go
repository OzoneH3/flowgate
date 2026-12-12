package identity

import (
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"flowgate/internal/fditer"
)

func TestPeerSocketsNeedLiveProcConfirmation(t *testing.T) {
	// Keep a fixed table in a child so the test's own /proc reads do not
	// change the descriptor count. Two descriptors alias the same socket.
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pair[1])
	sock := os.NewFile(uintptr(pair[0]), "test-socket")
	defer sock.Close()
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	c := exec.Command("cat")
	c.ExtraFiles = []*os.File{sock, sock}
	for range 260 {
		c.ExtraFiles = append(c.ExtraFiles, null)
	}
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); c.Wait() }()
	if _, err = in.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(out, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	pid := c.Process.Pid
	info, err := os.Stat(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 {
		t.Skip("no descriptor count available on this kernel")
	}
	want, err := readSocketFDs(pid, true)
	if err != nil || len(want) != 1 {
		t.Fatal(want, err)
	}
	var ino uint64
	for i := range want {
		ino = uint64(i)
	}
	for _, name := range []string{"complete", "read error", "partial", "new inode", "wrong fd", "out of range"} {
		t.Run(name, func(t *testing.T) {
			got, ok := peerSocketCandidates(pid, func(p, limit int, deadline time.Time) ([]fditer.Row, error) {
				if p != pid || limit != fditer.MaxFDs || deadline.IsZero() {
					t.Fatal("unbounded enumeration")
				}
				rows := make([]fditer.Row, info.Size())
				for i := range rows {
					rows[i].FD = uint32(i)
				}
				rows[3].Inode = ino
				rows[4].Inode = ino
				switch name {
				case "read error":
					return rows, syscall.EACCES
				case "partial":
					return rows[:6], nil
				case "new inode":
					rows[4].Inode++
				case "wrong fd":
					rows[4].FD = 5
				case "out of range":
					rows[4].FD = 65535
				}
				return rows, nil
			})
			if name == "complete" {
				if !ok || !maps.Equal(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
			} else if ok || got != nil {
				t.Fatalf("partial table escaped %v", got)
			}
		})
	}
}
