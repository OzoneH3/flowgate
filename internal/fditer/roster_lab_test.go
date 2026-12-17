package fditer

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Opt in only in the private guest. Create a higher FD deterministically
// between the read containing the trailer and the subsequent EOF probe.
func TestRosterAndTrailerGuest(t *testing.T) {
	if os.Getenv("FLOWGATE_BATCH_GUEST") != "1" {
		t.Skip("guest-only")
	}
	r, err := Load(os.Getenv("FLOWGATE_ITERATOR_TEST_HELPER"), os.Getenv("IT_SHA"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !r.HasRoster() {
		t.Fatal("roster unavailable")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	until := time.Now().Add(10 * time.Second)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "socket")
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	child := exec.Command("/bin/cat")
	child.ExtraFiles = []*os.File{file}
	in, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); child.Wait() }()
	// Close the parent's copy to leave one single-threaded matching
	// group; the observer itself must never become a negative.
	file.Close()
	fd, err = unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, target := range []uint64{st.Ino, st.Ino + 1<<32} {
		m, err := r.Exclude(target, 16384, MaxCensusFDs, until)
		if target != st.Ino {
			if err == nil || m != nil {
				t.Fatal("accepted an unwitnessed target")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := m[child.Process.Pid]; ok || len(m) == 0 {
			t.Fatalf("wrong exclusion for child: %v", ok)
		}
		if _, ok := m[os.Getpid()]; ok {
			t.Fatal("observer excluded")
		}
	}
	for _, change := range []bool{false, true} {
		err := r.iterate(unix.Gettid(), false, false, until, func(f io.Reader, b *readBuffer) error {
			n, err := f.Read(b[:])
			if err != nil || n < 16 || b[n-4] != 1 {
				return fmt.Errorf("first read %d, %v", n, err)
			}
			if change {
				high, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 512)
				if err != nil {
					return err
				}
				defer unix.Close(high)
			}
			n2, e := f.Read(b[n:])
			defer clear(b[:n+n2])
			t.Logf("change=%t through trailer=%d additional bytes=%d err=%v", change, n, n2, e)
			if !change && (e != io.EOF || n2 != 0) {
				return fmt.Errorf("unexpected record in control")
			}
			// A kernel fixed to make EOF terminal is also valid.
			if change && n2 > 0 && n2%rowSize != 0 {
				return fmt.Errorf("partial unexpected row")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
