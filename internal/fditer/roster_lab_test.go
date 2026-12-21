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
	// Exercise the same explicit roster request used by the initial PID namespace daemon.
	r, err := LoadWithRoster(os.Getenv("FLOWGATE_ITERATOR_TEST_HELPER"), os.Getenv("IT_SHA"))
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
	// The Go test process has multiple threads and cannot supply a
	// singleton witness. Leave both targets with distinct live leaders.
	otherFD, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherFile := os.NewFile(uintptr(otherFD), "second")
	defer otherFile.Close()
	second := exec.Command("/bin/cat")
	second.ExtraFiles = []*os.File{otherFile}
	input, err := second.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { input.Close(); second.Wait() }()
	var other unix.Stat_t
	if err := unix.Fstat(otherFD, &other); err != nil {
		t.Fatal(err)
	}
	otherFile.Close()
	targets := []uint64{st.Ino, other.Ino}
	m, err := r.ExcludeSet(targets, 16384, MaxCensusFDs, until)
	if err != nil || len(m) == 0 {
		t.Fatal("two-target inventory", err)
	}
	for _, pid := range []int{os.Getpid(), child.Process.Pid, second.Process.Pid} {
		if _, ok := m[pid]; ok {
			t.Fatal("excluded matching group", pid)
		}
	}
	targets[1] += 1 << 32
	if m, err := r.ExcludeSet(targets, 16384, MaxCensusFDs, until); err == nil || m != nil {
		t.Fatal("partial target coverage")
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

// Exercise socketfs, anonymous inodes and a filesystem socket node in the
// same fresh task stream. A mode check alone cannot distinguish the latter.
func TestIteratorFileKindsGuest(t *testing.T) {
	if os.Getenv("FLOWGATE_BATCH_GUEST") != "1" {
		t.Skip("guest-only")
	}
	r, err := Load(os.Getenv("FLOWGATE_ITERATOR_TEST_HELPER"), os.Getenv("IT_SHA"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	path := t.TempDir() + "/test.sock"
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	dup, err := unix.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dup)
	node, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(node)
	ep, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(ep)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Second)
	rows, err := r.Read(unix.Gettid(), MaxFDs, until)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]uint64{fd: st.Ino, dup: st.Ino, node: 0, ep: 0}
	for _, row := range rows {
		id := int(row.FD)
		if inode, ok := want[id]; ok {
			if row.Inode != inode {
				t.Fatalf("fd %d: inode %d, want %d", id, row.Inode, inode)
			}
			delete(want, id)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing rows", want)
	}
	_, hits, err := r.Match(unix.Gettid(), MaxFDs, until, st.Ino)
	if err != nil || len(hits) != 2 || int(hits[0].FD) != fd || int(hits[1].FD) != dup {
		t.Fatal(hits, err)
	}
}
