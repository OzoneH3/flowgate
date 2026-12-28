package queue

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestQueueDatagramFraming(t *testing.T) {
	var data []byte
	for i, n := range []int{4, 4096, 65536} {
		b, err := (netlink.Message{Header: netlink.Header{Length: uint32(n + 16), Type: 16, Flags: netlink.Multi, Sequence: uint32(10 + i), PID: 73}, Data: bytes.Repeat([]byte{byte(i + 1)}, n)}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, b...)
	}
	rows, err := parseQueueDatagram(data)
	if err != nil || len(rows) != 3 {
		t.Fatal(len(rows), err)
	}
	for i, m := range rows {
		b, err := m.MarshalBinary()
		if err != nil || !bytes.Equal(b, data[:len(b)]) {
			t.Fatalf("message %d changed", i)
		}
		data = data[len(b):]
	}
	for _, n := range []uint32{0, 15, 32} {
		b := make([]byte, 16)
		binary.NativeEndian.PutUint32(b, n)
		if _, err := parseQueueDatagram(b); err == nil {
			t.Fatalf("length %d accepted", n)
		}
	}
}

func TestSizedReceiverFallback(t *testing.T) {
	c := netlink.NewConn(&testReceiveSocket{}, 21)
	if sizedReceiver(c) != c {
		t.Fatal("transport without raw descriptor must use library")
	}
}

// Exercise configuration-style Execute, multiple reads and interruption with
// a read-only indexed loopback query. No firewall or NFQUEUE access required.
func TestSizedReceiverDatagramLifetime(t *testing.T) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		t.Skip(err)
	}
	defer c.Close()
	conn := sizedReceiver(c)
	if conn == c || conn.PID() != c.PID() {
		t.Fatal("raw transport or port missing")
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	get := func() netlink.Message {
		b := make([]byte, unix.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(b[4:], 1)
		ms, err := conn.Execute(netlink.Message{Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request}, Data: b})
		if err != nil || len(ms) != 1 || ms[0].Header.Type != unix.RTM_NEWLINK {
			t.Fatal(len(ms), err)
		}
		return ms[0]
	}
	a := get()
	want := bytes.Clone(a.Data)
	b := get()
	clear(b.Data)
	if a.Header.Sequence == b.Header.Sequence || !bytes.Equal(want, a.Data) {
		t.Fatal("sequence or storage reused")
	}
	if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Receive(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestSizedReceiverCloseAndForeignDatagram(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := os.NewFile(uintptr(fds[0]), "test-read")
	defer r.Close()
	w := os.NewFile(uintptr(fds[1]), "test-write")
	defer w.Close()
	raw, err := r.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	s := sizedSocket{raw: raw}
	if err = r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{20, 16384} {
		if _, err = w.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		if _, err = s.Receive(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(size, err)
		}
	}
	started := make(chan struct{})
	s.raw = signaledRead{raw, started}
	finished := make(chan error, 1)
	go func() { _, err := s.Receive(); finished <- err }()
	<-started
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reader not interrupted")
	}
}

type signaledRead struct {
	syscall.RawConn
	started chan struct{}
}

func (s signaledRead) Read(read func(uintptr) bool) error {
	return s.RawConn.Read(func(fd uintptr) bool {
		done := read(fd)
		if !done && s.started != nil {
			close(s.started)
			s.started = nil
		}
		return done
	})
}
