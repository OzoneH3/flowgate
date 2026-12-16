//go:build linux

package identity

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Drive the real RawConn path, while controlling what is sent on the socket.
type linkTestSocket struct {
	netlink.Socket
	syscall.Conn
	send func(netlink.Message) error
}

func (s linkTestSocket) Send(m netlink.Message) error { return s.send(m) }

func TestIndexedLinkReceiveDeadlineAndForeignSender(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := os.NewFile(uintptr(fds[0]), "link-reader")
	defer r.Close()
	w := os.NewFile(uintptr(fds[1]), "link-writer")
	defer w.Close()
	if err := r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	c := indexedLinkConn{Conn: netlink.NewConn(linkTestSocket{Conn: r, send: func(m netlink.Message) error { return nil }}, 21)}
	// The apparent reply has the right shape and header, but comes from a
	// different socket family. Also exercise the large-datagram receive path.
	request := netlink.Message{Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request, Sequence: 123, PID: 21}}
	for _, n := range []int{unix.SizeofIfInfomsg, 8192} {
		msg := netlink.Message{Header: netlink.Header{Type: unix.RTM_NEWLINK, Sequence: 123, PID: 21, Length: uint32(n + unix.NLMSG_HDRLEN)}, Data: make([]byte, n)}
		raw, err := msg.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(raw); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Execute(request); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("foreign sender, %d bytes: %v", n, err)
		}
	}
	if err := r.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Execute(request); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("missing reply ignored deadline: %v", err)
	}
}

func TestIndexedLinkSequenceOnRealTransport(t *testing.T) {
	udpPortLab(t)
	link, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err = link.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Send one real indexed query with a mismatched request sequence.
	data := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(data[4:8], 1)
	request := netlink.Message{Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request, Sequence: 123}, Data: data}
	for _, shift := range []uint32{0, 7} {
		tr := linkTestSocket{Conn: link, send: func(m netlink.Message) error {
			m.Header.Sequence += shift
			_, e := link.Send(m)
			return e
		}}
		c := indexedLinkConn{Conn: netlink.NewConn(tr, 0)}
		rows, err := c.Execute(request)
		if shift == 0 {
			if err != nil {
				t.Fatal(err)
			}
			flags, e := exactLinkFlags(1, rows)
			if e != nil || flags&unix.IFF_LOOPBACK == 0 {
				t.Fatal(flags, e)
			}
		} else if err == nil || len(rows) != 1 || rows[0].Header.Sequence != request.Header.Sequence+shift {
			t.Fatalf("wrong sequence accepted or did not receive expected reply: %v", err)
		}
	}
}

func TestIndexedLinkDetectsStateChangesAndDeletion(t *testing.T) {
	udpPortLab(t)
	const name = "fg-fresh-test"
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("link", "add", name, "type", "veth", "peer", "name", "fg-fresh-peer")
	exists := true
	defer func() {
		if exists {
			ip("link", "del", name)
		}
	}()
	nic, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	index := uint32(nic.Index)
	for _, state := range []string{"down", "up", "down", "up"} {
		ip("link", "set", name, state)
		flags, err := freshLinkFlags(index, "")
		if err != nil || (flags&unix.IFF_UP != 0) != (state == "up") || flags&unix.IFF_LOOPBACK != 0 {
			t.Fatalf("state %s flags %#x error %v", state, flags, err)
		}
	}
	if _, err := freshLinkFlags(index, "different-namespace"); err == nil {
		t.Fatal("accepted mismatched network namespace")
	}
	ip("link", "del", name)
	exists = false
	if _, err := freshLinkFlags(index, ""); err == nil {
		t.Fatal("deleted interface still resolved")
	}
	if flags, err := freshLinkFlags(1, ""); err != nil || flags&unix.IFF_LOOPBACK == 0 {
		t.Fatalf("subsequent loopback query: flags %#x error %v", flags, err)
	}
}
