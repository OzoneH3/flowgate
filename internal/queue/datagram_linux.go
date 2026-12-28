package queue

import (
	"fmt"
	"syscall"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// sizedSocket uses the sole reader of an NFQUEUE binding. As in receiveSocket,
// configuration and multipart handling stay with the outer netlink.Conn.
// The original socket supplies the port ID, deadlines, writes and close.
type sizedSocket struct {
	*netlink.Conn
	raw syscall.RawConn
}

func sizedReceiver(c *netlink.Conn) *netlink.Conn {
	raw, err := c.SyscallConn()
	if err != nil {
		return c
	}
	return netlink.NewConn(&sizedSocket{c, raw}, c.PID())
}

func (s *sizedSocket) Send(m netlink.Message) error { _, err := s.Conn.Send(m); return err }
func (s *sizedSocket) SendMessages(m []netlink.Message) error {
	_, err := s.Conn.SendMessages(m)
	return err
}

func (s *sizedSocket) Receive() ([]netlink.Message, error) {
	// Linux MSG_TRUNC returns the full datagram length without copying it.
	// Allocate private storage exactly once. Attribute slices may outlive
	// this read, so nothing is recycled at the next callback.
	var b []byte
	var readErr error
	err := s.raw.Read(func(fd uintptr) bool {
		for {
			size, _, _, _, e := unix.Recvmsg(int(fd), nil, nil, unix.MSG_PEEK|unix.MSG_TRUNC|unix.MSG_DONTWAIT)
			if e == unix.EINTR {
				continue
			}
			if e != nil {
				readErr = e
				return e != unix.EAGAIN
			}
			if size < unix.NLMSG_HDRLEN {
				readErr = unix.EINVAL
				return true
			}
			b = make([]byte, (size+3)&^3)
			n, _, flags, from, e := unix.Recvmsg(int(fd), b, nil, unix.MSG_DONTWAIT)
			if e == unix.EINTR {
				continue
			}
			readErr = e
			if e != nil {
				return e != unix.EAGAIN
			}
			src, ok := from.(*unix.SockaddrNetlink)
			if !ok || src.Pid != 0 || src.Groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n != size {
				readErr = fmt.Errorf("unexpected queue datagram source or length")
			}
			return true
		}
	})
	if err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	return parseQueueDatagram(b)
}

// Use the same framing as mdlayher/netlink's Linux transport.
func parseQueueDatagram(b []byte) ([]netlink.Message, error) {
	raw, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, err
	}
	msgs := make([]netlink.Message, len(raw))
	for i, r := range raw {
		h := r.Header
		msgs[i] = netlink.Message{Header: netlink.Header{Length: h.Len, Type: netlink.HeaderType(h.Type), Flags: netlink.HeaderFlags(h.Flags), Sequence: h.Seq, PID: h.Pid}, Data: r.Data}
	}
	return msgs, nil
}
