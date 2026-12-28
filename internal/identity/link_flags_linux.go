package identity

import (
	"encoding/binary"
	diagnostics "flowgate/internal/serveprofile"
	"fmt"
	"runtime"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// linkIsLoopback queries this exact interface in the current network namespace.
// Unlike net.InterfaceByIndex, it requests one RTM_GETLINK reply rather than a
// full link dump. Nothing is retained between calls, including negative results.
type linkQueryConnection interface {
	SetDeadline(time.Time) error
	Execute(netlink.Message) ([]netlink.Message, error)
	Close() error
}
type pooledLinkConnection struct {
	ns   string
	conn linkQueryConnection
}
type linkQueryPool struct {
	idle chan pooledLinkConnection
	busy chan struct{}
}

func newLinkQueryPool(limit int) *linkQueryPool {
	return &linkQueryPool{make(chan pooledLinkConnection, limit), make(chan struct{}, limit)}
}

var loopbackQueries = newLinkQueryPool(8)

func linkIsLoopback(index uint32) bool {
	flags, err := freshLinkFlags(index, "")
	return err == nil && flags&unix.IFF_LOOPBACK != 0
}

func freshLinkFlags(index uint32, expectedNS string) (uint32, error) {
	defer diagnostics.Begin(diagnostics.LinkQuery).End()
	if index == 0 || index > 1<<31-1 {
		return 0, fmt.Errorf("invalid link index")
	}
	// A netlink connection belongs to the creating thread's network namespace.
	// Keep that thread fixed through checkout/dial/query; pooled connections from
	// another namespace are closed, never used to answer this observation.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ns := link("/proc/thread-self/ns/net")
	if ns == "" || (expectedNS != "" && ns != expectedNS) {
		return 0, fmt.Errorf("link namespace unavailable or changed")
	}
	return loopbackQueries.query(index, ns, time.Now().Add(time.Second), dialIndexedLink)
}

// Only transport connections are reused, never link observations. Each checkout
// is exclusive and sends a fresh indexed request with its own sequence. Any
// deadline/protocol/I/O failure discards the connection, including late replies.
func (p *linkQueryPool) query(index uint32, ns string, until time.Time, dial func() (linkQueryConnection, error)) (uint32, error) {
	select {
	case p.busy <- struct{}{}:
	default:
		timer := time.NewTimer(time.Until(until))
		defer timer.Stop()
		select {
		case p.busy <- struct{}{}:
		case <-timer.C:
			return 0, fmt.Errorf("link query capacity deadline")
		}
	}
	defer func() { <-p.busy }()
	var item pooledLinkConnection
	select {
	case item = <-p.idle:
	default:
	}
	if item.conn != nil && item.ns != ns {
		item.conn.Close()
		item.conn = nil
	}
	if item.conn == nil {
		c, err := dial()
		if err != nil {
			return 0, err
		}
		item = pooledLinkConnection{ns, c}
	}
	healthy := false
	defer func() {
		if healthy {
			p.idle <- item
		} else {
			item.conn.Close()
		}
	}()
	if err := item.conn.SetDeadline(until); err != nil {
		return 0, err
	}
	data := make([]byte, unix.SizeofIfInfomsg)
	data[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(data[4:8], index)
	rows, err := item.conn.Execute(netlink.Message{Header: netlink.Header{Type: unix.RTM_GETLINK, Flags: netlink.Request}, Data: data})
	if err != nil {
		return 0, err
	}
	flags, err := exactLinkFlags(index, rows)
	if err != nil {
		return 0, err
	}
	healthy = true
	return flags, nil
}

func exactLinkFlags(index uint32, rows []netlink.Message) (uint32, error) {
	if len(rows) != 1 || rows[0].Header.Type != unix.RTM_NEWLINK || len(rows[0].Data) < unix.SizeofIfInfomsg || rows[0].Header.Flags&netlink.Multi != 0 {
		return 0, fmt.Errorf("unexpected indexed link reply")
	}
	b := rows[0].Data
	if index == 0 || binary.NativeEndian.Uint32(b[4:8]) != index {
		return 0, fmt.Errorf("link index changed")
	}
	return binary.NativeEndian.Uint32(b[8:12]), nil
}

// The pool checks out each socket exclusively. Keep the receive buffer with
// the socket, but always request a new observation, with its own sequence.
// A reply is consumed and validated before the socket is returned to the pool.
type indexedLinkConn struct {
	*netlink.Conn
	buf [4096]byte
}

func dialIndexedLink() (linkQueryConnection, error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return nil, err
	}
	return &indexedLinkConn{Conn: c}, nil
}

func (c *indexedLinkConn) Execute(m netlink.Message) ([]netlink.Message, error) {
	req, err := c.Send(m)
	if err != nil {
		return nil, err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var n, flags int
	var from unix.Sockaddr
	var receiveErr error
	b := c.buf[:]
	// A zero-length peek with MSG_TRUNC returns the full datagram length on
	// Linux. A larger link description still gets a complete, one-off read.
	err = raw.Read(func(fd uintptr) bool {
		for {
			size, _, _, _, e := unix.Recvmsg(int(fd), nil, nil, unix.MSG_PEEK|unix.MSG_TRUNC|unix.MSG_DONTWAIT)
			if e == unix.EINTR {
				continue
			}
			if e != nil {
				receiveErr = e
				return e != unix.EAGAIN
			}
			if size > len(b) {
				b = make([]byte, size)
			}
			n, _, flags, from, receiveErr = unix.Recvmsg(int(fd), b, nil, unix.MSG_DONTWAIT)
			if receiveErr != unix.EINTR {
				return receiveErr != unix.EAGAIN
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if receiveErr != nil {
		return nil, receiveErr
	}
	sender, ok := from.(*unix.SockaddrNetlink)
	if !ok || sender.Pid != 0 || sender.Groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return nil, fmt.Errorf("unexpected link reply source or length")
	}
	rows := make([]netlink.Message, 1)
	if err := rows[0].UnmarshalBinary(b[:n]); err != nil {
		return nil, err
	}
	return rows, netlink.Validate(req, rows)
}
