package identity

import (
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"syscall"
	"time"
)

// ErrSocketCensusCapacity denotes an incomplete bounded census, never an empty one.
var ErrSocketCensusCapacity = errors.New("socket diagnostic capacity exceeded")

// Bound the accumulator while validating the complete multipart reply.
func boundedDiag(req []byte, limit int) ([]netlink.Message, error) {
	return filteredDiag(req, limit, nil)
}

func filteredDiag(req []byte, limit int, keep func([]byte) bool) ([]netlink.Message, error) {
	return readDiag(req, 20, limit, keep)
}

// Only retain scratch space, never transport, results or authorization
// evidence. Datagrams are parsed up to the exact received length and
// accepted payloads copied before this storage is returned.
var diagBuffers = make(chan *[65536]byte, 4)

func diagScratch() *[65536]byte {
	select {
	case buf := <-diagBuffers:
		return buf
	default:
		return new([65536]byte)
	}
}

func returnDiagScratch(buf *[65536]byte) {
	select {
	case diagBuffers <- buf:
	default:
	}
}

func readDiag(req []byte, kind netlink.HeaderType, limit int, keep func([]byte) bool) ([]netlink.Message, error) {
	return readDiagUntil(req, kind, limit, keep, time.Now().Add(2*time.Second), false)
}
func readDiagUntil(req []byte, kind netlink.HeaderType, limit int, keep func([]byte) bool, until time.Time, prime bool) ([]netlink.Message, error) {
	if len(req) == 0 {
		return nil, fmt.Errorf("empty diagnostic request")
	}
	if limit <= 0 {
		return nil, ErrSocketCensusCapacity
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	storage := diagScratch()
	defer returnDiagScratch(storage)
	buffer := storage[:]
	timeout := func() error {
		left := time.Until(until)
		if left <= 0 {
			return fmt.Errorf("diagnostic budget expired")
		}
		tv := unix.NsecToTimeval(left.Nanoseconds())
		return unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	}
	if err = timeout(); err != nil {
		return nil, err
	}
	if prime {
		if err = primeDiag(fd, buffer); err != nil {
			primeFailures.Add(1)
			return nil, err
		}
	}
	request := netlink.Message{Header: netlink.Header{Length: uint32(16 + len(req)), Type: kind, Flags: netlink.Request | netlink.Dump, Sequence: 1}, Data: req}
	data, err := request.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err = unix.Sendto(fd, data, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	d := diagReply{kind: kind, family: req[0], limit: limit, keep: keep}
	for first := true; time.Now().Before(until); first = false {
		if prime || !first {
			if err = timeout(); err != nil {
				return d.rows, err
			}
		}
		n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
		if err != nil {
			return d.rows, err
		}
		if n < 0 || n > len(buffer) {
			return nil, fmt.Errorf("invalid diagnostic length")
		}
		if !time.Now().Before(until) {
			break
		}
		done, err := d.consume(buffer[:n], flags, from)
		if err != nil || done {
			if prime && err == nil {
				primedDumps.Add(1)
				if d.batches > 1 {
					multipartDumps.Add(1)
				}
			}
			return d.rows, err
		}
	}
	return d.rows, fmt.Errorf("socket diagnostic time budget reached")
}

// One response, on a fresh socket, for one immutable request. Activity can
// expose partial rows with the error. A proof must discard any failed dump.
// Framing checks detect explicit interruption, not silent kernel omissions.
type diagReply struct {
	kind         netlink.HeaderType
	family       byte
	limit, total int
	keep         func([]byte) bool
	rows         []netlink.Message
	started      bool
	batches      int
}

func (d *diagReply) consume(b []byte, flags int, from unix.Sockaddr) (bool, error) {
	sender, ok := from.(*unix.SockaddrNetlink)
	if !ok || sender.Pid != 0 || sender.Groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(b) == 0 {
		return false, fmt.Errorf("incomplete socket diagnostic datagram")
	}
	firstRow := true
	for len(b) > 0 {
		// Parse in place. Never silently discard a short tail or stop on a
		// terminator followed by more data. Only retained rows need a copy.
		if len(b) < unix.NLMSG_HDRLEN {
			return false, fmt.Errorf("short diagnostic header")
		}
		size := binary.NativeEndian.Uint32(b)
		if size < unix.NLMSG_HDRLEN || uint64(size) > uint64(len(b)) {
			return false, fmt.Errorf("invalid diagnostic message length")
		}
		end := (int(size) + 3) &^ 3
		if end > len(b) {
			return false, fmt.Errorf("incomplete diagnostic padding")
		}
		kind := netlink.HeaderType(binary.NativeEndian.Uint16(b[4:]))
		f := binary.NativeEndian.Uint16(b[6:])
		if binary.NativeEndian.Uint32(b[8:]) != 1 || f&unix.NLM_F_DUMP_INTR != 0 {
			return false, fmt.Errorf("socket diagnostic dump interrupted")
		}
		data := b[unix.NLMSG_HDRLEN:size]
		b = b[end:]
		if kind == unix.NLMSG_ERROR {
			// A negative response can select a compatibility fallback only
			// before any data and when it is the entire reply.
			if !d.started && len(b) == 0 && len(data) >= 4+unix.NLMSG_HDRLEN {
				code := int32(binary.NativeEndian.Uint32(data))
				if code < 0 && code >= -4095 {
					return false, fmt.Errorf("socket diagnostics: %w", syscall.Errno(-code))
				}
			}
			return false, fmt.Errorf("invalid socket diagnostic error")
		}
		if f&unix.NLM_F_MULTI == 0 {
			return false, fmt.Errorf("non-multipart diagnostic response")
		}
		if kind == unix.NLMSG_DONE {
			if len(b) != 0 || len(data) != 4 || binary.NativeEndian.Uint32(data) != 0 {
				return false, fmt.Errorf("invalid diagnostic terminator")
			}
			return true, nil
		}
		if kind != d.kind || len(data) < 72 || data[0] != unix.AF_INET && data[0] != unix.AF_INET6 || d.kind != tcpDiagGetSock && data[0] != d.family {
			return false, fmt.Errorf("invalid socket diagnostic row")
		}
		if firstRow {
			d.batches++
			firstRow = false
		}
		d.started = true
		if d.keep != nil && !d.keep(data) {
			continue
		}
		if len(d.rows) >= d.limit || len(data) > 3*1024*1024-d.total {
			return false, ErrSocketCensusCapacity
		}
		d.total += len(data)
		d.rows = append(d.rows, netlink.Message{Data: append([]byte(nil), data...)})
	}
	return false, nil
}

// A fresh NOOP acknowledgement lets netlink learn the receive buffer
// size before the first data batch. It is not evidence of completeness.
func primeDiag(fd int, b []byte) error {
	var ack [16]byte
	binary.NativeEndian.PutUint32(ack[:], 16)
	binary.NativeEndian.PutUint16(ack[4:], unix.NLMSG_NOOP)
	binary.NativeEndian.PutUint16(ack[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(ack[8:], 77)
	if err := unix.Sendto(fd, ack[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	n, _, flags, from, err := unix.Recvmsg(fd, b, nil, 0)
	if err != nil {
		return err
	}
	if n != 36 {
		return fmt.Errorf("invalid acknowledgement size")
	}
	return validateDiagAck(b[:n], flags, from, ack)
}
func validateDiagAck(b []byte, flags int, from unix.Sockaddr, ack [16]byte) error {
	peer, ok := from.(*unix.SockaddrNetlink)
	if !ok || peer.Pid != 0 || peer.Groups != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(b) != 36 || binary.NativeEndian.Uint16(b[6:])&^uint16(unix.NLM_F_CAPPED) != 0 ||
		binary.NativeEndian.Uint32(b) != 36 || binary.NativeEndian.Uint16(b[4:]) != unix.NLMSG_ERROR ||
		binary.NativeEndian.Uint32(b[8:]) != 77 || binary.NativeEndian.Uint32(b[16:]) != 0 || string(b[20:36]) != string(ack[:]) {
		return fmt.Errorf("invalid socket diagnostic acknowledgement")
	}
	return nil
}
