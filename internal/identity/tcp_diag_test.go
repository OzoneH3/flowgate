package identity

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestTCPPortDiagnostic(t *testing.T) {
	req := tcpPortRequest(0x1234)
	if len(req) != 60 || binary.BigEndian.Uint16(req[4:]) != 0x1234 {
		t.Fatalf("%x", req)
	}
	for i, b := range req {
		if i == 4 || i == 5 {
			continue
		}
		var want byte
		if i >= 44 && i < 56 {
			want = 255
		}
		if b != want {
			t.Fatalf("offset %d: %x", i, b)
		}
	}
	row := func(family byte, port uint16) netlink.Message {
		b := make([]byte, 72)
		b[0] = family
		binary.BigEndian.PutUint16(b[4:], port)
		binary.NativeEndian.PutUint32(b[68:], 42)
		return netlink.Message{Data: b}
	}
	msgs := []netlink.Message{row(unix.AF_INET6, 42), row(unix.AF_INET, 43), row(unix.AF_INET, 42)}
	rows, err := tcpPortReply(42, msgs, nil, nil)
	if err != nil || len(rows) != 2 || rows[0].Family != unix.AF_INET || rows[1].Family != unix.AF_INET6 {
		t.Fatal(rows, err)
	}
	for _, err := range []error{unix.EOPNOTSUPP, ErrSocketCensusCapacity, unix.EPERM} {
		calls := 0
		rows, e := tcpPortReply(42, msgs, err, func() ([]Socket, error) { calls++; return batchSockets(), nil })
		if e != nil || calls != 1 || len(rows) != 4 || rows[0].Inode != 1 {
			t.Fatal(rows, e, calls)
		}
	}
	if rows, e := tcpPortReply(42, msgs, errors.New("interrupted"), nil); e == nil || rows != nil {
		t.Fatal("used partial dump")
	}
	bad := row(unix.AF_INET, 43)
	bad.Data = append(bad.Data, 3, 0, 1, 0)
	for _, m := range []netlink.Message{{}, row(99, 43), bad} {
		if rows, e := tcpPortReply(42, append(msgs, m), nil, nil); e == nil || rows != nil {
			t.Fatal("accepted malformed row", m)
		}
	}
}

func TestTCPPortRechecksSocket(t *testing.T) {
	batchHolderModel(t)
	saved := socketDumps
	defer func() { socketDumps = saved }()
	f := batchFlow("tcp", "192.0.2.10:40001", "203.0.113.9:443")
	for _, test := range []string{"replacement", "additional", "conflict", "closed", "error"} {
		calls := 0
		socketDumps.tcpPort = func(port uint16) ([]Socket, error) {
			calls++
			if port != 40001 {
				t.Fatal(port)
			}
			s := batchSockets()[0]
			if calls == 1 {
				return []Socket{s}, nil
			}
			other := s
			other.Cookie = "ffffffff00000002"
			switch test {
			case "replacement":
				return []Socket{other}, nil
			case "additional":
				other.Inode++
				return []Socket{s, other}, nil
			case "conflict":
				return []Socket{s, other}, nil
			case "closed":
				return nil, nil
			default:
				return []Socket{s}, unix.EIO
			}
		}
		a := Resolve(f)
		want := ReasonSocketChanged
		if test == "error" || test == "conflict" {
			want = ReasonSocketCensusUnavailable
		}
		if calls != 2 || a.ReasonCode != want || a.Application != nil {
			t.Fatalf("%s (%d): %+v", test, calls, a)
		}
	}
	f.Direction = "incoming"
	if _, kind := resolveDump(f); kind != "full" {
		t.Fatal(kind)
	}
	f.Direction = "outgoing"
	f.Local = netip.AddrPort{}
	if _, kind := resolveDump(f); kind != "full" {
		t.Fatal(kind)
	}
}

func TestTCPPortLive(t *testing.T) {
	check := func(port uint16) {
		t.Helper()
		full, err := Sockets()
		if err != nil {
			t.Fatal(err)
		}
		var want []Socket
		for _, s := range full {
			if s.Protocol == "tcp" && s.Local.Port() == port {
				want = append(want, s)
			}
		}
		for _, req := range [][]byte{tcpPortRequest(port), tcpPortFilter(port)} {
			msgs, err := readDiag(req, tcpDiagGetSock, 4096, nil)
			if len(req) > 60 && errors.Is(err, unix.EINVAL) {
				t.Log("kernel declined optional equality predicate")
				continue
			}
			if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPERM) {
				t.Skip(err)
			}
			got, err := tcpPortReply(port, msgs, err, nil)
			if err != nil || len(want) != len(got) || fingerprint(nil, want) != fingerprint(nil, got) {
				t.Fatalf("port %d: %v full=%+v filtered=%+v", port, err, want, got)
			}
		}
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		fd, e := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if family == unix.AF_INET6 && errors.Is(e, unix.EAFNOSUPPORT) {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		defer unix.Close(fd)
		var addr unix.Sockaddr = &unix.SockaddrInet4{}
		if family == unix.AF_INET6 {
			addr = &unix.SockaddrInet6{}
			if e = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0); e != nil {
				t.Fatal(e)
			}
		}
		if e = unix.Bind(fd, addr); e != nil {
			t.Fatal(e)
		}
		bound, e := unix.Getsockname(fd)
		if e != nil {
			t.Fatal(e)
		}
		var port uint16
		switch a := bound.(type) {
		case *unix.SockaddrInet4:
			port = uint16(a.Port)
		case *unix.SockaddrInet6:
			port = uint16(a.Port)
		}
		check(port)
		if e = unix.Listen(fd, 10); e != nil {
			t.Fatal(e)
		}
		check(port)
		c, e := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		server, _, e := unix.Accept(fd)
		if e != nil {
			t.Fatal(e)
		}
		defer unix.Close(server)
		check(port)
		check(uint16(c.LocalAddr().(*net.TCPAddr).Port))
	}
}

func TestTCPPortPredicateFallback(t *testing.T) {
	for _, failure := range []error{unix.EINVAL, unix.EOPNOTSUPP, unix.EINTR} {
		calls := 0
		rows, err := queryTCPPort(0x8123, func(req []byte, k netlink.HeaderType, n int, keep func([]byte) bool) ([]netlink.Message, error) {
			calls++
			if k != tcpDiagGetSock || n != 3*1024*1024/72 || keep != nil || string(req[:60]) != string(tcpPortRequest(0x8123)) {
				t.Fatal(req)
			}
			if calls == 1 {
				u := binary.NativeEndian
				if len(req) != 72 || u.Uint16(req[60:]) != 12 || u.Uint16(req[62:]) != 1 || req[64] != 11 || req[65] != 8 || u.Uint16(req[66:]) != 12 || u.Uint16(req[68:]) != 0 || u.Uint16(req[70:]) != 0x8123 {
					t.Fatal(req)
				}
				return []netlink.Message{{Data: []byte{1}}}, failure
			}
			if len(req) != 60 {
				t.Fatal(req)
			}
			return nil, nil
		})
		if len(rows) != 0 || failure == unix.EINTR && (err != failure || calls != 1) || failure != unix.EINTR && (err != nil || calls != 2) {
			t.Fatal(calls, rows, err)
		}
	}
}
