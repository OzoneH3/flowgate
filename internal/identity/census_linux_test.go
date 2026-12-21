package identity

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestCensusUnion(t *testing.T) {
	f := Flow{Local: netip.MustParseAddrPort("127.0.0.1:5000")}
	plan := censusPlan([]Flow{f, f})
	if len(plan.filter) != 12 {
		t.Fatal("duplicate port expanded filter")
	}
	for _, cause := range []error{unix.EINVAL, unix.EOPNOTSUPP, ErrSocketCensusCapacity, unix.EINTR, nil} {
		calls := 0
		end := time.Now().Add(time.Second)
		read := func(b []byte, kind netlink.HeaderType, limit int, keep func([]byte) bool, until time.Time, prime bool) ([]netlink.Message, error) {
			calls++
			if !prime || until != end || limit != 2 || kind != 20 {
				t.Fatal("lost proof bounds")
			}
			if calls == 1 {
				if len(b) != 68 {
					t.Fatal("missing filter")
				}
				if cause == nil {
					keep(make([]byte, 72))
				}
				return nil, cause
			}
			if len(b) != 56 {
				t.Fatal("still filtered")
			}
			return nil, nil
		}
		_, err := plan.query(make([]byte, 56), 2, func([]byte) bool { return true }, end, read)
		fallback := cause == unix.EINVAL || cause == unix.EOPNOTSUPP
		if (calls == 2) != fallback || (err == nil) != fallback {
			t.Fatalf("cause=%v calls=%d err=%v", cause, calls, err)
		}
	}
}
func TestCensusRepeat(t *testing.T) {
	a := Socket{Inode: 1, Cookie: "a"}
	for _, b := range []Socket{a, {Inode: 1, Cookie: "b"}, {Inode: 2, Cookie: "a"}} {
		if rows, err := uniqueProofRows([]Socket{a, b}); err == nil || rows != nil {
			t.Fatal("repeated identity admitted")
		}
	}
	if _, err := uniqueProofRows([]Socket{a, {Inode: 2, Cookie: "b"}, {}, {}}); err != nil {
		t.Fatal(err)
	}
}
func TestCensusFraming(t *testing.T) {
	var ack [16]byte
	b := diagTestMessage(unix.NLMSG_ERROR, 20)
	binary.NativeEndian.PutUint32(b[8:], 77)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_CAPPED)
	kernel := &unix.SockaddrNetlink{}
	if err := validateDiagAck(b, 0, kernel, ack); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 4, 6, 8, 16, 20, 35} {
		b[i] ^= 1
		if validateDiagAck(b, 0, kernel, ack) == nil {
			t.Fatal("accepted corrupt ack", i)
		}
		b[i] ^= 1
	}
	if _, err := readDiagUntil([]byte{unix.AF_INET}, 20, 5, nil, time.Now().Add(-1), true); err == nil {
		t.Fatal("expired")
	}
	d := diagReply{kind: 20, family: unix.AF_INET, limit: 2, keep: func([]byte) bool { return false }}
	row := diagTestMessage(20, 72)
	row[16] = unix.AF_INET
	for i := 0; i < 2; i++ {
		if _, err := d.consume(row, 0, kernel); err != nil {
			t.Fatal(err)
		}
	}
	if d.batches != 2 || len(d.rows) != 0 {
		t.Fatal("counted kept rows instead of batches")
	}
	done := diagTestMessage(unix.NLMSG_DONE, 4)
	binary.NativeEndian.PutUint32(done[8:], 2)
	if _, err := d.consume(done, 0, kernel); err == nil {
		t.Fatal("wrong DONE sequence")
	}
	binary.NativeEndian.PutUint32(b[8:], 1)
	binary.NativeEndian.PutUint32(b[16:], 1)
	if _, err := d.consume(b, 0, kernel); err == nil || errors.Is(err, unix.EINVAL) {
		t.Fatal("positive error after rows")
	}
}
func TestCensusGuest(t *testing.T) {
	if os.Getenv("FLOWGATE_BATCH_GUEST") != "1" {
		t.Skip()
	}
	t.Setenv("FLOWGATE_EXPERIMENTAL_CENSUS", "1")
	for _, p := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		var fs []Flow
		for i := 0; i < 264; i++ {
			port := uint16(31000 + i)
			if i%4 == 0 {
				fs = append(fs, Flow{Local: netip.AddrPortFrom(netip.IPv4Unspecified(), port)})
			}
			for _, f := range []int{unix.AF_INET, unix.AF_INET6} {
				typ := unix.SOCK_DGRAM
				if p == unix.IPPROTO_TCP {
					typ = unix.SOCK_STREAM
				}
				fd, e := unix.Socket(f, typ, 0)
				if e != nil {
					t.Fatal(e)
				}
				defer unix.Close(fd)
				var addr unix.Sockaddr = &unix.SockaddrInet4{Port: int(port)}
				if f == unix.AF_INET6 {
					unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
					addr = &unix.SockaddrInet6{Port: int(port)}
				}
				if e = unix.Bind(fd, addr); e != nil {
					t.Fatal(e)
				}
				if typ == unix.SOCK_STREAM && i%8 == 0 {
					if e = unix.Listen(fd, 10); e != nil {
						t.Fatal(e)
					}
				}
			}
		}
		for _, n := range []int{1, 63, 64, 65} {
			plan := censusPlan(append(append([]Flow{}, fs[:n]...), fs[0]))
			if (len(plan.filter) > 0) != (n <= 64) {
				t.Fatalf("wrong plan for %d", n)
			}
			before := unionDumps.Load()
			for pass := 0; pass < 2; pass++ {
				full, err := proofCensus([]byte{p}, 0, nil)
				if err != nil {
					t.Fatal(err)
				}
				var expected []Socket
				for _, s := range full {
					if plan.ports[s.Local.Port()] {
						expected = append(expected, s)
					}
				}
				multi := multipartDumps.Load()
				rows, err := proofCensus([]byte{p}, 0, plan)
				if n <= 64 && multipartDumps.Load() != multi {
					t.Fatal("small filter resumed across multiple data batches")
				}
				if err != nil || len(rows) != 2*n || !reflect.DeepEqual(rows, expected) {
					t.Fatalf("n=%d proto=%d expected=%d got=%d err=%v", n, p, len(expected), len(rows), err)
				}
			}
			if n <= 64 && unionDumps.Load()-before != 4 {
				t.Fatal("filter did not execute for both families and bookends")
			}
		}
	}
}

func TestCensusPrimeRejectsUntrustedAcknowledgement(t *testing.T) {
	var ack [16]byte
	b := diagTestMessage(unix.NLMSG_ERROR, 20)
	binary.NativeEndian.PutUint32(b[8:], 77)
	for _, peer := range []*unix.SockaddrNetlink{{Pid: 1}, {Groups: 1}} {
		if validateDiagAck(b, 0, peer, ack) == nil {
			t.Fatal("foreign ACK accepted")
		}
	}
	binary.NativeEndian.PutUint16(b[6:], 0)
	if validateDiagAck(b, unix.MSG_TRUNC, &unix.SockaddrNetlink{}, ack) == nil ||
		validateDiagAck(b[:35], 0, &unix.SockaddrNetlink{}, ack) == nil {
		t.Fatal("truncated ACK accepted")
	}
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_MULTI)
	if validateDiagAck(b, 0, &unix.SockaddrNetlink{}, ack) == nil {
		t.Fatal("multipart ACK accepted")
	}
	scratch := diagScratch()
	defer returnDiagScratch(scratch)
	if len(scratch) < 32768 {
		t.Fatal("short diagnostic buffer")
	}
}

func TestCensusMode(t *testing.T) {
	for _, mode := range []string{"", "0", "1"} {
		t.Setenv("FLOWGATE_EXPERIMENTAL_CENSUS", mode)
		if HolderEnumeration().CensusEnabled != (mode == "1") {
			t.Fatal("incorrect mode")
		}
	}
	if _, err := socketRows(nil, 0, 0, func([]byte) bool { return false }); err == nil {
		t.Fatal("unexpected proof narrowing")
	}
	if _, err := uniqueProofRows([]Socket{{State: 6, Cookie: "ffffffffffffffff"}, {State: 3, Cookie: "ffffffffffffffff"}}); err != nil {
		t.Fatal(err)
	}
}
