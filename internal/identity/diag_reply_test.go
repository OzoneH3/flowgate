package identity

import (
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func diagTestMessage(kind uint16, size int) []byte {
	b := make([]byte, 16+size)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_MULTI)
	binary.NativeEndian.PutUint32(b[8:], 1)
	if size >= 72 {
		b[16] = unix.AF_INET
	}
	return b
}

func TestDiagStrictFrames(t *testing.T) {
	kernel := &unix.SockaddrNetlink{}
	row := func() []byte { return diagTestMessage(20, 72) }
	done := func() []byte { return diagTestMessage(unix.NLMSG_DONE, 4) }
	change := func(b []byte, i int, v byte) []byte { b[i] = v; return b }
	for name, b := range map[string][]byte{
		"empty": nil, "short": row()[:15], "truncated": row()[:87], "tail": append(row(), 1),
		"length": change(row(), 0, 1), "wrong seq": change(row(), 8, 3), "nonmulti": change(row(), 6, 0),
		"interrupted":     change(row(), 6, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR),
		"interrupted end": change(done(), 6, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR),
		"overrun":         diagTestMessage(unix.NLMSG_OVERRUN, 72), "wrong family": change(row(), 16, unix.AF_INET6),
		"short row": diagTestMessage(20, 68), "short done": diagTestMessage(unix.NLMSG_DONE, 0),
		"failed": change(done(), 16, 1), "nonmulti done": change(done(), 6, 0),
		"trailing": append(done(), row()...), "padding": diagTestMessage(20, 73),
		"bad error": change(diagTestMessage(unix.NLMSG_ERROR, 20), 16, 1),
	} {
		d := diagReply{family: unix.AF_INET, kind: 20, limit: 1}
		if complete, err := d.consume(b, 0, kernel); err == nil || complete {
			t.Errorf("%s accepted", name)
		}
	}
	for _, c := range []struct {
		sender unix.Sockaddr
		flags  int
	}{{nil, 0}, {kernel, unix.MSG_TRUNC}, {kernel, unix.MSG_CTRUNC}, {&unix.SockaddrNetlink{Pid: 1}, 0}, {&unix.SockaddrNetlink{Groups: 1}, 0}} {
		d := diagReply{kind: 20, family: unix.AF_INET, limit: 1}
		if _, err := d.consume(done(), c.flags, c.sender); err == nil {
			t.Error("accepted incomplete or foreign message")
		}
	}
	for _, n := range []int{0, 1, 2} {
		d := diagReply{kind: 20, family: unix.AF_INET, limit: 2}
		for range n {
			b := row()
			if complete, err := d.consume(b, 0, kernel); complete || err != nil {
				t.Fatal(complete, err)
			}
			clear(b)
		}
		if complete, err := d.consume(done(), 0, kernel); !complete || err != nil || len(d.rows) != n {
			t.Fatal(complete, err)
		}
		for _, m := range d.rows {
			if m.Data[0] != unix.AF_INET {
				t.Fatal("borrowed mutable buffer")
			}
		}
	}
}

func TestDiagBudgetAndFallback(t *testing.T) {
	kernel := &unix.SockaddrNetlink{}
	row := diagTestMessage(20, 72)
	for _, d := range []diagReply{{kind: 20, family: unix.AF_INET, limit: 1}, {kind: 20, family: unix.AF_INET, limit: 2, total: 3*1024*1024 - 72}} {
		if ok, err := d.consume(row, 0, kernel); ok || err != nil {
			t.Fatal(ok, err)
		}
		if ok, err := d.consume(row, 0, kernel); ok || !errors.Is(err, ErrSocketCensusCapacity) {
			t.Fatal(ok, err)
		}
	}
	b := diagTestMessage(unix.NLMSG_ERROR, 20)
	code := -int32(unix.EINVAL)
	binary.NativeEndian.PutUint32(b[16:], uint32(code))
	d := diagReply{kind: 20, family: unix.AF_INET, limit: 1, keep: func([]byte) bool { return false }}
	if _, err := d.consume(b, 0, kernel); !errors.Is(err, unix.EINVAL) {
		t.Fatal(err)
	}
	if _, err := d.consume(row, 0, kernel); err != nil {
		t.Fatal(err)
	}
	if _, err := d.consume(b, 0, kernel); err == nil || errors.Is(err, unix.EINVAL) {
		t.Fatal("late fallback", err)
	}
}
