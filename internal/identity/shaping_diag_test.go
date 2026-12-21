package identity

import (
	"encoding/binary"
	"errors"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"testing"
)

func TestShapingProofRejectsUnrelatedCorruptionAndPartialDumps(t *testing.T) {
	for _, mode := range []string{"corrupt", "interrupted", "capacity", "ok"} {
		calls := 0
		rows, err := shapingSocketRows([]byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP}, func(b []byte) bool { return binary.BigEndian.Uint16(b[4:]) == 9000 }, func(req []byte, limit int, keep func([]byte) bool) ([]netlink.Message, error) {
			calls++
			if limit != 3*1024*1024/72 || req[2] != 0 || binary.NativeEndian.Uint32(req[4:]) != ^uint32(0) || binary.BigEndian.Uint16(req[8:]) != 0 {
				t.Fatal("narrowed proof", req)
			}
			data := make([]byte, 72)
			data[0] = req[0]
			binary.BigEndian.PutUint16(data[4:], 9000)
			if !keep(data) {
				t.Fatal("discarded candidate")
			}
			unrelated := make([]byte, 72)
			unrelated[0] = req[0]
			if mode == "corrupt" && calls == 4 {
				unrelated = append(unrelated, 1)
			}
			if keep(unrelated) {
				t.Fatal("retained unrelated row")
			}
			var err error
			if calls == 4 {
				switch mode {
				case "interrupted":
					err = unix.EINTR
				case "capacity":
					err = ErrSocketCensusCapacity
				}
			}
			return []netlink.Message{{Data: data}}, err
		})
		if calls != 4 {
			t.Fatal(calls)
		}
		if mode == "ok" {
			if err != nil || len(rows) != 4 {
				t.Fatal(rows, err)
			}
		} else if rows != nil || err == nil || mode == "capacity" && !errors.Is(err, ErrSocketCensusCapacity) {
			t.Fatal(mode, rows, err)
		}
	}
}
