package queue

import (
	"encoding/binary"
	"testing"
)

func TestQueueHeaderCopy(t *testing.T) {
	for _, ip := range []byte{4, 6} {
		for _, proto := range []byte{6, 17} {
			b := make([]byte, 60000)
			off := 60
			if ip == 4 {
				b[0], b[9] = 0x4f, proto
				binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
			} else {
				off = 40
				b[0], b[6] = 0x60, proto
				binary.BigEndian.PutUint16(b[4:], uint16(len(b)-off))
			}
			b[off+13] = 2
			f, token, err := Parse(b, "outgoing")
			if err != nil {
				t.Fatal(err)
			}
			prefix := b[:queueHeaderBytes]
			g, next, err := Parse(prefix, "outgoing")
			if err != nil || f != g || token != next {
				t.Fatalf("prefix changed IPv%d protocol %d observation", ip, proto)
			}
			n := uint32(len(b))
			if charge, err := packetCharge(prefix, &n); err != nil || charge != len(b) {
				t.Fatal(charge, err)
			}
			if _, err := packetCharge(prefix, nil); err == nil {
				t.Fatal("missing original length")
			}
			for _, bad := range []uint32{0, 79, 80, 59999, MaxAttributionBytes + 1, ^uint32(0)} {
				if _, err := packetCharge(prefix, &bad); err == nil {
					t.Fatal(bad)
				}
			}
			if n, err := packetCharge(b, nil); n != len(b) || err != nil {
				t.Fatal(n, err)
			}
		}
	}
}
