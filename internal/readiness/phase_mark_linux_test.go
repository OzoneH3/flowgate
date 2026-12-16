package readiness

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const sampleForeign uint32 = 0xff0000

func targetPayload(ct, nf uint32, rev uint32, mode, shift byte) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[4:], ct)
	binary.NativeEndian.PutUint32(b[8:], nf)
	if rev == 1 {
		b[12] = mode
	} else {
		b[13], b[14] = shift, mode
	}
	return b
}

func TestGuestXTMaskProof(t *testing.T) {
	for _, rev := range []uint32{1, 2} {
		for _, mode := range []byte{1, 2} {
			for _, mask := range []uint32{1, sampleForeign, 0x80000000, 0, 0x08000000, 0x10000000, 0x20000000, 0xff000000, ^uint32(0)} {
				b := targetPayload(mask, mask, rev, mode, 0)
				if validXT("target\x00", "CONNMARK\x00", rev, b) != (mask != 0 && mask&0x38000000 == 0) {
					t.Fatalf("mask %x mode %d revision %d", mask, mode, rev)
				}
				for _, bad := range [][]byte{targetPayload(mask, 0, rev, mode, 0), targetPayload(3, 1, rev, mode, 0), targetPayload(1, 1, rev, 0, 0), b[:13], nil} {
					if validXT("target\x00", "CONNMARK\x00", rev, bad) {
						t.Fatal("unproved mask or length")
					}
				}
			}
		}
	}
	b := targetPayload(1, 1, 2, 1, 1)
	if validXT("target\x00", "CONNMARK\x00", 2, b) {
		t.Fatal("shifted mask")
	}
	b[13] = 0
	if validXT("target\x00", "CONNMARK\x00", 3, b) || validXT("match\x00", "CONNMARK\x00", 2, b) {
		t.Fatal("unknown target")
	}
	for _, value := range []uint32{0, 1, 4, 0x100, 0x38000000} {
		m := make([]byte, 12)
		binary.NativeEndian.PutUint32(m[4:], value)
		m[8] = 1
		if validXT("match\x00", "connmark\x00", 1, m) != (value != 0 && value < 0x38000000) {
			t.Fatal(value)
		}
		m[8] = 2
		if validXT("match\x00", "connmark\x00", 1, m) {
			t.Fatal("unexpected flag")
		}
	}
}

// Native mark writers, unrelated xt priority ownership and an unstable
// configuration remain blockers even when a valid xt match was inspected.
func TestGuestXTStable(t *testing.T) {
	const owner = `{"rule":{"family":"ip","table":"mangle","chain":"out","handle":14,"expr":[{"xt":{"type":"target","name":"CONNMARK"}}]}}`
	const conflict = `{"rule":{"family":"ip6","table":"foreign","chain":"a","expr":[{"xt":{"type":"target","name":"CLASSIFY"}}]}}`
	data := func(body string) []byte { return []byte(`{"nftables":[` + body + `]}`) }
	if guestRules(data(owner), "phase") == nil {
		t.Fatal("unconfirmed xt")
	}
	for _, tc := range []struct {
		label, body      string
		change, fail, ok bool
	}{
		{"stable", owner, false, false, true},
		{"other", owner + "," + conflict, false, false, false},
		{"rotated", owner, true, false, false},
		{"removed", "", false, false, false},
		{"incomplete", owner, false, true, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			id := uint32(3)
			gen := func() (uint32, error) {
				if tc.change {
					id++
				}
				return id, nil
			}
			snap := func() ([]byte, error) { return data(tc.body), nil }
			proof := func(r markRule) error {
				if tc.fail || r.table != "mangle" || r.chain != "out" || r.family != "ip" || r.handle != 14 || len(r.names) != 1 || r.names[0] != "CONNMARK" {
					return errors.New("proof failed")
				}
				return nil
			}
			err := stableMarkProof(context.Background(), "phase", gen, snap, proof)
			if (err == nil) != tc.ok {
				t.Fatal(err)
			}
		})
	}
}

func TestGuestXTMatchesActualHandle(t *testing.T) {
	encode := func(attrs ...netlink.Attribute) []byte {
		b, err := netlink.MarshalAttributes(attrs)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	str := func(id uint16, v string) netlink.Attribute {
		return netlink.Attribute{Type: id, Data: []byte(v + "\x00")}
	}
	attr := func(id uint16, b []byte) netlink.Attribute { return netlink.Attribute{Type: id, Data: b} }
	data := encode(str(1, "CONNMARK"), attr(2, binary.BigEndian.AppendUint32(nil, 2)), attr(3, targetPayload(0xff0000, 0xff0000, 2, 2, 0)))
	el := encode(str(unix.NFTA_EXPR_NAME, "target"), attr(unix.NFTA_EXPR_DATA|netlink.Nested, data))
	exprs := encode(attr(unix.NFTA_LIST_ELEM|netlink.Nested, el))
	sample := func() map[uint16][]byte {
		return map[uint16][]byte{
			unix.NFTA_RULE_CHAIN: []byte("in\x00"), unix.NFTA_RULE_TABLE: []byte("test\x00"),
			unix.NFTA_RULE_HANDLE: binary.BigEndian.AppendUint64(nil, 9), unix.NFTA_RULE_EXPRESSIONS: exprs}
	}
	r := markRule{"ip", "test", "in", 9, []string{"CONNMARK"}}
	if err := r.check(sample()); err != nil {
		t.Fatal(err)
	}
	for i := range sample() {
		a := sample()
		delete(a, i)
		if r.check(a) == nil {
			t.Fatal("missing attribute", i)
		}
	}
	for _, wrong := range []markRule{
		{"ip", "test", "in", 8, r.names}, {"ip", "other", "in", 9, r.names}, {"ip", "test", "out", 9, r.names}, {"ip", "test", "in", 9, []string{"connmark"}},
	} {
		if wrong.check(sample()) == nil {
			t.Fatal("mismatched rule")
		}
	}
	if _, err := fields(encode(str(1, "x"), str(1, "x"))); err == nil {
		t.Fatal("duplicate attribute")
	}
}
