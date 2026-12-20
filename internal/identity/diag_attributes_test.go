package identity

import (
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/mdlayher/netlink"
)

func TestDiagAttributesReference(t *testing.T) {
	data := make([]byte, 208)
	binary.NativeEndian.PutUint64(data[200:], 234)
	attrs, _ := netlink.MarshalAttributes([]netlink.Attribute{{Type: 2, Data: data}, {Type: 11, Data: []byte{1}}, {Type: 0x800b, Data: []byte{0}}, {Type: 22}, {Type: 11, Data: []byte{0}}})
	for i := 0; i <= len(attrs); i++ {
		compareDiag(t, attrs[:i])
	}
	for _, b := range [][]byte{{0, 0, 11, 0}, {1, 0, 11, 0}, {3, 0, 8, 0}, {255, 255, 1, 1}, {4, 0, 0, 0, 1}, {0, 0, 0, 0, 8, 0, 2, 0}} {
		compareDiag(t, b)
	}
}

func compareDiag(t *testing.T, b []byte) {
	t.Helper()
	attrs, err := netlink.UnmarshalAttributes(b)
	var want *bool
	var bytes *TCPBytes
	full := false
	for _, a := range attrs {
		if a.Type == 2 || a.Type == 8 || a.Type == 22 {
			full = true
		}
		if a.Type == 2 {
			bytes = parseTCPBytes(a.Data)
		}
		if a.Type == 11 && len(a.Data) == 1 {
			v := a.Data[0] != 0
			want = &v
		}
	}
	v, c, f, e := diagAttributes(b, true)
	if (err == nil) != (e == nil) || e == nil && (!reflect.DeepEqual(v, want) || !reflect.DeepEqual(c, bytes) || f != full) {
		t.Fatalf("length %d: %v %v %v %v vs %v %v %v %v", len(b), v, c, f, e, want, bytes, full, err)
	}
	if _, c, _, _ := diagAttributes(b, false); c != nil {
		t.Fatal("unexpected traffic counters")
	}
}
