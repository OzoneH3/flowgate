package identity

import (
	"bytes"
	"encoding/json"
	"testing"
)

type legacyAttribution Attribution

func (l legacyAttribution) MarshalJSON() ([]byte, error) { return Attribution(l).MarshalJSON() }
func TestAttributionWire(t *testing.T) {
	for _, s := range []string{"", "é", "\\\x00<>&\u2028\u2029", "\xff\xfe"} {
		a := Attribution{Application: &Application{Executable: s, Name: s, Revision: s, Key: s}, Owners: []Process{{PID: 321, Executable: s}}, Sockets: []Socket{}}
		presented := a.WithPermissionPresentation(PermissionTarget{Label: "presentation" + s})
		stale := presented
		stale.Application = nil
		for _, v := range []Attribution{{}, a, presented, stale} {
			legacy := legacyAttribution(v)
			for _, pair := range [][2]any{{legacy, v}, {&legacy, &v}, {[]legacyAttribution{legacy}, []Attribution{v}}, {map[string]any{"z": legacy, "a": legacy}, map[string]any{"z": v, "a": v}}, {(*legacyAttribution)(nil), (*Attribution)(nil)}} {
				for mode := 0; mode < 4; mode++ {
					enc := func(x any) []byte {
						var b bytes.Buffer
						e := json.NewEncoder(&b)
						if mode&1 == 1 {
							e.SetIndent("", " ")
						}
						if mode&2 == 2 {
							e.SetEscapeHTML(false)
						}
						if err := e.Encode(x); err != nil {
							t.Fatal(err)
						}
						return b.Bytes()
					}
					if !bytes.Equal(enc(pair[0]), enc(pair[1])) {
						t.Fatalf("projection mismatch %T mode %d string %q", pair[1], mode, s)
					}
				}
			}
		}
	}
}

func BenchmarkAttributionResponse(b *testing.B) {
	a := Attribution{Owners: []Process{{PID: 321, Executable: "some path"}}, Application: &Application{}, Sockets: make([]Socket, 2)}
	v := make([]Attribution, 128)
	for i := range v {
		v[i] = a
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := json.Marshal(v); err != nil {
			b.Fatal(err)
		}
	}
}
