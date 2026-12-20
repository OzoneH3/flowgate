package identity

import (
	"net/netip"
	"testing"
)

// A valid packet join can agree with two different kernel socket identities.
// These facts are deliberately insufficient for renewable shaping. This
// fixture models independent observations, never a successful handle join.
func TestWineUDPOwnerRowsCannotIdentifySocketGeneration(t *testing.T) {
	for _, tc := range []struct{ prefix, version, image string }{{"first", "11.0", `Z:\fixtures\a.exe`}, {"second", "10.0", `Z:\fixtures\b.exe`}} {
		t.Run(tc.prefix, func(t *testing.T) {
			f := Flow{Protocol: "udp", Direction: "outgoing", NetNS: "n", Local: netip.MustParseAddrPort("192.0.2.1:31123"), Remote: netip.MustParseAddrPort("198.51.100.4:7311")}
			s := Socket{Protocol: f.Protocol, NetNS: "n", Family: 2, Local: f.Local, Remote: f.Remote, State: 1, Inode: 45, Cookie: "0100000000000000"}
			row := WindowsOwner{PID: 4, Image: tc.image, Created: 300, Address: f.Local.Addr().String(), Port: f.Local.Port(), RemoteAddress: "0.0.0.0", Family: 4}
			udp := tableSnapshot{Family: 4, Schema: 3, Complete: true, Version: tc.version, Rows: []WindowsOwner{row, row}}
			ps := tableSnapshot{Family: 4, Schema: 3, Complete: true, Version: tc.version, Kind: "process-images", Rows: []WindowsOwner{{PID: 4, Created: 300, UnixPID: 213, Image: tc.image}}}
			before, ok := udpRuntimeOwner(f, s, udp, ps, 213)
			if !ok {
				t.Fatal("packet fixture invalid")
			}
			s.Inode++
			s.Cookie = "0200000000000000"
			f.Remote = netip.MustParseAddrPort("203.0.113.8:7312")
			s.Remote = f.Remote
			after, ok := udpRuntimeOwner(f, s, udp, ps, 213)
			if !ok || before != after || !stableUDPHandles(udp, udp, before) {
				t.Fatal("revisit evidence contract if current packet table includes socket identity")
			}
			// The grouped TCP shaping paths must keep UDP out.
			observers := &WineObservers{}
			if observers.ResolveShapingTCP([]Flow{f}) != nil {
				t.Fatal("UDP entered TCP proof")
			}
			other := row
			other.PID++
			other.Image = `Z:\fixtures\other.exe`
			udp.Rows[1] = other
			if _, ok := udpRuntimeOwner(f, s, udp, ps, 213); ok {
				t.Fatal("conflicting holder promoted")
			}
		})
	}
}
