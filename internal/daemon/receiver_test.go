package daemon

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"flowgate/internal/identity"
	"flowgate/internal/phasea"
)

func TestArrivalEvidenceIsNotIdentity(t *testing.T) {
	f := identity.Flow{Direction: "incoming", Protocol: "udp", NetNS: "n", Interface: 7,
		Local: netip.MustParseAddrPort("192.0.2.1:7777"), Remote: netip.MustParseAddrPort("192.0.2.2:5555")}
	b := make([]byte, 8)
	const generation = 0x100000005
	binary.NativeEndian.PutUint64(b, generation)
	one := func() identity.Attribution {
		return identity.Attribution{Status: "directly-associated", Fingerprint: "holder", VisibilityComplete: true,
			Sockets: []identity.Socket{{Protocol: "udp", NetNS: f.NetNS, Inode: 1, UID: 11, Local: f.Local, Remote: f.Remote, Cookie: hex.EncodeToString(b)}},
			Owners:  []identity.Process{{PID: 7, UID: 11, Start: "1"}}, Application: &identity.Application{Key: "holder", Revision: "build"}}
	}
	a := one()
	for _, addr := range []string{"192.0.2.1:7777", "0.0.0.0:7777"} {
		a.Sockets[0].Local = netip.MustParseAddrPort(addr)
		if n, ok := receiveCookie(f, a); !ok || n != generation {
			t.Fatalf("bad recipient %d, %v", n, ok)
		}
	}
	for name, change := range map[string]func(*identity.Flow, *identity.Attribution){
		"wrong-leg":  func(f *identity.Flow, a *identity.Attribution) { f.Direction = "outgoing" },
		"wire":       func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].Interface = 5 },
		"namespace":  func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].NetNS = "other" },
		"account":    func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].UID++ },
		"ambiguous":  func(f *identity.Flow, a *identity.Attribution) { a.Sockets = append(a.Sockets, a.Sockets[0]) },
		"incomplete": func(f *identity.Flow, a *identity.Attribution) { a.VisibilityComplete = false },
		"owner":      func(f *identity.Flow, a *identity.Attribution) { a.Owners = nil },
		"revision":   func(f *identity.Flow, a *identity.Attribution) { a.Application.Revision = "" },
		"wrong-peer": func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].Remote = f.Local },
		"unbound":    func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].Inode = 0 },
		"invalid":    func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].Cookie = "ffffffffffffffff" },
		"empty":      func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].Cookie = "0000000000000000" },
		"short":      func(f *identity.Flow, a *identity.Attribution) { a.Sockets[0].Cookie = "01" },
	} {
		t.Run(name, func(t *testing.T) {
			q, a := f, one()
			change(&q, &a)
			if _, ok := receiveCookie(q, a); ok {
				t.Fatal("insufficient evidence")
			}
		})
	}
	if !phasea.ReceiverMark(phasea.Arrival|1) || phasea.ReceiverMark(phasea.Deliver|1) {
		t.Fatal("arrival and permission namespaces crossed")
	}
}
func TestReceiveExpiryOnlyNarrows(t *testing.T) {
	a := time.Unix(100, 0)
	b := a.Add(time.Minute)
	for _, x := range [][2]time.Time{{a, b}, {b, a}, {a, {}}, {{}, a}} {
		if !sooner(x[0], x[1]).Equal(a) {
			t.Fatal(x)
		}
	}
}
