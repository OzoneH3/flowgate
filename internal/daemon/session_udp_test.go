package daemon

import (
	"flowgate/internal/identity"
	"net/netip"
	"testing"
)

func TestSessionRoutingIsOnlyAHint(t *testing.T) {
	for _, addr := range []string{"current", "any"} {
		for _, port := range []string{"current", "any"} {
			for _, direction := range []string{"incoming", "outgoing"} {
				t.Run(direction+"/"+addr+"/"+port, func(t *testing.T) {
					x := newSessionCase(t)
					f := x.flow(1)
					f.Direction = direction
					if x.needsUDPObservation(f) {
						t.Fatal("empty engine")
					}
					l := x.confirm(t, x.preview(t, x.Observe(f, "udp"), "allow", addr, port))
					r := x.UDPResolver(x.resolve)
					r.Try = func(identity.Flow) (identity.Attribution, bool) { return identity.Attribution{}, false }
					if !r.RequireObservation(f) {
						t.Fatal("no hint")
					}
					if _, ok := r.TryResolve(f); ok {
						t.Fatal("busy resolved")
					}
					g := f
					g.Remote = netip.AddrPortFrom(netip.MustParseAddr("10.0.0.99"), g.Remote.Port())
					if r.RequireObservation(g) != (addr == "any") {
						t.Fatal("address scope")
					}
					g = f
					if direction == "incoming" {
						g.Local = netip.AddrPortFrom(g.Local.Addr(), 9955)
					} else {
						g.Remote = netip.AddrPortFrom(g.Remote.Addr(), 9955)
					}
					if r.RequireObservation(g) != (port == "any") {
						t.Fatal("service scope")
					}
					g = f
					g.Direction = "incoming"
					if !r.RequireObservation(g) {
						t.Fatal("receive or reply")
					}
					g.Interface++
					if r.RequireObservation(g) {
						t.Fatal("unrelated device")
					}
					g = f
					g.NetNS += "different"
					if r.RequireObservation(g) {
						t.Fatal("unrelated namespace")
					}
					g = f
					g.Protocol = "tcp"
					if r.RequireObservation(g) {
						t.Fatal("unrelated protocol")
					}
					if err := x.revokeSession(l.ID, x.p.UID, false); err != nil || r.RequireObservation(f) {
						t.Fatal("stale hint", err)
					}
				})
			}
		}
	}
}
