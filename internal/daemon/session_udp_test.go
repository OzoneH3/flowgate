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
					if x.NeedsUDPObservation(f) {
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

func TestSessionRoutingInventoryAndLeader(t *testing.T) {
	x := newSessionCase(t)
	first, other := x.flow(1), x.flow(2)
	other.Remote = netip.AddrPortFrom(other.Remote.Addr(), 9922)
	install := func(f identity.Flow) *sessionBinding {
		l := x.confirm(t, x.preview(t, x.Observe(f, "udp"), "allow", "current", "current"))
		return x.sessions[l.ID].session
	}
	one, two := install(first), install(other)
	first.NetworkScope = x.Zones.ClassifyFlow(first)
	a := x.resolve(first)
	if !one.matchesOwner(first, a) {
		t.Fatal("original holder refused")
	}
	for name, change := range map[string]func(*identity.Process){
		"worker":            func(p *identity.Process) { p.ThreadGroup = 0 },
		"merged":            func(p *identity.Process) { p.HolderWitness = "different" },
		"invalid key":       func(p *identity.Process) { p.Application.Key = "other" },
		"missing namespace": func(p *identity.Process) { p.PIDNS = "" },
	} {
		a := x.resolve(first)
		change(&a.Owners[0])
		if _, ok := sessionOwner(first, a); ok || one.matchesOwner(first, a) {
			t.Fatal(name)
		}
	}
	a.Owners[0].PIDNS = "another"
	if one.matchesOwner(first, a) {
		t.Fatal("different PID namespace matched original pin")
	}
	one.pin.Close()
	if err := x.listReads.publish(x.Engine); err != nil {
		t.Fatal(err)
	}
	if len(x.sessions) != 1 || !two.pin.Alive() || x.NeedsUDPObservation(first) || !x.NeedsUDPObservation(other) {
		t.Fatal("pin retirement crossed service boundary")
	}
	for _, v := range x.events {
		if v.sessionPin == one.pin {
			t.Fatal("stale pin in events")
		}
	}
}

func TestSessionRoutingLatePinLoss(t *testing.T) {
	x := newSessionCase(t)
	f := x.flow(1)
	l := x.confirm(t, x.preview(t, x.Observe(f, "udp"), "allow", "current", "current"))
	s := x.sessions[l.ID].session
	f.NetworkScope = x.Zones.ClassifyFlow(f)
	a := x.resolve(f)
	app := *a.Application
	a.Application = &app
	a.Owners[0].Application.Hosted = &identity.Hosted{}
	if s.matchesOwner(f, a) {
		t.Fatal("owner-only hosted identity bypassed pin validation")
	}

	x.mu.Lock()
	defer x.mu.Unlock()
	stale := identity.StaleSessionPins([]*identity.SessionProcess{s.pin})
	if stale[s.pin] {
		t.Fatal("live pin marked stale")
	}
	s.pin.Close()
	x.pruneSessionPinsLocked(x.Now(), stale)
	if len(x.sessions) != 0 || x.NeedsUDPObservation(f) {
		t.Fatal("exit after inventory check escaped retirement")
	}
}
