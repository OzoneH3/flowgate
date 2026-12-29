package daemon

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"flowgate/internal/identity"
)

func groupFixture(f identity.Flow) identity.Attribution {
	p := whileOwner(451, "667", 123)
	p.NetNS = f.NetNS
	p.ExecutableRevision = "native-rev"
	p.Application = identity.Application{Key: "key", Revision: "rev", Executable: p.Executable, Kind: "native"}
	s := identity.Socket{Protocol: f.Protocol, Local: f.Local, Remote: f.Remote, UID: p.UID, NetNS: p.NetNS, Inode: 1, Cookie: f.Key()}
	return identity.Attribution{Status: "directly-associated", VisibilityComplete: true, Application: &p.Application, Owners: []identity.Process{p}, Sockets: []identity.Socket{s}, Fingerprint: f.Key()}
}

func groupFlow(proto, direction string, n int) identity.Flow {
	local, remote := netip.MustParseAddrPort("10.0.0.1:443"), netip.MustParseAddrPort("10.0.0.2:443")
	if direction == "outgoing" {
		local = netip.AddrPortFrom(local.Addr(), uint16(45000+n))
	} else {
		remote = netip.AddrPortFrom(remote.Addr(), uint16(45000+n))
	}
	return identity.Flow{Protocol: proto, Direction: direction, Local: local, Remote: remote, NetNS: "net:[1]", Interface: 3}
}

func TestBlockGroupScope(t *testing.T) {
	e := New(time.Minute)
	e.Resolve, e.LocalPeer = groupFixture, nil
	for _, dir := range []string{"incoming", "outgoing"} {
		for _, proto := range []string{"tcp", "udp"} {
			get := func(n int) Event { return e.Observe(groupFlow(proto, dir, n), "packet") }
			scope := func(v Event) string { return e.blockScopeLocked(&v, v.Attribution) }
			a, b := get(1), get(2)
			if scope(a) == "" || scope(a) != scope(b) || a.Attribution.Fingerprint == b.Attribution.Fingerprint {
				t.Fatal("expected same scope and distinct exact bindings", a, b)
			}
			for name, change := range map[string]func(*Event){
				"protocol": func(v *Event) { v.Flow.Protocol = "other" },
				"target":   func(v *Event) { v.Flow.Remote = netip.MustParseAddrPort("10.0.0.3:443") },
				"port": func(v *Event) {
					if dir == "outgoing" {
						v.Flow.Remote = netip.MustParseAddrPort("10.0.0.2:80")
					} else {
						v.Flow.Local = netip.MustParseAddrPort("10.0.0.1:80")
					}
				},
				"network":   func(v *Event) { v.Flow.NetworkScope.Revision = "new" },
				"device":    func(v *Event) { v.Flow.Interface++ },
				"namespace": func(v *Event) { v.Flow.NetNS = "other" },
				"uid":       func(v *Event) { v.Attribution.Owners[0].UID++ },
				"process":   func(v *Event) { v.Attribution.Owners[0].Start += "1" },
				"boot":      func(v *Event) { v.Attribution.Owners[0].BootID = "other" },
				"revision": func(v *Event) {
					v.Attribution.Owners[0].Application.Revision = "new"
					v.Attribution.Application.Revision = "new"
				},
				"ambiguous":   func(v *Event) { v.Attribution.VisibilityComplete = false },
				"shared":      func(v *Event) { v.Attribution.Owners = append(v.Attribution.Owners, identity.Process{}) },
				"socket":      func(v *Event) { v.Attribution.Sockets = append(v.Attribution.Sockets, identity.Socket{}) },
				"conflict":    func(v *Event) { v.Conflicts = []string{"other"} },
				"effect":      func(v *Event) { v.DecisionEffects = &DecisionEffects{BlockOnce: "different"} },
				"wine report": func(v *Event) { v.Attribution.ReportedWine = &identity.WineConnectionReport{} },
				"local peer":  func(v *Event) { v.LocalPeer = &identity.LocalPeer{} },
			} {
				v := b
				v.Attribution = groupFixture(v.Flow)
				change(&v)
				if scope(v) == scope(a) {
					t.Errorf("%s %s mixed %s", dir, proto, name)
				}
			}
			wine := func(app, prefix string) Event {
				v := b
				v.Attribution = groupFixture(v.Flow)
				v.Attribution.Status = "corroborated"
				w := identity.Application{Kind: "wine", Key: app, Revision: "pe-rev", Prefix: prefix, Runtime: "/runtime/wine", Executable: "/drive/" + app + ".exe"}
				v.Attribution.Application = &w
				v.Attribution.Owners[0].Application = w
				return v
			}
			w := scope(wine("one", "/a"))
			if w == "" || w == scope(wine("two", "/a")) || w == scope(wine("one", "/b")) {
				t.Fatal("runtime or prefix boundary")
			}
		}
	}
}

func TestBlockGroupReviewSet(t *testing.T) {
	e := New(time.Minute)
	ids := make([]string, maxBlockGroup)
	for i := range ids {
		ids[i] = fmt.Sprintf("%032x", i)
	}
	scope := e.blockMAC("scope", "test")
	token := e.blockToken(scope, ids, 123, false)
	slices.Reverse(ids)
	if got, err := e.reviewedBlockScope(token, ids, 123, false); err != nil || got != scope {
		t.Fatal(got, err)
	}
	for _, test := range []struct {
		ids   []string
		uid   uint32
		admin bool
	}{
		{ids[1:], 123, false}, {ids, 124, false}, {ids, 123, true}, {append(ids, randomID()), 123, false},
	} {
		if _, err := e.reviewedBlockScope(token, test.ids, test.uid, test.admin); err == nil {
			t.Fatal("accepted different snapshot or caller")
		}
	}
	other := New(time.Minute)
	other.Generation = e.Generation
	if _, err := other.reviewedBlockScope(token, ids, 123, false); err == nil {
		t.Fatal("accepted by different session")
	}
}
