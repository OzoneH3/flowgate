//go:build socketprototype && linux && cgo

package phasea

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flowgate/internal/identity"
	udp "flowgate/internal/temporaryudp"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Bind the reviewed Ethernet link to a single observed attachment.
// A relevant change retires the prior wire even if its ifindex is unchanged.
// Local address and route evidence are observed by FlowGate's ZoneManager.
func attachment(s *identity.NetworkSnapshot, name string, ix uint32) string {
	if s == nil || s.State != "ready" || s.NetNS != identity.NetNS() {
		return ""
	}
	var link identity.NetworkLink
	for _, l := range s.Links {
		if l.Index == ix && l.Name == name {
			link = l
		}
	}
	if link.Index == 0 || link.Flags&unix.IFF_UP == 0 || link.Flags&unix.IFF_RUNNING == 0 {
		return ""
	}
	var addresses []identity.NetworkAddress
	var routes []identity.NetworkRoute
	for _, a := range s.Addresses {
		if a.Interface == ix && !strings.Contains(a.Prefix, ":") {
			addresses = append(addresses, a)
		}
	}
	for _, r := range s.Routes {
		if r.Interface == ix && !strings.Contains(r.Prefix, ":") {
			routes = append(routes, r)
		}
	}
	if len(addresses) == 0 {
		return ""
	}
	b, _ := json.Marshal([]any{link, addresses, routes, ipv4Rules(s)})
	return string(b)
}

func (g *gate) changeLocked(index uint32, next string) error {
	g.changedLocked(udp.Outcome{Code: "state_changed", Reason: "attachment_changed"})
	if g.automatic != nil && g.automatic.index == index {
		g.stopAutoLocked("attachment_changed")
	}
	if g.window != nil && g.window.index == index {
		g.closeReviewLocked("superseded", "attachment_changed")
	}
	if next == "" || g.attachments[index] != next {
		for _, list := range []map[flow]sourceReceipt{g.cont.saved, g.cont.resumed, g.cont.seen} {
			for f := range list {
				if f.Iface == index {
					delete(list, f)
				}
			}
		}
	}
	if !g.attached {
		g.attachments[index] = next
		return nil
	}
	old, _ := g.wires.get(index)
	var w uint32
	if next != "" {
		for w == 0 || w == old {
			w = wireID()
		}
	}
	if err := g.wires.put(index, w, 0); err != nil {
		return g.failLocked(err)
	}
	g.attachments[index] = next
	log.Printf("phase-a wire if=%d previous=%d current=%d", index, old, w)
	// Retire permissions tied to the previous attachment.
	for i := uint32(0); i < 8; i++ {
		if l, ok := g.active.get(i); ok && l.Iface == index {
			if err := g.active.remove(i); err != nil {
				return g.failLocked(err)
			}
			g.forgetPermissionLocked(i, "permission_ended", "attachment_changed")
		}
	}
	return nil
}

// The destination model comes from the same immutable publication as
// application rules. A link observation can retire a binding, never redefine
// the peer zone or widen an existing authorization.
func ipv4Rules(s *identity.NetworkSnapshot) []string {
	var rules []string
	for _, raw := range s.Rules {
		if strings.HasPrefix(raw, "02") {
			rules = append(rules, raw)
		}
	}
	return rules
}

// IPv6 DAD and route notifications on a second link do not constitute an
// IPv4 permission change. Include policy routing, custom prefixes, peer
// classification, namespace and all evidence required for a real move.
func topologyKey(s *identity.NetworkSnapshot, z identity.NetworkZones) string {
	if s == nil || s.State != "ready" || s.NetNS != identity.NetNS() {
		return ""
	}
	var a []identity.NetworkAddress
	var r []identity.NetworkRoute
	for _, v := range s.Addresses {
		if !strings.Contains(v.Prefix, ":") {
			a = append(a, v)
		}
	}
	for _, v := range s.Routes {
		if !strings.Contains(v.Prefix, ":") {
			r = append(r, v)
		}
	}
	b, _ := json.Marshal([]any{s.NetNS, s.Links, a, r, ipv4Rules(s), z.Model, z.RegistryVersion, z.Local, z.Internet})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (g *gate) PublishZones(next identity.NetworkZones) error {
	g.Lock()
	defer g.Unlock()
	g.zones = next
	return g.rebindLocked(next.Network)
}
func (g *gate) Rebind(s *identity.NetworkSnapshot) error {
	g.Lock()
	defer g.Unlock()
	return g.rebindLocked(s)
}
func (g *gate) rebindLocked(s *identity.NetworkSnapshot) error {
	if g.broken != nil {
		return g.broken
	}
	next := topologyKey(s, g.zones)
	if next != g.topology {
		g.cont = continuity{}
		if err := g.rotateLocked("IPv4 scope"); err != nil {
			return err
		}
		g.topology = next
	}
	// A torn global dump suspends issuance until a stable replacement. It
	// does not establish that an independent link also changed. The event
	// watcher still retires every observed down/delete immediately.
	g.paused = next == "" || (s != g.zones.Network && topologyKey(g.zones.Network, g.zones) != next)
	if g.paused {
		g.cont = continuity{}
		log.Printf("phase-a suspended until network snapshots agree")
		return nil
	}
	for name, i := range g.links {
		n := attachment(s, name, i)
		if prior, ok := g.attachments[i]; !ok || prior != n {
			if err := g.changeLocked(i, n); err != nil {
				return err
			}
		}
	}
	return nil
}

// Subscribe before the first snapshot. Even a rapid down/up with two
// identical snapshots must invalidate the old link and reply bindings.
func (g *gate) watch(ctx context.Context) error {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, &netlink.Config{Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR})
	if err != nil {
		return err
	}
	s := identity.CollectNetwork()
	if err = g.Rebind(&s); err != nil {
		c.Close()
		return err
	}
	go func() {
		defer c.Close()
		fail := func(err error) { g.Lock(); defer g.Unlock(); g.failLocked(fmt.Errorf("phase-a link watcher: %w", err)) }
		for ctx.Err() == nil {
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				fail(err)
				return
			}
			msgs, err := c.Receive()
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				fail(err)
				return
			}
			changed := false
			for _, m := range msgs {
				if len(m.Data) < 8 {
					fail(errors.New("invalid link notification"))
					return
				}
				ix := binary.NativeEndian.Uint32(m.Data[4:8])
				var relevant bool
				g.Lock()
				for _, i := range g.links {
					if i == ix {
						relevant = true
					}
				}
				g.Unlock()
				if !relevant {
					continue
				}
				changed = true
				if m.Header.Type == unix.RTM_NEWLINK && len(m.Data) >= unix.SizeofIfInfomsg {
					flags := binary.NativeEndian.Uint32(m.Data[8:12])
					if flags&unix.IFF_UP != 0 && flags&unix.IFF_RUNNING != 0 {
						continue
					}
				}
				g.Lock()
				err = g.changeLocked(ix, "")
				g.Unlock()
				if err != nil {
					return
				}
			}
			if changed {
				snap := identity.CollectNetwork()
				for tries := 0; snap.State != "ready" && tries < 5; tries++ {
					time.Sleep(15 * time.Millisecond)
					snap = identity.CollectNetwork()
				}
				if g.Rebind(&snap) != nil {
					return
				}
			}
		}
	}()
	return nil
}
