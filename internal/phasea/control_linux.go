//go:build socketprototype && linux && cgo

package phasea

import (
	"context"
	"crypto/rand"
	"encoding/binary"

	"encoding/json"
	"errors"
	"flowgate/internal/identity"
	udp "flowgate/internal/temporaryudp"
	"fmt"
	"golang.org/x/sys/unix"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const alive = uint64(600 * time.Millisecond)
const ticketLife = uint64(200 * time.Millisecond)

type gate struct {
	ui        apiState
	automatic *automaticReview
	cont      continuity
	interactive
	temporary bool
	sync.Mutex
	maps
	candidates   map[binding][]identity.Process
	owner        *os.File
	record       manifest
	stateDir     string
	boundary     Boundary
	attached     bool
	pair         [2]string
	zones        identity.NetworkZones
	topology     string
	attachmentID uint64
	session      uint64
	review       uint64 // compare reviewed state separately from data-plane lifetime
	seq          uint32
	paused       bool
	links        map[string]uint32
	attachments  map[uint32]string
	broken       error
	removed      map[string]int
}

func now() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		panic(err)
	}
	return uint64(ts.Nano())
}
func nonce() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return (binary.NativeEndian.Uint64(b[:]) >> 2) + 1
}
func wireID() uint32 { return uint32(nonce()>>1) | 1 }
func writeJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err = os.WriteFile(path+".tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
func ipv4(ip netip.Addr) uint32 { b := ip.As4(); return binary.BigEndian.Uint32(b[:]) }
func tuple(f identity.Flow) flow {
	return flow{ipv4(f.Local.Addr()), ipv4(f.Remote.Addr()), f.Interface, f.Local.Port(), f.Remote.Port()}
}

const Supported = true

// The selection comes from privileged daemon startup, never a desktop request.
// The second slot is optional. Keep the two-slot journal representation so
// a daemon can still recognize an existing two-link enrollment exactly.
var wiredName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")

func (g *gate) Interfaces() [2]string { return g.pair }

func ethernet(name string) (uint32, error) {
	if !wiredName.MatchString(name) {
		return 0, errors.New("invalid enrolled Ethernet interface")
	}
	i, err := net.InterfaceByName(name)
	if err != nil || i.Index <= 0 || i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) != 6 {
		return 0, fmt.Errorf("unavailable Ethernet interface %q", name)
	}
	dir := "/sys/class/net/" + name
	kind, err := os.ReadFile(dir + "/type")
	if err != nil || strings.TrimSpace(string(kind)) != "1" {
		return 0, fmt.Errorf("non-Ethernet interface %q", name)
	}
	if _, err := os.Stat(dir + "/device"); err != nil {
		return 0, fmt.Errorf("unsupported virtual network %q", name)
	}
	for _, part := range []string{"wireless", "phy80211", "master"} {
		if _, err := os.Lstat(dir + "/" + part); !os.IsNotExist(err) {
			return 0, fmt.Errorf("unsupported interface %q", name)
		}
	}
	return uint32(i.Index), nil
}

func enrollment(selection string, resolve func(string) (uint32, error)) ([2]string, map[string]uint32, error) {
	var pair [2]string
	names := strings.Split(selection, ",")
	if len(names) > len(pair) {
		return pair, nil, errors.New("UDP verification supports one or two Ethernet interfaces")
	}
	links := make(map[string]uint32, len(names))
	for i, name := range names {
		if !wiredName.MatchString(name) || links[name] != 0 {
			return pair, nil, errors.New("expected distinct Ethernet interface names")
		}
		ix, err := resolve(name)
		if err != nil {
			return pair, nil, err
		}
		if ix == 0 || (i > 0 && ix == links[pair[0]]) {
			return pair, nil, errors.New("expected distinct Ethernet devices")
		}
		pair[i], links[name] = name, ix
	}
	return pair, links, nil
}

func Configure(ctx context.Context, barrier Boundary, stateDir, selection string, temporary bool) error {
	if Live != nil || os.Geteuid() != 0 {
		return errors.New("UDP verification requires one privileged daemon")
	}
	pair, links, err := enrollment(selection, ethernet)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(stateDir) || identity.NetNS() == "" {
		return errors.New("UDP receiver needs an absolute state directory and network namespace")
	}
	g := &gate{stateDir: filepath.Clean(stateDir), pair: pair, temporary: temporary, links: links, removed: map[string]int{}}
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	if err := privateRoot(); err != nil {
		return err
	}
	g.boundary = barrier
	g.attachments = map[uint32]string{}
	if err := g.recover(nil); err != nil {
		g.closeOwner()
		return err
	}
	if err := g.watch(ctx); err != nil {
		g.closeOwner()
		return err
	}
	Live = g
	go g.maintain(ctx)
	return nil
}
func (g *gate) resetLocked() error {
	if g.session != 0 || g.window != nil || g.automatic != nil {
		g.retireLocked("protection_stopped")
	}
	g.clearActivationLocked()
	if !g.attached {
		return nil
	}
	g.session = 0
	g.attachmentID = 0
	g.candidates = make(map[binding][]identity.Process)
	return errors.Join(g.health.clear(), g.arrivals.clear(), g.ordinary.clear(), g.active.clear(), g.pending.clear(), g.bindings.clear(), g.returns.clear(), g.denied.clear())
}
func (g *gate) failLocked(err error) error {
	if err != nil {
		g.cont = continuity{}
		g.retireLocked("inspection_failed")
		g.broken = err
		g.session = 0
		var closeErr error
		if g.attached {
			closeErr = errors.Join(g.health.clear(), g.active.clear())
		}
		log.Printf("phase-a suspended: %v (containment: %v)", err, closeErr)
	}
	return err
}
func (g *gate) Start() error {
	g.Lock()
	defer g.Unlock()
	if g.broken != nil {
		return g.broken
	}
	if !g.attached {
		return errors.New("detached gate")
	}
	if err := g.resetLocked(); err != nil {
		return g.failLocked(err)
	}
	g.session = nonce()
	g.changedLocked(udp.Outcome{Code: "protection_changed", Reason: "protection_started"})
	g.attachmentID = nonce()
	seq, ok := g.serial.get(0)
	if !ok {
		return g.failLocked(errors.New("receiver sequence unavailable"))
	}
	if seq.Count == 0 && seq.FloorUS == 0 {
		seq.FloorUS = now() / 1000
		if err := g.serial.put(0, seq, 0); err != nil {
			return g.failLocked(err)
		}
	}
	g.seq = uint32(nonce())
	if !g.paused && g.topology != "" {
		g.cont.resumed = g.cont.saved
	}
	g.cont.saved = nil
	log.Printf("m3 activation continuity candidates=%d", len(g.cont.resumed))
	return g.failLocked(g.health.put(0, health{g.session, now() + alive, g.attachmentID}, 0))
}
func (g *gate) End() {
	g.Lock()
	defer g.Unlock()
	g.cont.saved = nil
	g.failLocked(g.resetLocked())
}
func (g *gate) Invalidate() error {
	g.Lock()
	defer g.Unlock()
	if g.broken != nil {
		return g.broken
	}
	if g.session == 0 {
		return nil
	}
	// A review obtained before a policy edit cannot start a new permission.
	// All offered or issued items are stale, even if a rule is changed back.
	// The next send and each subsequent reply re-enter the daemon under the
	// new policy. No lifetime, idle end or recipient cookie is renewed here.
	return g.rotateLocked("policy")
}

// An expired health window after sleep clears all temporary authority. A
// simultaneous topology announcement must not turn a normal resume into
// a permanently broken controller or accidentally renew the old leases.
func (g *gate) rotateLocked(reason string) error {
	why := "policy_changed"
	if reason == "IPv4 scope" {
		why = "scope_changed"
	}
	if reason == "renewal" {
		why = "heartbeat_expired"
	}
	g.closeReviewLocked("superseded", why)
	g.changedLocked(udp.Outcome{Code: "state_changed", Reason: why})
	if g.session == 0 {
		return nil
	}
	h, ok := g.health.get(0)
	if !ok || h.Generation != g.session {
		return g.failLocked(errors.New("mismatched gate heartbeat"))
	}
	if h.Until <= now() {
		g.retireLocked("heartbeat_expired")
		if err := g.resetLocked(); err != nil {
			return g.failLocked(err)
		}
		g.attachmentID = nonce()
		h.Until = now() + alive
		reason = "expired heartbeat during " + reason
	}
	g.session = nonce()
	log.Printf("phase-a invalidate queued items reason=%s", reason)
	return g.failLocked(g.health.put(0, health{g.session, h.Until, g.attachmentID}, 0))
}

func match(l lease, f flow, wire uint32) bool {
	return wire != 0 && l.Iface != 0 && l.Iface == f.Iface && l.Wire == wire && l.Lo != 0 && l.Lo == l.Hi && l.Broad == 0 && l.Strict <= 1 &&
		(l.Peer == 0 || l.Peer == f.Peer) && l.Lo <= f.Dport && f.Dport <= l.Hi
}

func (g *gate) Capture(id, mark uint32, f identity.Flow, stamp *time.Time) *Item {
	quarantined := mark&0xffff0000 == QueuedOld && f.Direction == "outgoing"
	if (f.Direction != "incoming" && !quarantined && mark&0xffff0000 != Sentinel) || f.Protocol != "udp" || !f.Local.Addr().Is4() || !f.Remote.Addr().Is4() {
		return nil
	}
	g.Lock()
	defer g.Unlock()
	enrolled := false
	for _, index := range g.links {
		if f.Interface == index {
			enrolled = true
			break
		}
	}
	if !enrolled {
		return nil
	}
	p := &Item{Flow: f, ID: id, Quarantined: quarantined, Original: mark & 0xffff}
	if f.Direction == "incoming" {
		p = g.captureReceiveLocked(id, mark, f, stamp)
		if p == nil || p.Ordinary() {
			return p
		}
	}
	if !f.Local.Addr().IsGlobalUnicast() || !f.Remote.Addr().IsGlobalUnicast() || f.Local.Port() == 0 || f.Remote.Port() == 0 {
		return p
	}
	if _, ok := f.QueueOutputInterface(); !ok && !p.Reply {
		return p
	}
	if !p.Reply && enrolled && g.session != 0 && !g.paused {
		p.offered = now()
		p.attachment = g.attachmentID
		p.originWire, _ = g.wires.get(f.Interface)
	}
	if !g.temporary || !enrolled || g.session == 0 || g.paused {
		return p
	}
	p.Flow.NetworkScope = g.zones.ClassifyFlow(f)
	p.Zone = zoneValue(p.Flow.NetworkScope.Zone)
	if !p.InZone(p.Flow.NetworkScope) {
		return p
	}
	wire, ok := g.wires.get(f.Interface)
	if !ok {
		return p
	}
	for i := uint32(0); i < 8; i++ {
		if l, ok := g.active.get(i); ok && l.Zone == p.Zone && match(l, tuple(f), wire) && now() < l.End {
			p.session = g.session
			p.key = binding{tuple(f), l.Epoch, wire, l.Slot}
			p.item = nonce()
			p.PositiveClearance = l.Strict == 1
			if b, found := g.bindings.get(p.key); found {
				p.version = b.Version
			}
			break
		}
	}
	g.watchItemLocked(p, wire)
	return p
}
func (g *gate) validLocked(p *Item) bool {
	if p.Ordinary() {
		return p.Issued != 0 && p.session == g.session && g.receiverLive(p)
	}
	if p.Reply && !g.receiverLive(p) {
		return false
	}
	if !p.Candidate() || p.session != g.session || g.session == 0 || g.paused {
		return false
	}
	// Do not let a post-approval send overtake earlier retained
	// sends on this local endpoint. Unrelated endpoints stay independent.
	if !p.Reply && !p.Held() && g.draining[endpoint(p.key.Flow)] > 0 {
		return false
	}
	l, ok := g.active.get(p.key.Slot)
	if !g.temporary || !ok || l.Epoch != p.key.Epoch || l.Broad != 0 || l.Strict > 1 || p.PositiveClearance != (l.Strict == 1) || l.Zone != p.Zone || !p.InZone(g.zones.ClassifyFlow(p.Flow)) || now() >= l.End {
		return false
	}
	if wire, _ := g.wires.get(p.key.Flow.Iface); wire != p.key.Wire {
		return false
	}
	if value, ok := g.denied.get(p.key); ok && value&policyFence == 0 {
		return false
	}
	b, _ := g.bindings.get(p.key)
	return b.Version == p.version
}
func (g *gate) Valid(p *Item) bool {
	g.Lock()
	defer g.Unlock()
	return g.validLocked(p)
}
func (g *gate) Restrict(p *Item, reason string) {
	if !p.Candidate() {
		return
	}
	g.Lock()
	defer g.Unlock()
	if !g.attached {
		return
	}
	if l, ok := g.active.get(p.key.Slot); ok && l.Epoch == p.key.Epoch {
		g.failLocked(g.denied.put(p.key, l.End, 0))

	}
}
func (g *gate) Issue(p *Item, deadline time.Time) (uint32, error) {
	g.Lock()
	defer g.Unlock()
	if !g.validLocked(p) {
		return 0, errors.New("stale or restricted")
	}
	if v, ok := g.denied.get(p.key); ok && v&policyFence != 0 && (p.Reply || v&replyOnly == 0) {
		// Issue runs only after a new successful policy check under Engine.mu.
		// Retire packets predating the fence before dropping that fence.
		if err := g.clearFenceLocked(p.key, v); err != nil {
			return 0, g.failLocked(err)
		}
	}
	n := now()
	d := time.Until(deadline)
	if d <= 0 {
		return 0, errors.New("queue deadline")
	}
	t := ticket{Key: p.key, Trace: p.item, Cutoff: n + min(ticketLife, uint64(d)), Session: p.session, Version: p.version, Priority: p.Original, Zone: p.Zone}
	if p.Reply {
		t.Label = p.proof.Label
		t.Arrival = p.proof.Start
		t.OriginalStamp = p.proof.OriginalStamp
		t.Cutoff = min(t.Cutoff, p.proof.Start+uint64(61*time.Second))
		mark := DeliverReturn | p.Ingress
		if err := g.pending.put(p.receipt(mark), t, 1); err != nil {
			g.removed["receiver_issue_failed"]++
			return 0, err
		}
		p.Issued = mark
		return mark, nil
	}
	for tries := 0; tries < 16; tries++ {
		g.seq = g.seq%65535 + 1
		mark := TicketBase | g.seq
		err := g.pending.put(p.receipt(mark), t, 1)
		if err == syscall.EEXIST {
			continue
		}
		if err != nil {
			return 0, err
		}
		p.Issued = mark
		return mark, nil
	}
	return 0, errors.New("ticket busy")
}
func (g *gate) Cancel(p *Item) {
	if p != nil && p.Issued != 0 {
		g.Lock()
		defer g.Unlock()
		if g.attached && p.session == g.session {
			g.failLocked(g.pending.remove(p.receipt(p.Issued)))
		}
	}
}

func collect[K, V any](g *gate, name string, m table[K, V], expired func(K, V) bool) error {
	keys, err := m.keys()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if v, ok := m.get(k); ok && expired(k, v) {
			if err = m.remove(k); err != nil {
				return err
			}
			g.removed[name]++
		}
	}
	return nil
}
func (g *gate) sweepLocked() error {
	g.expireQuestionLocked()
	n := now()
	g.expireContinuityLocked(n)
	if err := g.expirePermissionsLocked(n); err != nil {
		return err
	}
	live := func(k binding) bool {
		l, ok := g.active.get(k.Slot)
		wire, _ := g.wires.get(k.Flow.Iface)
		return ok && l.Epoch == k.Epoch && n < l.End && wire == k.Wire
	}
	if err := collect(g, "active", g.active, func(_ uint32, v lease) bool {
		if v.End <= n {
			return true
		}
		if v.Iface == 0 {
			return false
		}
		wire, _ := g.wires.get(v.Iface)
		return v.Wire != wire
	}); err != nil {
		return err
	}
	for k := range g.candidates {
		if !live(k) {
			delete(g.candidates, k)
		}
	}
	return errors.Join(
		collect(g, "arrivals", g.arrivals, func(_ receiptKey, t arrival) bool { return n >= t.Start+uint64(61*time.Second) }),
		collect(g, "ordinary", g.ordinary, func(_ flow, t sent) bool { return n >= t.End }),
		collect(g, "pending", g.pending, func(_ receiptKey, t ticket) bool { return n >= t.Cutoff || (t.Key.Epoch != 0 && !live(t.Key)) }),
		collect(g, "bindings", g.bindings, func(k binding, v pin) bool { return n >= v.End || !live(k) }),
		collect(g, "denied", g.denied, func(k binding, end uint64) bool { return n >= end&^(policyFence|replyOnly) || !live(k) }),
		collect(g, "returns", g.returns, func(k conversation, v reverse) bool {
			if n >= v.End || !live(k.Key) {
				return true
			}
			if _, ok := g.denied.get(k.Key); ok {
				return true
			}
			p, _ := g.bindings.get(k.Key)
			return p.Version != k.Version
		}),
	)
}
func (g *gate) maintain(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	defer g.End()
	tick := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick++

			g.Lock()
			if len(g.ui.checks) != 0 {
				g.checkOutcomesLocked(now())
			}
			if g.session != 0 && tick%4 == 0 {
				// A missed lease never restarts the previous grants.
				if h, ok := g.health.get(0); !ok || h.Generation != g.session || now() >= h.Until {
					_ = g.rotateLocked("renewal")
				}
				if g.session != 0 {
					g.failLocked(g.health.put(0, health{g.session, now() + alive, g.attachmentID}, 0))
				}
			}
			if tick%5 == 0 {
				if g.temporary {
					g.pruneLocked(now())
				}
				if g.attached {
					g.failLocked(g.sweepLocked())
				} else if len(g.cont.saved) > 0 {
					g.expireContinuityLocked(now())
				}
			}
			g.Unlock()
		}
	}
}
