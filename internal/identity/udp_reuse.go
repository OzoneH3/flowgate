package identity

import (
	"fmt"
	"sync"
	"time"
)

// A complete positive attribution of one exact native application run by its
// thread-group leader may be reused for one kernel socket. Every frozen group
// still needs a fresh UDP census showing exactly that socket (netns, inode,
// cookie), followed by two matching reads of the owner's generation, executable,
// revision, credentials and namespaces. Facts are captured at store time after
// full resolution, and the reuse window starts after that capture.
//
// Runtime classification is re-derived by the full resolver initially and on
// refresh, not by scanning mappings on each hit. A native process that loads a
// Wine runtime without exec can retain its native classification until that
// refresh. Full attribution is scheduled after at least Refresh and required
// again after Window; verification never extends the window. Partial, ambiguous
// or failed results, workers, witnesses and Wine/runtime/hosted applications are
// never reused. Every packet still receives a current policy decision.
//
// These checks re-verify the recorded owner, not descriptors passed to or
// inherited by other processes since the last census (SEMANTICS snapshot
// boundary). PID/start equality alone is never treated as permission authority.
type UDPAttributionReuse struct {
	resolve func(Flow) Attribution
	// Try, when set, is the non-waiting form of resolve used by TryResolve.
	Try func(Flow) (Attribution, bool)
	// RequireObservation is a scheduling hint. A hit forces the ordinary
	// cache-miss resolver, including its non-waiting behavior for TryResolve.
	RequireObservation func(Flow) bool
	Sockets            func() ([]Socket, error)
	PortSockets        func(uint16) ([]Socket, error)
	Running            func(pid int, start string) bool
	// Facts reads the recorded owner's raw task facts. Tests substitute models;
	// production reads /proc. Runtime classification belongs to the full resolver.
	Facts   func(pid int, start string) (holderTaskFacts, error)
	Now     func() time.Time
	Async   func(func())
	Refresh time.Duration
	Window  time.Duration
	Max     int

	mu      sync.Mutex
	entries map[string]*reusedAttribution
	ports   map[uint16]int // local port occupancy, bounded by entries
	// A bypass also invalidates older in-flight stores. Colliding ports can
	// only miss an insertion and require another independent resolution.
	withdrawn [256]uint64
}
type reusedAttribution struct {
	port        uint16
	attribution Attribution
	facts       holderTaskFacts // leader facts captured after the full resolution
	verified    time.Time
	refreshing  bool
}

// ownerFacts reads the thread-group leader's raw facts at its recorded generation.
func ownerFacts(pid int, start string) (holderTaskFacts, error) {
	return readHolderFacts(Holder{TGID: pid}, HolderMember{TID: pid, Start: start})
}

// factsMatchProcess ties raw task facts to the fully resolved process they claim
// to describe: same generation, executable, revision, user and namespaces.
func factsMatchProcess(f holderTaskFacts, p Process) bool {
	return f.Group == p.PID && f.Start == p.Start && f.Exe == p.Executable && f.Revision == p.ExecutableRevision && f.UID == p.UID && f.NetNS == p.NetNS && f.MountNS == p.MountNS && f.PIDNS == p.PIDNS
}

func NewUDPAttributionReuse(resolve func(Flow) Attribution) *UDPAttributionReuse {
	return &UDPAttributionReuse{resolve: resolve, PortSockets: UDPPortSockets, Running: InstanceRunning, Facts: ownerFacts, Now: time.Now, Async: func(fn func()) { go fn() }, Refresh: 10 * time.Second, Window: 30 * time.Second, Max: 256, entries: map[string]*reusedAttribution{}, ports: map[uint16]int{}}
}

func reuseKey(f Flow, s Socket) string {
	return fmt.Sprintf("%s|%s|%s|%d|%s", f.Direction, f.Local, s.NetNS, s.Inode, s.Cookie)
}

// Link-local endpoints keep per-datagram attribution: their interface mapping
// is part of the evidence and differs by remote.
func reuseEligible(f Flow) bool {
	if f.Protocol != "udp" || (f.Direction != "incoming" && f.Direction != "outgoing") || f.NetNS != NetNS() {
		return false
	}
	l, r := f.Local.Addr().Unmap(), f.Remote.Addr().Unmap()
	return !l.IsLinkLocalUnicast() && !r.IsLinkLocalUnicast() && !l.IsLinkLocalMulticast() && !r.IsLinkLocalMulticast()
}

// reusable admits only a complete, directly associated attribution whose single
// owner is an exact native application observed in its live thread-group leader
// without a holder witness. Wine, runtime-table, broker, hosted/Electron and
// worker-held sockets are never cached.
func reusable(a Attribution) bool {
	if a.Application == nil || a.Application.Key == "" || !a.VisibilityComplete || len(a.Sockets) != 1 || len(a.Owners) != 1 || a.Status != "directly-associated" {
		return false
	}
	p := a.Owners[0]
	if p.PID <= 0 || p.Start == "" || p.ThreadGroup != p.PID || p.HolderWitness != "" || p.Application.Kind != "native" || p.Application.Hosted != nil || !exactNativeHolder(p) || p.Application.Key != a.Application.Key {
		return false
	}
	return true
}

func (r *UDPAttributionReuse) Resolve(f Flow) Attribution {
	a, _ := r.resolveWith(f, func(f Flow) (Attribution, bool) { return r.resolve(f), true })
	return a
}

// TryResolve answers from verified reuse, else defers to Try without waiting.
// false carries no evidence and is never stored.
func (r *UDPAttributionReuse) TryResolve(f Flow) (Attribution, bool) {
	if r.Try == nil {
		return r.Resolve(f), true
	}
	return r.resolveWith(f, r.Try)
}

func (r *UDPAttributionReuse) resolveWith(f Flow, resolve func(Flow) (Attribution, bool)) (Attribution, bool) {
	if f.Protocol == "udp" && r.RequireObservation != nil && r.RequireObservation(f) {
		r.withdraw(f.Local.Port())
		// A different peer on this port can begin a store during the
		// observation. Do not retain it across a possible contradiction.
		a, ok := resolve(f)
		r.withdraw(f.Local.Port())
		return a, ok
	}
	if !reuseEligible(f) {
		return resolve(f)
	}
	port := f.Local.Port()
	r.mu.Lock()
	ticket, occupied := r.withdrawn[uint8(port)], r.ports[port] != 0
	r.mu.Unlock()
	if occupied {
		if a, ok := r.lookup(f); ok {
			return a, true
		}
	}
	a, ok := resolve(f)
	if ok {
		r.store(f, a, ticket)
	}
	return a, ok
}

func (r *UDPAttributionReuse) removeLocked(key string) {
	v := r.entries[key]
	delete(r.entries, key)
	r.ports[v.port]--
	if r.ports[v.port] == 0 {
		delete(r.ports, v.port)
	}
}

// A socket can be used in both directions and with different local addresses.
// Forget the whole port before observing it independently, even on a busy
// Try. A refresh additionally requires the original entry to remain current.
func (r *UDPAttributionReuse) withdraw(port uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.withdrawn[uint8(port)]++
	if r.ports[port] != 0 {
		for k, v := range r.entries {
			if v.port == port {
				r.removeLocked(k)
			}
		}
	}
}

// A non-empty port index only warrants a lookup. It never replaces a socket
// dump. A concurrent insertion can only cause a redundant fresh observation.
func (r *UDPAttributionReuse) lookup(f Flow) (Attribution, bool) {
	var sockets []Socket
	var err error
	if r.Sockets != nil { // explicit injected full-census provider
		sockets, err = r.Sockets()
	} else {
		sockets, err = r.PortSockets(f.Local.Port())
	}
	if err == nil {
		if current := receivers(sockets, f); len(current) == 1 {
			return r.reuse(f, reuseKey(f, current[0]))
		}
	}
	return Attribution{}, false
}

func (r *UDPAttributionReuse) reuse(f Flow, key string) (Attribution, bool) {
	r.mu.Lock()
	entry := r.entries[key]
	if entry == nil || !r.currentLocked(key, entry, r.Now()) {
		r.mu.Unlock()
		return Attribution{}, false
	}
	a := entry.attribution
	a.freshConnectionProof = false
	a.Owners = append([]Process(nil), a.Owners...)
	a.Sockets = append([]Socket(nil), a.Sockets...)
	stored := entry.facts
	r.mu.Unlock()
	// Fresh recorded-owner verification outside the lock. Both raw reads must
	// match the stored identity; runtime classification is refreshed separately.
	if !r.verifyOwner(a.Owners[0], stored) {
		r.mu.Lock()
		if r.entries[key] == entry {
			r.removeLocked(key)
		}
		r.mu.Unlock()
		return Attribution{}, false
	}
	r.mu.Lock()
	// Verification took time. Check both the entry and its age again.
	now := r.Now()
	if !r.currentLocked(key, entry, now) {
		r.mu.Unlock()
		return Attribution{}, false
	}
	refresh := now.Sub(entry.verified) >= r.Refresh && !entry.refreshing
	if refresh {
		entry.refreshing = true
	}
	r.mu.Unlock()
	if refresh {
		r.Async(func() { r.refresh(f, key, entry) })
	}
	return a, true
}

// verifyOwner re-establishes the recorded native owner's process generation,
// executable revision, credentials and namespaces. It does not reclassify
// runtime mappings or observe other holders of the socket.
func (r *UDPAttributionReuse) verifyOwner(p Process, stored holderTaskFacts) bool {
	if r.Running != nil && !r.Running(p.PID, p.Start) {
		return false
	}
	first, err := r.Facts(p.PID, p.Start)
	if err != nil || first != stored || !factsMatchProcess(first, p) {
		return false
	}
	second, err := r.Facts(p.PID, p.Start)
	return err == nil && second == first
}

// A refresh belongs only to the exact entry that scheduled it. Check before
// doing an expensive census and again at publication. Eviction, replacement
// or hard expiry while a scan was running must win over the late result.
func (r *UDPAttributionReuse) refresh(f Flow, key string, old *reusedAttribution) {
	r.mu.Lock()
	current := r.currentLocked(key, old, r.Now())
	r.mu.Unlock()
	if !current {
		return
	}

	a := r.resolve(f)
	// Keep the verified entry in place during the final fact read only
	// when the census still describes the same socket, application and
	// process. Concurrent hits still require their own socket and owner
	// checks. Any contradiction sends subsequent traffic to full resolution.
	same := reusable(a) && reuseKey(f, a.Sockets[0]) == key &&
		a.Application.Key == old.attribution.Application.Key && factsMatchProcess(old.facts, a.Owners[0])
	var facts holderTaskFacts
	if same {
		var err error
		facts, err = r.Facts(a.Owners[0].PID, a.Owners[0].Start)
		same = err == nil && facts == old.facts
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	if !r.currentLocked(key, old, now) {
		return
	}
	if !same {
		r.removeLocked(key)
		return
	}
	r.entries[key] = &reusedAttribution{port: old.port, attribution: a, facts: facts, verified: now}
}

func (r *UDPAttributionReuse) currentLocked(key string, entry *reusedAttribution, now time.Time) bool {
	if r.entries[key] != entry {
		return false
	}
	if age := now.Sub(entry.verified); age < 0 || age >= r.Window {
		r.removeLocked(key)
		return false
	}
	return true
}

func (r *UDPAttributionReuse) store(f Flow, a Attribution, ticket uint64) {
	if !reusable(a) {
		return
	}
	// Facts are captured after the full resolution and must describe exactly the
	// resolved process; otherwise nothing is stored. The window starts now.
	owner := a.Owners[0]
	facts, err := r.Facts(owner.PID, owner.Start)
	if err != nil || !factsMatchProcess(facts, owner) {
		return
	}
	key := reuseKey(f, a.Sockets[0])
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.Now()
	port := f.Local.Port()
	if ticket != r.withdrawn[uint8(port)] {
		return
	}
	var oldestKey string
	var oldest *reusedAttribution
	for k, v := range r.entries {
		if now.Sub(v.verified) >= r.Window {
			r.removeLocked(k)
		} else if oldest == nil || v.verified.Before(oldest.verified) {
			oldestKey, oldest = k, v
		}
	}
	if _, replacing := r.entries[key]; !replacing && len(r.entries) >= r.Max && oldest != nil {
		r.removeLocked(oldestKey)
	}
	if r.entries[key] == nil {
		r.ports[port]++
	}
	r.entries[key] = &reusedAttribution{port: port, attribution: a, facts: facts, verified: now}
}
