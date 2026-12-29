// Package phasea binds protected UDP arrivals and temporary outgoing
// permissions to individual kernel sockets on enrolled wired links.
// Nothing in this package creates an ordinary application grant.
package phasea

import (
	"flowgate/internal/identity"
	"time"
)

// Live is set only once, before the daemon starts its queue or serves clients.
var Live Controller

const (
	Quarantine     uint32 = 0x08000000 // conntrack, independent of Approved and Preserved
	Sentinel       uint32 = 0xf6a00000 // queued packet, provisional, never valid by itself
	QueuedOld      uint32 = 0xf6a10000
	ResumeOrdinary uint32 = 0xf6a20000
	TicketBase     uint32 = 0xf6a40000
	Reply                 = "phase-a-reply"
	NetworkReview         = "temporary-udp-review"
)

type flow struct {
	Local, Peer, Iface uint32
	Sport, Dport       uint16
}
type lease struct {
	Epoch, End, Idle  uint64
	Iface, Peer       uint32
	Lo, Hi            uint16
	Broad, Wire, Slot uint32
	Zone, Strict      uint32
}
type binding struct {
	Flow       flow
	Epoch      uint64
	Wire, Slot uint32
}
type ticket struct {
	Key                                      binding
	Cutoff, Session, Version                 uint64
	Priority, Zone                           uint32
	Recipient, Label, Arrival, OriginalStamp uint64
	Trace                                    uint64
}

const (
	ReceiverID      uint32 = 0x0fffffff
	Arrival         uint32 = 0x80000000
	Response        uint32 = 0x90000000
	TemporaryReturn uint32 = 0xa0000000
	Deliver         uint32 = 0xb0000000
	DeliverReturn   uint32 = 0xc0000000
	OrdinaryReply          = "ordinary-reply"
)

func ReceiverMark(n uint32) bool {
	switch n &^ ReceiverID {
	case Arrival, Response, TemporaryReturn:
		return true
	}
	return false
}

// Incoming items keep their original microsecond witness until the
// last use. The independent outgoing ticket domain uses a zero witness.
type receiptKey struct {
	US        uint64
	Mark, Pad uint32
}

func (p *Item) receipt(mark uint32) receiptKey {
	return receiptKey{US: p.proof.Start / 1000, Mark: mark}
}

type sequence struct {
	Count, High, FloorUS, Wraps, Deferred, NoListener, Occupied, Closed, Unsupported uint64
	Cursor, lock                                                                     uint32
}

type arrival struct {
	Flow                                 flow
	Label, Start, Session, OriginalStamp uint64
	Priority, Wire                       uint32
}
type sent struct {
	Cookie, End, Attachment, Start uint64
	Wire, Continued                uint32
}

type kernelEvent struct {
	When, Cookie, Epoch, Limit uint64
	Flow                       flow
	Result, Direction          uint32
	Version                    uint64
	Restored, Ticket           uint32
	Trace                      uint64
}

type health struct{ Generation, Until, Attachment uint64 }
type pin struct{ Version, Cookie, End uint64 }
type conversation struct {
	Key     binding
	Version uint64
}
type reverse struct{ End, Cookie, Start uint64 }

// Each Item belongs to one queue generation and one NFQUEUE packet ID. The
// admission snapshot excludes grants issued after the packet was offered.
type Item struct {
	item                 uint64
	counted              bool
	reason               string
	window               *reviewWindow
	OriginalObservation  *identity.Attribution
	Reactivated          bool
	OriginIdentity       string
	OriginCookie         uint64
	offered              uint64
	originWire           uint32
	Flow                 identity.Flow
	ID, Original, Issued uint32
	Reply, Quarantined   bool
	PositiveClearance    bool
	Ingress              uint32
	Response             bool
	proof                arrival
	attachment           uint64
	ReleaseEpoch         uint64
	ReleaseUntil         time.Time
	PermissionEndNS      uint64 // Optional absolute CLOCK_BOOTTIME cutoff on ordinary receiver tickets.
	key                  binding
	session, version     uint64
	Zone                 uint32
}

// Refusal tags an item for diagnostics only. It cannot change a verdict.
func (p *Item) Refusal(reason string) { p.reason = reason }

func (p *Item) Ordinary() bool  { return p != nil && p.Ingress != 0 && !p.Reply }
func (p *Item) Candidate() bool { return p != nil && p.key.Epoch != 0 }

const (
	Local    uint32 = 1
	Internet uint32 = 2
)

func zoneValue(s string) uint32 {
	switch s {
	case "local":
		return Local
	case "internet":
		return Internet
	}
	return 0
}
func (p *Item) InZone(s identity.NetworkScope) bool {
	return s.State == "known" && p.Zone != 0 && zoneValue(s.Zone) == p.Zone
}

type Boundary func(action, generation string) error

type Controller interface {
	// Interfaces returns one or two enrolled devices, with an empty second slot for one.
	Interfaces() [2]string
	Interactive
	Install() error
	Detach() error
	Start() error
	End()
	EndForStop()
	Sent(*Item)
	Invalidate() error
	PublishZones(identity.NetworkZones) error
	Capture(id, mark uint32, f identity.Flow, stamp *time.Time) *Item
	Restrict(*Item, string)
	RememberVetoEvidence(*Item, []identity.Process) ([]identity.Process, bool)
	PolicyVeto(*Item, string, bool)
	Issue(*Item, time.Time) (uint32, error)
	Permit(*Item, uint64, string, time.Time) error

	Valid(*Item) bool
	Cancel(*Item)
}

func IsQuarantined(mark uint32) bool { return Live != nil && mark&Quarantine != 0 }
func Invalidate() error {
	if Live == nil {
		return nil
	}
	return Live.Invalidate()
}
