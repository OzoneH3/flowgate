package phasea

import (
	"flowgate/internal/identity"
	udp "flowgate/internal/temporaryudp"
	"time"
)

// A one-shot watch records a question. Even in held mode it authorizes
// nothing. Keep an individual observation and deadline on each held item.
type Question struct {
	ID                        uint64
	Mode, Scope, Zone, Policy string
	Port                      uint16
	Peers                     []string
	End, FirstCutoff          uint64
	Held                      int
}
type reviewWindow struct {
	automatic bool
	Question
	index, wire  uint32
	generation   uint64
	approval     lease
	history      map[flow][]identity.Process
	started      uint64
	observed     []udp.Flow
	terminal     string
	first        uint64
	firstDone    bool
	pendingHolds int
}
type interactive struct {
	window   *reviewWindow
	draining map[flow]int
}

func (p *Item) Reviewable() bool {
	return p != nil && !p.Candidate() && !p.Reply && p.window != nil && p.Flow.Direction == "outgoing"
}
func (p *Item) Held() bool { return p != nil && p.OriginalObservation != nil }

type Interactive interface {
	Offer(*Item, identity.Attribution, uint64, time.Time) bool
	Reviewed(*Item) string
	Finish(*Item)
	Retain(*Item) bool
	Outcome(*Item, bool, error)
}
