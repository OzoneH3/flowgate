//go:build socketprototype && linux && cgo

package phasea

import (
	udp "flowgate/internal/temporaryudp"
	"testing"
	"time"
)

func TestTemporaryUDPScope(t *testing.T) {
	v := udp.Request{Policy: Informed, Interface: "enp1s0", Reply: "same-socket", Port: 80, Target: "exact", Peer: "192.0.2.1", Zone: "internet"}
	const at = 17
	l, why := proposal(v, at)
	if why != "" || l.End != at+uint64(2*time.Minute) || l.Idle != uint64(30*time.Second) || l.Strict != 0 || l.Peer == 0 || l.Hi != l.Lo {
		t.Fatal(l, why)
	}
	for k, change := range map[string]func(*udp.Request){
		"port-list":     func(q *udp.Request) { q.Target = "any-port" },
		"port-zero":     func(q *udp.Request) { q.Port = 0 },
		"overlong":      func(q *udp.Request) { q.DurationMS = 900001 },
		"short":         func(q *udp.Request) { q.DurationMS = 999 },
		"unrestricted":  func(q *udp.Request) { q.Interface = "any-network" },
		"others":        func(q *udp.Request) { q.Reply = "reviewed-all-recipients" },
		"conflicting":   func(q *udp.Request) { q.Target = "one-port" },
		"any":           func(q *udp.Request) { q.Peer = "any" },
		"loopback":      func(q *udp.Request) { q.Peer = "127.0.0.1" },
		"link-local":    func(q *udp.Request) { q.Peer = "169.254.1.1" },
		"reserved":      func(q *udp.Request) { q.Peer = "240.0.0.1" },
		"unspecified":   func(q *udp.Request) { q.Peer = "0.1.2.3" },
		"other-profile": func(q *udp.Request) { q.Policy = "automatic" },
	} {
		t.Run(k, func(t *testing.T) {
			q := v
			change(&q)
			if _, why := proposal(q, at); why == "" {
				t.Fatal("unreviewable selection")
			}
		})
	}
	v.DurationMS = 900000
	v.Policy = Strict
	v.Peer = ""
	v.Target = "one-port"
	l, why = proposal(v, at)
	if why != "" || l.End != at+uint64(15*time.Minute) || l.Strict != 1 || l.Peer != 0 {
		t.Fatal(l, why)
	}
}

func TestTemporaryUDPAllAcknowledgements(t *testing.T) {
	g := &gate{interactive: interactive{window: &reviewWindow{Question: Question{ID: 1, Mode: "retry-only", Peers: []string{"192.0.2.1"}}}}}
	for _, policy := range []string{Informed, Strict} {
		for _, wide := range []bool{false, true} {
			for _, custom := range []bool{false, true} {
				q := udp.Request{Kind: "answer", Policy: policy, DurationMS: udp.DefaultDurationMS, Target: "exact"}
				if custom {
					q.DurationMS = 900000
				}
				if wide {
					q.Target = "one-port"
				}
				view := g.describeLocked(q, 19)
				for mask := range 32 {
					var supplied udp.Request
					supplied.MachineAcknowledged = mask&1 != 0
					supplied.HiddenRiskAcknowledged = mask&2 != 0
					supplied.ChangingAcknowledged = mask&4 != 0
					supplied.FutureAcknowledged = mask&8 != 0
					supplied.DurationChosen = mask&16 != 0
					want := mask&9 == 9 && supplied.HiddenRiskAcknowledged == (policy == Informed) && supplied.ChangingAcknowledged == wide && supplied.DurationChosen == custom
					if got := acknowledged(supplied, view); got != want {
						t.Fatalf("policy %s wide %v custom %v mask %d accepted %v", policy, wide, custom, mask, got)
					}
				}
			}
		}
	}
}
