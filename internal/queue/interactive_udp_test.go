package queue

import (
	"context"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/phasea"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestM2NoOvertakingOnMidFlushAnswer(t *testing.T) {
	r := Retainer{}
	ts := time.Now()
	for i, local := range []string{"192.0.2.1:8080", "192.0.2.1:8080", "192.0.2.1:9090"} {
		f := identity.Flow{NetNS: "n", Direction: "outgoing", Protocol: "udp", Local: netip.MustParseAddrPort(local), Remote: netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), uint16(7000+i))}
		if !r.Add(uint32(i+1), 100, daemon.Event{Flow: f, Token: "udp", Deadline: ts.Add(time.Minute), Rule: phasea.NetworkReview}) {
			t.Fatal(i)
		}
	}
	var got []uint32
	verdict := func(id uint32, ok bool) error {
		if !ok {
			t.Fatal(id)
		}
		got = append(got, id)
		return nil
	}
	first := true
	r.resolve = func(p held) string {
		if first {
			first = false
			return "pending"
		}
		return "allow"
	}
	if err := r.Flush(ts, nil, verdict, false); err != nil || !slices.Equal(got, []uint32{3}) {
		t.Fatal(got, err)
	}
	if n, b := r.gauges(); n != 2 || b != 200 {
		t.Fatal(n, b)
	}
	if err := r.Flush(ts, nil, verdict, false); err != nil || !slices.Equal(got, []uint32{3, 1, 2}) {
		t.Fatal(got, err)
	}
	if n, b := r.gauges(); n != 0 || b != 0 {
		t.Fatal(n, b)
	}
}

func TestUDPDeadlineIsNotAReviewableAttributionFailure(t *testing.T) {
	for _, stop := range []bool{false, true} {
		var expired atomic.Uint64
		var diagnostics []string
		var verdicts []uint32
		want := "deadline"
		if stop {
			want = "shutdown"
		}
		p := packetProcessor{ctx: context.Background(), expired: &expired,
			rejectPhase: func(id uint32, reason string) {
				if id != uint32(len(diagnostics))+1 || reason != want {
					t.Fatal(id, reason)
				}
				diagnostics = append(diagnostics, reason)
			},
			verdict: func(id uint32, allow bool, _ func() bool) (bool, error) {
				if allow || len(diagnostics) != len(verdicts)+1 {
					t.Fatal("missing diagnostic before refusal")
				}
				verdicts = append(verdicts, id)
				return false, nil
			},
		}
		p.process(packetJob{id: 1}, stop)
		if !p.processBatch([]packetJob{{id: 2}, {id: 3}}, stop, true) || expired.Load() != 3 || !slices.Equal(verdicts, []uint32{1, 2, 3}) {
			t.Fatal(diagnostics, verdicts, expired.Load())
		}
	}
}
