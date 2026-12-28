package queue

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/identity"
)

func TestPrivateAdmissionKeys(t *testing.T) {
	for _, local := range []netip.AddrPort{{}, netip.MustParseAddrPort("192.0.2.1:12"), netip.MustParseAddrPort("[fe80::a%eth0]:123"), netip.MustParseAddrPort("[::ffff:192.0.2.1]:99")} {
		w := holdWorkers()
		p := firstJob(1, 8001)
		p.flow.Local = local
		for i := range 2 {
			p.id = uint32(i + 1)
			p.flow.Remote = netip.AddrPortFrom(netip.MustParseAddr("198.51.100.9"), uint16(53+i))
			f := p.flow
			key := fmt.Sprintf("%s|%s|%s|%s", f.NetNS, f.Direction, f.Protocol, f.Local)
			exact := fmt.Sprintf("%s|%s|%s|%s|%s", f.NetNS, f.Protocol, f.Direction, f.Local, f.Remote)
			if !w.submitWait(context.Background(), p) || len(w.jobs[key]) != i+1 {
				t.Fatal("remote bypassed endpoint ordering", f)
			}
			j := w.jobs[key][i]
			if j.flowKey() != exact || j.key() != key || f.Key() != exact {
				t.Fatal("key format changed", j)
			}
		}
		w.stop()
	}
}

func TestVerdictUsesPreparedLimitsAndCurrentEpoch(t *testing.T) {
	for _, expire := range []bool{false, true} {
		var epoch uint64
		recorded := false
		p := packetProcessor{ctx: context.Background(), policyEpoch: func() uint64 { return epoch },
			preparePhase: func(_ uint32, v *daemon.Event, _ time.Time) bool {
				v.Rule = "once:prepared"
				if expire {
					v.Deadline = time.Now().Add(-time.Second)
				}
				return false
			}, verdict: func(_ uint32, allow bool, valid func() bool) (bool, error) {
				if !allow || valid() == expire {
					t.Fatal("lost prepared deadline")
				}
				epoch++
				if valid() {
					t.Fatal("ignored revocation")
				}
				return false, nil
			}, record: func(v daemon.Event, outcome string, _ error) {
				recorded = v.Rule == "once:prepared" && outcome == daemon.VerdictDropped
			}}
		p.finish(job(1, 8001), daemon.Event{Flow: identity.Flow{}, State: "allowed", Deadline: time.Now().Add(time.Minute)})
		if !recorded {
			t.Fatal("prepared decision lost")
		}
	}
}
