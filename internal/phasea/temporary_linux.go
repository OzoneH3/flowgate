//go:build socketprototype && linux && cgo

package phasea

import (
	udp "flowgate/internal/temporaryudp"
	"net/netip"
	"time"
)

// A reviewed permission applies to the whole machine, including other
// accounts. This is separate from application authorization and defaults off.
const (
	Strict   = "positive-clearance"
	Informed = "informed"
	Notice   = "Machine-wide UDP permission for every account. An unidentified app may have a hidden Block or Ask. Confirmed restrictions still apply. Replies go only to the same socket. End stops further use of this permission. Packets already released may still arrive."
)

// A projection of the selected scope, not a grant. No acknowledgement is
// assumed. The only insertion path consumes the stored preview and requires
// the matching explicit consent from its authenticated operator.
func proposal(q udp.Request, stamp uint64) (lease, string) {
	if q.Reply != "same-socket" || !wiredName.MatchString(q.Interface) || q.Interface == "any-network" ||
		q.Port == 0 || zoneValue(q.Zone) == 0 || (q.Policy != Strict && q.Policy != Informed) {
		return lease{}, "invalid_scope"
	}
	if q.DurationMS == 0 {
		q.DurationMS = udp.DefaultDurationMS
	}
	if q.DurationMS < udp.MinDurationMS || q.DurationMS > udp.MaxDurationMS {
		return lease{}, "invalid_duration"
	}
	l := lease{Zone: zoneValue(q.Zone), End: stamp + uint64(q.DurationMS)*uint64(time.Millisecond),
		Idle: udp.ReplyIdleMS * uint64(time.Millisecond), Lo: q.Port, Hi: q.Port}
	if q.Policy == Strict {
		l.Strict = 1
	}
	switch q.Target {
	case "one-port":
		if q.Peer != "" {
			return lease{}, "invalid_scope"
		}
	case "exact":
		ip, err := netip.ParseAddr(q.Peer)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 {
			return lease{}, "unsupported_destination"
		}
		l.Peer = ipv4(ip)
	default:
		return lease{}, "invalid_scope"
	}
	return l, ""
}
