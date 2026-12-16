package temporaryudp

import (
	"encoding/json"
	"testing"
)

func TestReviewSubscriptionNeverAcceptsGrantFields(t *testing.T) {
	auto := Request{Version: Version, Session: "8", Revision: "9", AtNS: "42", Interface: "test0", Attachment: "19", Zone: "internet", Policy: "positive-clearance", Mode: "retry-only"}
	check := func(op string, v Request, want bool) {
		t.Helper()
		frame, _ := json.Marshal(map[string]any{"temporary_udp": v, "version": 1, "operation": Prefix + op, "generation": "g"})
		if why := Validate(frame, op, &v, ""); (why == "") != want {
			t.Fatalf("invalid result %q for %s", why, frame)
		}
	}
	check("auto-review", auto, true)
	for _, edit := range []func(*Request){
		func(q *Request) { q.MachineAcknowledged = true },
		func(q *Request) { q.HiddenRiskAcknowledged = true },
		func(q *Request) { q.Kind = "advance" },
		func(q *Request) { q.FirstObservedPort = true },
		func(q *Request) { q.Port = 123 },
		func(q *Request) { q.Interactive = true },
		func(q *Request) { q.Policy = "allow" },
		func(q *Request) { q.Mode = "allow" },
		func(q *Request) { q.Zone = "any" },
		func(q *Request) { q.Attachment = "0" },
		func(q *Request) { q.AutoID = "1" },
		func(q *Request) { q.Peer = "10.0.1.2" },
		func(q *Request) { q.DurationMS = 900000 },
	} {
		v := auto
		edit(&v)
		check("auto-review", v, false)
	}
	stop := Request{Version: Version, AutoID: "18446744073709551615"}
	check("stop-auto-review", stop, true)
	stop.Epoch = "3"
	check("stop-auto-review", stop, false)
	stop.Epoch = ""
	stop.AutoID = "0"
	check("stop-auto-review", stop, false)
	auto.Mode = ""
	auto.Interactive = true
	auto.Port = 123
	auto.Kind = "advance"
	auto.Reply = "same-socket"
	auto.Peer = "10.0.1.2"
	check("preview", auto, true)
	check("status", Request{Version: Version, Interactive: true}, false)
}
