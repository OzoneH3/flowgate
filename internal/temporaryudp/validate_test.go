package temporaryudp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStrictTemporaryUDPEnvelope(t *testing.T) {
	base := `{"version":1,"operation":"temporary-udp-watch","generation":"g","temporary_udp":{"version":1,"session":"18446744073709551615","at_ns":"9007199254740993","revision":"7","interface":"eth0","attachment":"31","zone":"internet","policy":"informed","mode":"retained","first_observed_port":true}}`
	check := func(s string, want bool) {
		t.Helper()
		var frame struct {
			Options *Request `json:"temporary_udp"`
		}
		err := json.Unmarshal([]byte(s), &frame)
		if ok := err == nil && Validate([]byte(s), "watch", frame.Options, "") == ""; ok != want {
			t.Fatalf("accepted=%v wanted %v for %s", ok, want, s)
		}
	}
	check(base, true)
	for _, key := range []string{"owner", "verdict", "eligible", "action", "epoch", "slot", "cookie", "uid", "machine_acknowledged", "review_id", "permission_id", "port", "Version", "policy", "policy ", "policy\t", "target", "reply", "identity", "send_again", "remember", "mode", "reviewed", "operation"} {
		check(strings.Replace(base, `"mode":`, `"`+key+`":null,"mode":`, 1), false)
	}
	for _, raw := range []string{`"port":0`, `"port":65535`, `"policy":"positive-clearance"`, `"Policy":"informed"`, `"session":"9"`, `"\u0073ession":"9"`, `"preview_token":"any"`, `"eligible":false`, `"owner":"app"`, `"slot":1`} {
		check(strings.Replace(base, `"mode":`, raw+`,"mode":`, 1), false)
	}
	for _, raw := range []string{`"generation":"other"`, `"event_id":"ordinary"`, `"action":"allow"`, `"preview_token":"other"`, `"temporary_udp":{}`, `"Operation":"other"`} {
		check(strings.Replace(base, `"operation":`, raw+`,"operation":`, 1), false)
	}
	for _, raw := range []string{`0`, `"0"`, `"-1"`, `"+1"`, `"01"`, `""`, `"18446744073709551616"`, `9007199254740993`, `null`} {
		check(strings.Replace(base, `"9007199254740993"`, raw, 1), false)
	}
}

func TestTemporaryUDPScopeBoundaries(t *testing.T) {
	q := Request{Version: Version, Session: "1", Revision: "1", AtNS: "1", Interface: "eth0", Attachment: "1", Zone: "local", Policy: "positive-clearance", Port: 65535, Kind: "advance", Peer: "10.0.0.1", Reply: "same-socket"}
	check := func(v Request, ok bool) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"temporary_udp": v, "version": 1, "operation": "temporary-udp-preview", "generation": "d"})
		why := Validate(data, "preview", &v, "")
		if (why == "") != ok {
			t.Fatalf("reason %s in %+v", why, v)
		}
	}
	check(q, true)
	for _, d := range []uint32{1, 999, 1000, 120000, 900000, 900001, ^uint32(0)} {
		q.DurationMS = d
		check(q, d >= 1000 && d <= 900000)
	}
	q.DurationMS = 0
	q.Target = "one-port"
	check(q, false)
	q.Peer = ""
	check(q, true)
	q.Kind = "answer"
	check(q, false)
	q.ReviewID = "18"
	check(q, true)
	q.Reply = "any-recipient"
	check(q, false)
	q.Reply = "same-socket"
	q.MachineAcknowledged = true
	check(q, false)
}
