package daemon

import (
	"errors"
	udp "flowgate/internal/temporaryudp"
	"path/filepath"
	"slices"
	"testing"
)

func TestTemporaryUDPSocketCapabilityAndIsolation(t *testing.T) {
	a := newDeleteAPI(t)
	ro := filepath.Join(filepath.Dir(a.path), "readonly")
	l, err := Serve(ro, a.e, true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, path := range []string{a.path, ro} {
		hello, err := Call(path, Request{Version: 1, Operation: "list"})
		if err != nil || !slices.Contains(hello.Capabilities, udp.WakeCapability) || !slices.Contains(hello.Capabilities, udp.AutoCapability) || !slices.Contains(hello.Capabilities, udp.InteractiveCapability) {
			t.Fatalf("hello %v %v", hello.Capabilities, err)
		}
		client, err := NewTemporaryUDPClient(path, hello)
		if err != nil {
			t.Fatal(err)
		}
		s, err := client.Status()
		if err != nil || s.TemporaryUDP.Authorized || s.TemporaryUDP.Available || s.TemporaryUDP.Reason != "forbidden" || s.TemporaryUDP.Review != nil || len(s.TemporaryUDP.Permissions) != 0 || len(s.TemporaryUDP.Outcomes) > 0 {
			t.Fatalf("unprivileged status %+v %v", s.TemporaryUDP, err)
		}
		for _, op := range []string{"auto-review", "stop-auto-review", "permissions", "outcomes", "decline", "end", "receipt", "wait", "confirm"} {
			q := udp.Request{Version: udp.Version}
			token := ""
			switch op {
			case "auto-review":
				q = udp.Request{Session: "1", Revision: "1", AtNS: "1", Interface: "test0", Attachment: "1", Policy: "informed", Zone: "internet", Mode: "retry-only"}
			case "stop-auto-review":
				q.AutoID = "1"
			case "outcomes", "wait":
				q.After = "0"
			case "decline":
				q.ReviewID = "1"
			case "end":
				q.PermissionID = "s0"
				q.Epoch = "3"
			case "confirm", "receipt":
				token = "ABCDEFGHIJKLMNOPQRSTUVWX"
			}
			result, err := client.call(op, q, token)
			if err == nil || result.TemporaryUDP == nil || result.TemporaryUDP.Authorized {
				t.Fatalf("unauthorized %s", op)
			}
			assertCode(t, result, "forbidden")
		}
		old := hello
		old.Capabilities = []string{udp.Capability, udp.WakeCapability}
		prior, err := NewTemporaryUDPClient(path, old)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = prior.AutoReview(udp.Request{}); !errors.Is(err, ErrTemporaryUDPUnsupported) {
			t.Fatal("old daemon must not receive auto-review")
		}
		if _, err = prior.Preview(udp.Request{Interactive: true}); !errors.Is(err, ErrTemporaryUDPUnsupported) {
			t.Fatal("unsupported preview mode")
		}
		old.Capabilities = []string{"decision-remember-fields-v1"}
		if _, err = NewTemporaryUDPClient(path, old); !errors.Is(err, ErrTemporaryUDPUnsupported) {
			t.Fatal("old daemon must be detected")
		}
		assertCode(t, callResponse(path, Request{Version: 1, Operation: "temporary-udp-status", TemporaryUDP: &udp.Request{Version: 2}}), "unsupported_version")
		assertCode(t, callResponse(path, Request{Version: 1, Operation: "temporary-udp-status", TemporaryUDP: &udp.Request{Version: 1}, Action: "allow"}), "invalid_request")
		assertCode(t, callResponse(path, Request{Version: 1, Operation: "decide", TemporaryUDP: &udp.Request{Version: 1}, Action: "allow"}), "invalid_request")
	}
}
