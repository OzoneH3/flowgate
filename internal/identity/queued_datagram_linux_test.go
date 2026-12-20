package identity

import (
	"encoding/json"
	"testing"
)

func TestQueuedDatagramTarget(t *testing.T) {
	f := WithQueueOutputInterface(batchFlow("udp", "192.0.2.10:42321", "198.51.100.1:553"), 3)
	f.NetNS = "test"
	s := Socket{diagObserved: true, Protocol: "udp", NetNS: f.NetNS, Local: f.Local, Inode: 37, Cookie: "0100000000000000"}
	w := map[string]bool{"socket:[37]": true}
	if queuedDatagramTarget(f, w, []Socket{s}) != 37 {
		t.Fatal("missed queue observation")
	}
	for _, z := range [][]Socket{nil, {s, s}} {
		if queuedDatagramTarget(f, w, z) != 0 {
			t.Fatal("ambiguous candidate set")
		}
	}
	for _, m := range []map[string]bool{nil, {"socket:[37]": false}, {"socket:[38]": true}, {"socket:[37]": true, "socket:[38]": true}} {
		if queuedDatagramTarget(f, m, []Socket{s}) != 0 {
			t.Fatal("inconsistent target", m)
		}
	}
	for _, change := range []func(*Socket){
		func(z *Socket) { z.diagObserved = false },
		func(z *Socket) { z.Protocol = "tcp" },
		func(z *Socket) { z.NetNS = "other" },
		func(z *Socket) { z.Cookie = "" },
		func(z *Socket) { z.Cookie = "ffffffffffffffff" },
		func(z *Socket) { z.Inode = 0 },
		func(z *Socket) { z.Local = f.Remote },
	} {
		z := s
		change(&z)
		if queuedDatagramTarget(f, w, []Socket{z}) != 0 {
			t.Fatal("accepted inconsistent socket", z)
		}
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var display Flow
	if err := json.Unmarshal(b, &display); err != nil {
		t.Fatal(err)
	}
	for _, z := range []Flow{display, WithQueueOutputInterface(f, 0), WithQueueOutputInterface(batchFlow("udp", "[2001:db8::3]:123", "[2001:db8::1]:234"), 3)} {
		if queuedDatagramTarget(z, w, []Socket{s}) != 0 {
			t.Fatal("non-queue or unsupported traffic", z)
		}
	}
}
