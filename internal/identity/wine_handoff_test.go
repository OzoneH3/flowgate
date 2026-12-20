package identity

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
)

func TestDecisionScopedWineHandoff(t *testing.T) {
	f := batchFlow("tcp", "192.0.2.10:40003", "203.0.113.9:443")
	for _, prefix := range []string{"/test/one", "/test/two"} {
		for _, exe := range []string{"/test/alpha.exe", "/test/beta.exe"} {
			makeResult := func() Attribution {
				app := Application{Kind: "wine", Executable: exe, Revision: "verified", Prefix: prefix}
				app.Key = ApplicationKey(1000, app)
				s := Socket{UID: 1000, Cookie: "42", Inode: 20, Local: f.Local, Remote: f.Remote, NetNS: f.NetNS, State: 1, Protocol: "tcp"}
				a := Attribution{freshConnectionProof: true, Status: "corroborated-runtime-table", VisibilityComplete: true, Application: &app, Sockets: []Socket{s}, Fingerprint: "fp", Table: &TableEvidence{Generation: "current", UID: 1000, Prefix: prefix, BrokerPID: 9, BrokerStart: "10", SocketCookie: s.Cookie, Owners: []WindowsOwner{{Created: 3, PID: 1, Image: exe}}}}
				a.markWineDecision(f, 42)
				return a
			}
			a := makeResult()
			b, err := json.Marshal(a)
			var replay Attribution
			if err != nil || json.Unmarshal(b, &replay) != nil || replay.TakeWineTCPStart(f) != 0 || copyWineInitial(a).TakeWineTCPStart(f) != 0 {
				t.Fatal("serialized or routed decision")
			}
			var success atomic.Int32
			var wg sync.WaitGroup
			for i := 0; i < 10; i++ {
				wg.Add(1)
				go func(copy Attribution) {
					defer wg.Done()
					if copy.TakeWineTCPStart(f) == 42 {
						success.Add(1)
					}
				}(a)
			}
			wg.Wait()
			if success.Load() != 1 {
				t.Fatal("one observation must have one consumer", success.Load())
			}
			for i, mutate := range []func(*Attribution){
				func(a *Attribution) {
					a.Application.Prefix += "/new"
					a.Table.Prefix = a.Application.Prefix
					a.Application.Key = ApplicationKey(1000, *a.Application)
				},
				func(a *Attribution) { a.Application.Revision += "x" }, func(a *Attribution) { a.Table.Owners[0].Created++ },
				func(a *Attribution) { a.Table.Generation += "x" }, func(a *Attribution) { a.Table.BrokerStart += "x" },
				func(a *Attribution) { a.Sockets[0].Cookie = "new"; a.Table.SocketCookie = "new" }, func(a *Attribution) { a.Sockets[0].Inode++ },
				func(a *Attribution) { a.Sockets[0].State = 2 }, func(a *Attribution) { a.VisibilityComplete = false },
				func(a *Attribution) { a.Table.Owners = append(a.Table.Owners, WindowsOwner{}) }, func(a *Attribution) { a.freshConnectionProof = false },
			} {
				v := makeResult()
				mutate(&v)
				if v.TakeWineTCPStart(f) != 0 {
					t.Fatalf("mutation %d authorized", i)
				}
			}
			other := f
			other.Protocol = "udp"
			if makeResult().TakeWineTCPStart(other) != 0 {
				t.Fatal("protocol changed")
			}
		}
	}
}
