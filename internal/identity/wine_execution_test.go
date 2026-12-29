package identity

import (
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// Synthetic holder sets exercise the join predicates separately from IPC.
// Only live runtime fixtures can demonstrate provider interoperability.
func executionFixture(image, prefix, protocol string) Attribution {
	c := Process{PID: 7, ThreadGroup: 7, Start: "21", UID: 1000, PIDNS: "pid", NetNS: "net", MountNS: "mnt", BootID: "boot", Executable: "/runtime/loader", ExecutableRevision: "v1"}
	c.Application = Application{Kind: "wine", Executable: image, Prefix: prefix, Runtime: c.Executable, Revision: "pe1"}
	c.Application.Key = ApplicationKey(c.UID, c.Application)
	b := c
	b.PID, b.ThreadGroup, b.Executable = 8, 8, "/runtime/server"
	b.Application = Application{Kind: "wine-unresolved", Runtime: b.Executable, Prefix: prefix}
	s := Socket{Protocol: protocol, Cookie: "f000000000000000", Inode: 33, UID: c.UID, NetNS: c.NetNS}
	row := WindowsOwner{PID: 44, Created: 63, Image: image, CreationTime: "63"}
	x := &wineProof{client: c, broker: b, object: wineObject{44, 63, 7, 9}, peer: 10, view: WineExecution{WindowsPID: 44, CreationTime: "63", Runtime: "wine", Version: "11.23", Generation: "observer"}, socket: s, row: row, fingerprint: "fp", lost: &atomic.Bool{}, stopping: &atomic.Bool{}}
	a := c.Application
	a.Runtime = b.Executable
	holders := []Process{b}
	if protocol == "udp" {
		holders = append(holders, c)
	}
	return Attribution{Owners: holders, Application: &a, Sockets: []Socket{s}, Table: &TableEvidence{Generation: "observer", Runtime: "11.23", Prefix: prefix, BrokerPID: b.PID, BrokerStart: b.Start, UID: b.UID, SocketCookie: s.Cookie, Owners: []WindowsOwner{row}}, VisibilityComplete: true, Status: "corroborated-runtime-table", Fingerprint: "fp", freshConnectionProof: true, execution: x}
}

func TestWineExecutionBoundary(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		fresh := func() Attribution { return executionFixture("/services/a.exe", "/env/one", proto) }
		a := fresh()
		if _, _, ok := a.WineSessionOwner(); !ok {
			t.Fatal("synthetic positive", proto)
		}
		raw, _ := json.Marshal(a)
		var replay Attribution
		if err := json.Unmarshal(raw, &replay); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := replay.WineSessionOwner(); ok {
			t.Fatal("projection became proof")
		}
		for name, change := range map[string]func(*Attribution){
			"stale":      func(b *Attribution) { b.freshConnectionProof = false },
			"extra":      func(b *Attribution) { b.Owners = append(b.Owners, b.execution.client) },
			"worker":     func(b *Attribution) { b.Owners[0].ThreadGroup++ },
			"visibility": func(b *Attribution) { b.VisibilityComplete = false },
			"merged":     func(b *Attribution) { b.Owners[0].HolderWitness = "another" },
			"pid":        func(b *Attribution) { b.Table.Owners[0].PID++ },
			"filetime":   func(b *Attribution) { b.Table.Owners[0].Created++ },
			"second":     func(b *Attribution) { b.Table.Owners = append(b.Table.Owners, b.execution.row) },
			"version":    func(b *Attribution) { b.Application.Revision += "x" },
			"prefix":     func(b *Attribution) { b.Table.Prefix += "x" },
			"broker":     func(b *Attribution) { b.Owners[0].Start += "x" },
			"observer":   func(b *Attribution) { b.Table.Generation += "x" },
			"cookie":     func(b *Attribution) { b.Sockets[0].Cookie += "0" },
			"inode":      func(b *Attribution) { b.Sockets[0].Inode++ },
			"lost":       func(b *Attribution) { b.execution.lost.Store(true) },
			"stopping":   func(b *Attribution) { b.execution.stopping.Store(true) },
		} {
			b := fresh()
			change(&b)
			if _, _, ok := b.WineSessionOwner(); ok {
				t.Fatalf("%s %s", proto, name)
			}
		}
		for _, other := range []Attribution{executionFixture("/services/b.exe", "/env/one", proto), executionFixture("/services/a.exe", "/env/two", proto)} {
			other.execution.lost = a.execution.lost
			if a.SameWineExecution(other) {
				t.Fatal("crossed application or prefix")
			}
		}
		x := a.execution
		for _, edit := range []func(*wineProof){
			func(y *wineProof) { y.client.Start += "x" }, func(y *wineProof) { y.object.created++ },
			func(y *wineProof) { y.clientFacts.Credentials += "x" }, func(y *wineProof) { y.brokerFacts.Revision += "x" },
			func(y *wineProof) { y.peer++ }, func(y *wineProof) { y.object.channel++ },
			func(y *wineProof) { y.client.PIDNS += "x" }, func(y *wineProof) { y.prefix[1]++ },
		} {
			y := *x
			edit(&y)
			if x.sameExecution(&y) {
				t.Fatal("transferred execution")
			}
		}
		seen := holderIdentities{Complete: true, Owners: map[string][]Process{"socket:[33]": a.Owners, "socket:[9]": {x.broker}, "socket:[10]": {x.client}}}
		if !x.channels(seen) {
			t.Fatal("channels rejected")
		}
		fork := x.client
		fork.PID++
		fork.ThreadGroup++
		seen.Owners["socket:[10]"] = append(seen.Owners["socket:[10]"], fork)
		if x.channels(seen) {
			t.Fatal("inherited message channel")
		}
		seen.Owners["socket:[10]"] = []Process{fork}
		if x.channels(seen) {
			t.Fatal("substituted message peer")
		}
	}
}

func TestWineExecutionWatch(t *testing.T) {
	p, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for _, stop := range []string{"server", "observer", "data", "close"} {
		pin, err := PinSessionProcess("lab", p)
		if err != nil {
			t.Fatal(err)
		}
		broker, err := pinLeader(p, "lab")
		if err != nil {
			t.Fatal(err)
		}
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		pin.wine = &wineWatch{proof: executionFixture("/x.exe", "/one", "udp").execution, broker: broker, fd: pair[0]}
		if !pin.Alive() {
			t.Fatal("live")
		}
		switch stop {
		case "server":
			unix.Close(pair[1])
		case "data":
			if err = unix.Send(pair[1], []byte{1}, 0); err != nil {
				t.Fatal(err)
			}
		case "observer":
			pin.wine.proof.lost.Store(true)
		case "close":
			pin.Close()
		}
		if pin.Alive() {
			t.Fatal(stop)
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pin.Close()
				if pin.Alive() {
					t.Error("after Close")
				}
			}()
		}
		wg.Wait()
		if stop != "server" {
			unix.Close(pair[1])
		}
	}
}

func TestWineExecutionPidfdIndependence(t *testing.T) {
	for _, end := range []string{"client", "broker", "watch"} {
		t.Run(end, func(t *testing.T) {
			first, _ := pinnedTestShell(t)
			other, _ := pinnedTestShell(t)
			c, err := Inspect(first.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			b, err := Inspect(other.Process.Pid)
			if err != nil {
				t.Fatal(err)
			}
			pin, err := PinSessionProcess("lab", c)
			if err != nil {
				t.Fatal(err)
			}
			defer pin.Close()
			broker, err := pinLeader(b, "lab")
			if err != nil {
				t.Fatal(err)
			}
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				broker.Close()
				t.Fatal(err)
			}
			w := executionFixture("/app/one.exe", "/env/one", "udp").execution
			pin.wine = &wineWatch{proof: w, broker: broker, fd: pair[0]}
			if !pin.Alive() {
				t.Fatal("failed before change")
			}
			if end == "watch" {
				unix.Close(pair[1])
				if !InstanceRunning(c.PID, c.Start) || !InstanceRunning(b.PID, b.Start) {
					t.Fatal("unexpected process exit")
				}
			} else {
				defer unix.Close(pair[1])
				child, survivor := first, b
				if end == "broker" {
					child, survivor = other, c
				}
				if err := child.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				_ = child.Wait()
				if !InstanceRunning(survivor.PID, survivor.Start) {
					t.Fatal("unrelated process ended")
				}
				if n, err := unix.Poll([]unix.PollFd{{Fd: int32(pair[0]), Events: unix.POLLIN | unix.POLLRDHUP}}, 0); err != nil || n != 0 {
					t.Fatal("watch was not independent")
				}
			}
			if pin.Alive() {
				t.Fatal("lost proof remained live")
			}
		})
	}
}

func TestWineExecutionHolderChanges(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		a := executionFixture("/app/one.exe", "/env/one", proto)
		x := a.execution
		seen := holderIdentities{Complete: true, Owners: map[string][]Process{"socket:[33]": a.Owners, "socket:[9]": {x.broker}, "socket:[10]": {x.client}}}
		if !x.channels(seen) {
			t.Fatal("first observation")
		}
		other := x.client
		other.PID += 100
		other.ThreadGroup = other.PID
		native := other
		native.Application = Application{Kind: "native", Executable: other.Executable}
		for _, extra := range []Process{x.client, other, native} {
			seen.Owners["socket:[33]"] = append(a.Owners, extra)
			if x.channels(seen) {
				t.Fatal("extra holder", proto, extra.PID, extra.Application.Kind)
			}
		}
		seen.Owners["socket:[33]"] = []Process{other}
		if x.channels(seen) {
			t.Fatal("changed holder")
		}
	}
}
