package identity

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestOpeningFreeze(t *testing.T) {
	var r openingRounds
	entered := make(chan []Flow)
	next := make(chan struct{})
	result := make(chan string, 4)
	observe := func(fs []Flow) []Attribution {
		entered <- fs
		<-next
		out := make([]Attribution, len(fs))
		for i, f := range fs {
			out[i].Reason = f.Local.String()
		}
		return out
	}
	send := func(addr string) {
		f := batchFlow("tcp", addr, "192.0.2.1:443")
		go func() { result <- r.resolve(f, observe, time.Minute).Reason }()
	}
	wait := func(n int) {
		until := time.Now().Add(time.Second)
		for {
			r.mu.Lock()
			k := len(r.pending)
			r.mu.Unlock()
			if n == k {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("pending %d want %d", k, n)
			}
			runtime.Gosched()
		}
	}
	send("192.0.2.2:1")
	if g := <-entered; len(g) != 1 {
		t.Fatal(g)
	}
	send("192.0.2.2:2")
	wait(1)
	send("192.0.2.2:3")
	wait(2)
	next <- struct{}{}
	if g := <-entered; len(g) != 2 || g[0].Local.Port() != 2 || g[1].Local.Port() != 3 {
		t.Fatal(g)
	}
	send("192.0.2.2:4")
	wait(1)
	next <- struct{}{}
	if g := <-entered; len(g) != 1 || g[0].Local.Port() != 4 {
		t.Fatal(g)
	}
	next <- struct{}{}
	seen := map[string]bool{}
	for range 4 {
		a := <-result
		if seen[a] || a == "" {
			t.Fatal(a)
		}
		seen[a] = true
	}
	wait(0)
}

func TestOpeningWithdrawBeforeFreeze(t *testing.T) {
	r := openingRounds{busy: true}
	f := Flow{NetNS: "foreign"}
	a := r.resolve(f, nil, 0)
	if a.ReasonCode != ReasonNamespaceMismatch || len(r.pending) != 0 {
		t.Fatal(a)
	}
}

func TestOpeningBookends(t *testing.T) {
	batchHolderModel(t)
	rows := batchSockets()[:2]
	fs := []Flow{batchFlow("tcp", rows[0].Local.String(), rows[0].Remote.String()), batchFlow("tcp", rows[1].Local.String(), rows[1].Remote.String())}
	for _, fail := range []bool{false, true} {
		n := 0
		a := observeGroup(fs, MaxResolveBatch, func() ([]Socket, error) {
			n++
			if n == 2 {
				if fail {
					return nil, errors.New("interrupted")
				}
				copyRows := append([]Socket(nil), rows...)
				copyRows[0].Cookie = "replaced"
				return copyRows, nil
			}
			return rows, nil
		}, true)
		if n != 2 || a[0].Application != nil || a[1].Application != nil {
			t.Fatal(n, a)
		}
		if fail {
			if a[0].ReasonCode != ReasonSocketCensusUnavailable || a[1].ReasonCode != ReasonSocketCensusUnavailable {
				t.Fatal(a)
			}
		} else if a[0].ReasonCode != ReasonSocketChanged || a[1].ReasonCode == ReasonSocketChanged {
			t.Fatal(a)
		}
	}
}

func TestOpeningOwnerIsolation(t *testing.T) {
	p := Process{Provenance: &Provenance{}, Application: Application{Evidence: []string{"a"}, Hosted: &Hosted{Chain: []HostedStep{{PID: 1}}}, AppImage: &AppImageIdentity{verified: true}}}
	q := privateOwner(p)
	q.Application.Evidence[0] = "b"
	q.Application.Hosted.Chain[0].PID = 2
	q.Application.AppImage.verified = false
	if p.Provenance == q.Provenance || p.Application.Evidence[0] != "a" || p.Application.Hosted.Chain[0].PID != 1 || !p.Application.AppImage.verified {
		t.Fatal("owner evidence aliased")
	}
}

// Each solo reference uses its own pair of dumps. Exercise all eight
// bytecode jumps on real dual-family sockets in an isolated network.
func TestOpeningGuestDifferential(t *testing.T) {
	if os.Getenv("FLOWGATE_BATCH_GUEST") != "1" {
		t.Skip("guest only")
	}
	if NetNS() == os.Getenv("FLOWGATE_PARENT_NETNS") || os.Getenv("FLOWGATE_PARENT_NETNS") == "" {
		t.Fatal("need isolated network")
	}
	stop, err := EnableHolderIterator(os.Getenv("FLOWGATE_ITERATOR_TEST_HELPER"), os.Getenv("IT_SHA"))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	var fs []Flow
	for i := range MaxResolveBatch {
		addr := "127.0.0.1:0"
		if i%2 != 0 {
			addr = "[::1]:0"
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		peer, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		fs = append(fs, WithQueueOutputInterface(batchFlow("tcp", c.LocalAddr().String(), c.RemoteAddr().String()), 1))
	}
	for n := 2; n <= len(fs); n++ {
		// A comparison with solo results alone would also pass when a
		// malformed filter falls back to a complete unfiltered dump.
		msgs, err := readDiag(openingRequest(fs[:n]), tcpDiagGetSock, 1024, nil)
		if err != nil {
			t.Fatalf("group of %d rejected: %v", n, err)
		}
		if len(msgs) != n {
			t.Fatalf("got %d rows for %d member ports", len(msgs), n)
		}
		before := HolderEnumeration()
		out := resolveOpenings(fs[:n])
		after := HolderEnumeration()
		if after.OpeningGroups != before.OpeningGroups+1 || after.OpeningMembers != before.OpeningMembers+uint64(n) || after.OpeningFiltered != before.OpeningFiltered+2 {
			t.Fatalf("missing filtered dumps for %d: %+v -> %+v", n, before, after)
		}
		for i, a := range out {
			ref := resolveOne(fs[i])
			if !a.VisibilityComplete || len(a.Sockets) != 1 || len(a.Owners) != 1 || a.Owners[0].PID != os.Getpid() || a.ReasonCode != ref.ReasonCode || a.Fingerprint != ref.Fingerprint || !reflect.DeepEqual(a.Application, ref.Application) {
				t.Fatalf("item %d/%d grouped %s %v %v solo %s %v %v", i, n, a.ReasonCode, a.diagnosticIssues, a.Sockets, ref.ReasonCode, ref.diagnosticIssues, ref.Sockets)
			}
		}
	}
}

// Follow the yes chain like Linux valid_cc. Every internal branch must
// land on that chain, even if a test interpreter would accept other jumps.
func TestOpeningFilterTargets(t *testing.T) {
	var flows []Flow
	for i := range MaxResolveBatch {
		flows = append(flows, Flow{Local: netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(31000+i))})
		req := openingRequest(flows)
		if int(binary.NativeEndian.Uint16(req[60:])) != len(req)-60 {
			t.Fatal("length")
		}
		ops := req[64:]
		for j, f := range flows {
			op := ops[12*j:]
			if op[0] != 11 || op[1] != 8 || binary.NativeEndian.Uint16(op[2:]) != 12 || binary.NativeEndian.Uint16(op[6:]) != f.Local.Port() {
				t.Fatalf("comparison %d: %x", j, op)
			}
			if j == i {
				if len(op) != 8 {
					t.Fatal("last branch must end at accept")
				}
			} else if op[8] != 1 || op[9] != 4 || int(binary.NativeEndian.Uint16(op[10:])) != len(op)-8 {
				t.Fatalf("invalid skip after %d: %x", j, op)
			}
		}
	}
}

func TestOpeningFallbackAccounting(t *testing.T) {
	before := HolderEnumeration()
	if openingFallback(nil) || openingFallback(syscall.EPERM) || !openingFallback(os.NewSyscallError("recvmsg", syscall.EINVAL)) || !openingFallback(syscall.EOPNOTSUPP) || !openingFallback(ErrSocketCensusCapacity) {
		t.Fatal("fallback eligibility changed")
	}
	after := HolderEnumeration()
	if after.OpeningInvalid != before.OpeningInvalid+1 || after.OpeningUnsupported != before.OpeningUnsupported+1 || after.OpeningCapacity != before.OpeningCapacity+1 || after.OpeningFiltered != before.OpeningFiltered {
		t.Fatalf("unexpected accounting %+v -> %+v", before, after)
	}
}

func TestQueuedOpeningScope(t *testing.T) {
	f := batchFlow("tcp", "192.0.2.10:40001", "203.0.113.9:443")
	if QueuedOpening(f) {
		t.Fatal("missing queue witness")
	}
	f = WithQueueOutputInterface(f, 7)
	if !QueuedOpening(f) {
		t.Fatal("real queue scope rejected")
	}
	for name, change := range map[string]func(*Flow){
		"incoming":  func(v *Flow) { v.Direction = "incoming" },
		"udp":       func(v *Flow) { v.Protocol = "udp" },
		"port":      func(v *Flow) { v.Local = netip.AddrPortFrom(v.Local.Addr(), 0) },
		"interface": func(v *Flow) { v.Interface++ },
		"namespace": func(v *Flow) { v.NetNS = "other" },
		"unknown":   func(v *Flow) { v.NetNS = "" },
	} {
		other := f
		change(&other)
		if QueuedOpening(other) {
			t.Fatalf("accepted %s", name)
		}
	}
	if holderIterator.Load() == nil && QueueOpeningResolver(nil) != nil {
		t.Fatal("enabled without an iterator")
	}
}

func TestOpeningRepeatedRowRejectsWholeObservation(t *testing.T) {
	batchHolderModel(t)
	rows := batchSockets()[:2]
	fs := []Flow{batchFlow("tcp", rows[0].Local.String(), rows[0].Remote.String()), batchFlow("tcp", rows[1].Local.String(), rows[1].Remote.String())}
	for _, fail := range []int{1, 2} {
		calls := 0
		out := observeGroup(fs, MaxResolveBatch, func() ([]Socket, error) {
			calls++
			if calls == fail {
				return []Socket{rows[0], rows[1], rows[0]}, nil
			}
			return rows, nil
		}, true)
		if calls != fail {
			t.Fatal("retried incomplete evidence", calls)
		}
		for _, a := range out {
			if a.VisibilityComplete || a.Application != nil || a.ReasonCode != ReasonSocketCensusUnavailable {
				t.Fatalf("pass %d: %+v", fail, a)
			}
		}
	}
}

func TestOpeningUnreadableTableScope(t *testing.T) {
	prior := groupOpenings
	defer func() { groupOpenings = prior }()
	for _, legacy := range []bool{false, true} {
		groupOpenings = legacy
		checkOpeningTable(t, legacy)
	}
}

func checkOpeningTable(t *testing.T, legacy bool) {
	f := batchHolderModel(t)
	f.fdErr[30] = syscall.EACCES
	rows := batchSockets()[:2]
	// No visible holder for these sockets. One stable unreadable table
	// can inform Wine reporting, but a second failure must revoke the scope.
	for i := range rows {
		rows[i].Inode += 100
	}
	fs := []Flow{batchFlow("tcp", rows[0].Local.String(), rows[0].Remote.String()), batchFlow("tcp", rows[1].Local.String(), rows[1].Remote.String())}
	for _, single := range []bool{true, false} {
		if !single {
			f.fdErr[20] = syscall.EACCES
		}
		out := observeGroup(fs, MaxResolveBatch, func() ([]Socket, error) { return rows, nil }, true)
		for _, a := range out {
			if a.singleUnreadableTable != (single && !legacy) || a.Application != nil || a.VisibilityComplete {
				t.Fatalf("single=%t; scoped=%t complete=%t issues=%v", single, a.singleUnreadableTable, a.VisibilityComplete, a.diagnosticIssues)
			}
		}
	}
}
