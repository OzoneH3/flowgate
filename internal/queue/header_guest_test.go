package queue

import (
	"context"
	"errors"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
)

// Guest-only component test. Stall after consuming one notification. The
// kernel must retain each original packet until the test sends Drop.
func TestHeaderBurstGuest(t *testing.T) {
	parent := os.Getenv("FLOWGATE_PARENT_NETNS")
	ns, e := os.Readlink("/proc/self/ns/net")
	root, rootErr := os.Readlink("/proc/1/ns/net")
	if rootErr != nil || root != parent || os.Getenv("FLOWGATE_DISPOSABLE_VM") != "1" || e != nil || parent == "" || ns == parent {
		t.Skip("requires disposable guest with isolated network")
	}
	nft := func(args ...string) {
		t.Helper()
		if b, e := exec.Command("nft", args...).CombinedOutput(); e != nil {
			t.Fatalf("%v %v %s", args, e, b)
		}
	}
	nft("create", "table", "inet", "header_burst")
	defer exec.Command("nft", "delete", "table", "inet", "header_burst").Run()
	nft("add", "chain", "inet", "header_burst", "out", "{ type filter hook output priority 0; policy accept; }")
	nft("add", "rule", "inet", "header_burst", "out", "udp", "dport", "49099", "queue", "num", "191")
	for _, size := range []int{1400, 60000} {
		for _, limit := range []uint32{65535, queueHeaderBytes} {
			t.Run(strconv.Itoa(size)+"-"+strconv.Itoa(int(limit)), func(t *testing.T) {
				testHeaderBurst(t, size, limit)
			})
		}
	}
}
func testHeaderBurst(t *testing.T, size int, limit uint32) {
	nf, e := nfqueue.Open(&nfqueue.Config{NfQueue: 191, MaxQueueLen: kernelQueueDepth, MaxPacketLen: limit, Copymode: nfqueue.NfQnlCopyPacket, Flags: nfqueue.NfQaCfgFlagConntrack, WriteTimeout: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer nf.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if limit == queueHeaderBytes {
		a := &receiveSocket{Conn: nf.Con, ctx: ctx, workers: &packetWorkers{}, interrupt: make(chan struct{})}
		nf.Con = netlink.NewConn(a, nf.Con.PID())
	}
	ready, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	var got atomic.Int32
	err := nf.RegisterWithErrorFunc(ctx, func(a nfqueue.Attribute) int {
		if a.PacketID == nil || a.Payload == nil {
			t.Error("missing fields")
			return 1
		}
		if got.Load() == 0 {
			close(ready)
			<-resume
		}
		b := *a.Payload
		if _, _, e := Parse(b, "outgoing"); e != nil {
			t.Error(e)
		}
		if charge, e := packetCharge(b, a.CapLen); e != nil || charge != size+28 || len(b) != min(int(limit), size+28) {
			t.Errorf("charge=%d copied=%d error=%v", charge, len(b), e)
		}
		if e := nf.SetVerdict(*a.PacketID, nfqueue.NfDrop); e != nil {
			t.Error(e)
		}
		got.Add(1)
		return 0
	}, func(e error) int {
		if ctx.Err() == nil && errors.Is(e, syscall.ENOBUFS) {
			return 0
		}
		if ctx.Err() == nil {
			t.Error(e)
		}
		return 1
	})
	if err != nil {
		t.Fatal(err)
	}
	// Separate send buffers keep the sender from becoming the limiting resource.
	for i := range kernelQueueDepth {
		c, e := net.Dial("udp4", "127.0.0.1:49099")
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, e := c.Write(make([]byte, size)); e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			select {
			case <-ready:
			case <-time.After(time.Second):
				t.Fatal("no callback")
			}
		}
	}
	read := func() []int {
		b, e := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
		if e != nil {
			t.Fatal(e)
		}
		var v []int
		for _, s := range strings.Fields(string(b)) {
			n, e := strconv.Atoi(s)
			if e != nil {
				t.Fatal(e)
			}
			v = append(v, n)
		}
		if len(v) != 9 || v[0] != 191 || uint32(v[1]) != nf.Con.PID() {
			t.Fatal("queue identity", v)
		}
		return v
	}
	v := read()
	t.Logf("held %d queue drops %d netlink drops %d", v[2], v[5], v[6])
	if v[2]+v[5]+v[6] != kernelQueueDepth || limit == queueHeaderBytes && v[2] != kernelQueueDepth {
		t.Fatal(v)
	}
	unblock()
	end := time.Now().Add(2 * time.Second)
	for int(got.Load()) != v[2] && time.Now().Before(end) {
		time.Sleep(time.Millisecond)
	}
	if int(got.Load()) != v[2] || read()[2] != 0 {
		t.Fatal("drain", got.Load(), read())
	}
}

// A second listener must never steal a foreign queue. Exercise activation
// refusal before cutover, listener teardown and immediate reacquisition.
func TestSplitBindingGuest(t *testing.T) {
	parent := os.Getenv("FLOWGATE_PARENT_NETNS")
	ns, e := os.Readlink("/proc/self/ns/net")
	root, rootErr := os.Readlink("/proc/1/ns/net")
	if rootErr != nil || root != parent || os.Getenv("FLOWGATE_DISPOSABLE_VM") != "1" || e != nil || parent == "" || ns == parent {
		t.Skip("requires disposable guest with isolated network")
	}
	engine := &daemon.Engine{TryOpening: func(identity.Flow) (identity.Attribution, bool) { panic("no traffic expected") }}
	refused := errors.New("stop before cutover")
	attempt := func(split bool) {
		t.Helper()
		err := RunProtected(t.Context(), engine, "both", 101, func(ctx context.Context, paired bool) error {
			if ctx.Err() != nil || paired != split {
				t.Fatalf("paired %v, want %v (%v)", paired, split, ctx.Err())
			}
			return refused
		})
		if err != refused {
			t.Fatal(err)
		}
	}
	attempt(true)
	occupied := func(number uint16) {
		other, err := nfqueue.Open(&nfqueue.Config{NfQueue: number, MaxQueueLen: 1, MaxPacketLen: 256, Copymode: nfqueue.NfQnlCopyPacket})
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if err := other.RegisterWithErrorFunc(ctx, func(nfqueue.Attribute) int { return 0 }, func(error) int { return -1 }); err != nil {
			t.Fatal(err)
		}
		if number == TCPQueue {
			attempt(false)
		} else {
			called := false
			err := RunProtected(t.Context(), engine, "both", 101, func(context.Context, bool) error { called = true; return refused })
			if err == nil || called {
				t.Fatalf("primary bind failed but readiness called=%v err=%v", called, err)
			}
		}
		if !queueStillOwned(number, other.Con.PID()) {
			t.Fatal("foreign binding changed")
		}
	}
	occupied(TCPQueue)
	occupied(101)
	attempt(true)
}
