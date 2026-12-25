//go:build socketprototype

package socketgrant

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flowgate/internal/identity"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"
)

type erroringRoute struct {
	*RoutedKernel
	fail bool
}

func (k *erroringRoute) Epoch(n uint64) error {
	if k.fail {
		return errors.New("injected epoch failure")
	}
	return k.RoutedKernel.Epoch(n)
}
func (k *erroringRoute) Delete(key Key) error {
	if k.fail {
		return errors.New("injected delete failure")
	}
	return k.RoutedKernel.Delete(key)
}
func TestConnectionKernelReceiver(t *testing.T) {
	testConnectionReceiver(t, false)
}

// Use a second executable and a distinct user in the disposable VM. A
// successful bind is essential here. SO_REUSEPORT alone can reject the
// other user before a packet ever reaches the socket grant check.
func TestConnectionKernelReceiverOtherUser(t *testing.T) {
	if os.Getenv("FLOWGATE_DISPOSABLE_VM") != "1" {
		t.Skip("requires disposable VM with Python 3")
	}
	testConnectionReceiver(t, true)
}

func testForeignSender(t *testing.T, order *QueueOrder, sender, receiver *net.UDPConn, store *Store, key Key) {
	t.Helper()
	const uid = 20001
	const script = `
import errno, os, socket, sys
uid, source, dest, cookie_opt = map(int, sys.argv[1:])
assert os.geteuid() == uid
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", source))
    own = int.from_bytes(s.getsockopt(socket.SOL_SOCKET, cookie_opt, 8), sys.byteorder)
    def probe(payload):
        try:
            sent = s.sendto(payload, ("127.0.0.1", dest))
            assert sent == len(payload)
        except PermissionError as e:
            if e.errno != errno.EPERM:
                raise
    probe(b"foreign")
    print(own, flush=True)
    if input() != "granted":
        raise RuntimeError("missing grant")
    sent = s.sendto(b"own-grant", ("127.0.0.1", dest))
    assert sent == 9
    if input() != "revoked":
        raise RuntimeError("missing revocation")
    probe(b"revoked")
`
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", script,
		fmt.Sprint(uid), fmt.Sprint(sender.LocalAddr().(*net.UDPAddr).Port),
		fmt.Sprint(receiver.LocalAddr().(*net.UDPAddr).Port), fmt.Sprint(unix.SO_COOKIE))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	cmd.Stderr = os.Stderr
	toChild, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer toChild.Close()
	fromChild, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	var other uint64
	if _, err := fmt.Fscanln(fromChild, &other); err != nil || other == 0 || other == key.Cookie {
		t.Fatalf("foreign sender cookie %d: %v", other, err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var data [64]byte
	if n, _, err := receiver.ReadFromUDP(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected timeout after foreign send, got %q, %v", data[:n], err)
	}
	// Kernel-only positive control. Use exactly the same foreign descriptor
	// and tuple after installing its own synthetic grant.
	key.Cookie = other
	if ok, err := store.Publish(store.Begin(), key, 0); err != nil || !ok {
		t.Fatalf("publish control grant: %v %v", ok, err)
	}
	waitFence(t, order)
	if _, err := fmt.Fprintln(toChild, "granted"); err != nil {
		t.Fatal(err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := receiver.ReadFromUDP(data[:]); err != nil || string(data[:n]) != "own-grant" {
		t.Fatalf("foreign positive control: %q, %v", data[:n], err)
	}
	if err := store.Forget(key); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(toChild, "revoked"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := receiver.ReadFromUDP(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("after foreign grant removal got %q, %v", data[:n], err)
	}
	t.Log("same foreign socket blocked, granted, then blocked after removal")
}

func testConnectionReceiver(t *testing.T, otherUser bool) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getenv("FLOWGATE_PARENT_NETNS") == "" {
		t.Skip("private root fixture required")
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || ns == os.Getenv("FLOWGATE_PARENT_NETNS") {
		t.Fatal("not isolated")
	}
	// Match the production capability check on a clean boot. Installing
	// the INET rule alone cannot autoload the ipt_bpf module alias.
	if err := EnsureBPFMatch(); err != nil {
		t.Fatal(err)
	}
	nft := func(script string) {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = bytes.NewBufferString(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v %s", err, out)
		}
	}
	nft("add table inet flowgate_connection_receiver\nadd chain inet flowgate_connection_receiver socket_output\nadd chain inet flowgate_connection_receiver output { type filter hook output priority 10; policy accept; }\nadd rule inet flowgate_connection_receiver output ip daddr 127.0.0.1 meta l4proto udp jump socket_output\nadd rule inet flowgate_connection_receiver output ip daddr 127.0.0.1 meta l4proto udp drop\n")
	defer exec.Command("nft", "delete", "table", "inet", "flowgate_connection_receiver").Run()
	kernel, err := OpenRoutedKernel("flowgate_connection_receiver", "socket_output")
	if err != nil {
		t.Fatal(err)
	}
	defer kernel.Close()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err = kernel.AddInterface(uint32(lo.Index)); err != nil {
		t.Fatal(err)
	}
	wrapped := &erroringRoute{RoutedKernel: kernel}
	store, err := NewConnection(RetainForSession(wrapped))
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	lc := net.ListenConfig{Control: func(network, address string, raw syscall.RawConn) error {
		var setErr error
		opt := unix.SO_REUSEPORT
		if otherUser {
			opt = unix.SO_REUSEADDR
		}
		err := raw.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, opt, 1) })
		if err != nil {
			return err
		}
		return setErr
	}}
	packet, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	sender, _ := packet.(*net.UDPConn)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	raw, _ := sender.SyscallConn()
	var cookie uint64
	raw.Control(func(fd uintptr) { cookie, err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE) })
	if err != nil {
		t.Fatal(err)
	}
	key := Key{Cookie: cookie, Interface: uint32(lo.Index), Source: [4]byte{127, 0, 0, 1}, Destination: [4]byte{127, 0, 0, 1}}
	binary.BigEndian.PutUint16(key.SourcePort[:], uint16(sender.LocalAddr().(*net.UDPAddr).Port))
	binary.BigEndian.PutUint16(key.DestinationPort[:], uint16(receiver.LocalAddr().(*net.UDPAddr).Port))
	checkSendError := func(err error) {
		if err != nil && !errors.Is(err, unix.EPERM) {
			t.Fatal("unexpected send failure", err)
		}
	}
	send := func(want bool, label string) {
		_ = receiver.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, sendErr := sender.WriteToUDP([]byte(label), receiver.LocalAddr().(*net.UDPAddr))
		checkSendError(sendErr)
		buf := make([]byte, 128)
		n, _, readErr := receiver.ReadFromUDP(buf)
		if want && (sendErr != nil || readErr != nil || string(buf[:n]) != label) {
			t.Fatalf("%s delivery failed: %v %v", label, sendErr, readErr)
		}
		if !want && readErr == nil {
			t.Fatalf("%s delivered without authorization", label)
		}
	}
	send(false, "unverified")
	// A miss here lands in the fixture's explicit Drop, standing in for
	// ordinary NFQUEUE. Inject one more real sender datagram between
	// sampling the slow counter and committing the first drain.
	f := identity.WithQueueOutputInterface(identity.Flow{
		Direction: "outgoing", Protocol: "udp",
		Local:  sender.LocalAddr().(*net.UDPAddr).AddrPort(),
		Remote: receiver.LocalAddr().(*net.UDPAddr).AddrPort(),
	}, uint32(lo.Index))
	order := OrderFrom(WithQueueOrder(context.Background()))
	defer order.Close()
	kernel.OrderedBy(order)
	if order.FenceDisabled() {
		// Even a successful watermark observation must leave this
		// fixture on its ordinary (Drop) path, including after renewal.
		order.Bind(func(uint32) bool { return true })
		order.EnableRetry(t.Context(), nil)
		for id := uint32(1); id <= 2; id++ {
			order.Enqueue(id, f)
			if ok, err := store.Publish(store.Begin(), key, 0); err != nil || !ok {
				t.Fatal(err)
			}
			order.Verdict(id, true)
			send(false, "unsupported-kernel")
			stats, err := kernel.Stats(key)
			h := order.Handoffs()
			if err != nil || stats.Packets != 0 || !h.FenceDisabled || h.Published != 0 {
				t.Fatal("unreviewed handoff", stats, h, err)
			}
		}
		if err = store.Revoke(); err != nil {
			t.Fatal(err)
		}
		send(false, "revoked")
		t.Log("verified fallback to ordinary inspection on unreviewed kernel")
		return
	}
	race := true
	order.Bind(func(uint32) bool {
		if race {
			race = false
			send(false, "concurrent-with-drain")
		}
		return true
	})
	order.Enqueue(1, f)
	order.Enqueue(2, f)
	if ok, err := store.Publish(store.Begin(), key, 0); err != nil || !ok {
		t.Fatal(err)
	}
	order.Verdict(1, true)
	send(false, "second-outstanding")
	order.Verdict(2, true)
	waitFence(t, order)
	if race {
		t.Fatal("watermark was not sampled")
	}
	send(false, "raced-drain")
	order.Enqueue(3, f)
	order.Verdict(3, true)
	waitFence(t, order)
	send(true, "initial")
	// Real gate and receiver, scripted queue watermark. Republish closed
	// and require progress without any intervening application send.
	order.EnableRetry(t.Context(), nil)
	order.Bind(func(head uint32) bool { return head == 4 })
	if ok, err := store.Publish(store.Begin(), key, 0); err != nil || !ok {
		t.Fatal(err)
	}
	waitFence(t, order)
	if s := order.Handoffs(); s.Pending != 1 {
		t.Fatal(s)
	}
	tcp := f
	tcp.Protocol = "tcp"
	order.Enqueue(4, tcp)
	order.Verdict(4, true)
	until := time.Now().Add(time.Second)
	for order.Handoffs().Recovered == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if s := order.Handoffs(); s.Recovered != 1 || s.Pending != 0 {
		t.Fatal(s)
	} else {
		t.Logf("TCP catch-up: %+v", s)
	}
	send(true, "after-tcp-catchup")
	// A second drain of the same counter is a no-op, not another activation.
	kernel.drain(keyPublication(order, key))
	waitFence(t, order)
	if s := order.Handoffs(); s.Unchanged != 1 || s.RetryPublished != 1 {
		t.Fatal(s)
	}
	// A stale inline completion and a queued retry must both ignore a
	// same-key replacement. Let the new grant expire before head catch-up.
	stale := keyPublication(order, key)
	order.Bind(func(head uint32) bool { return head == 5 })
	if ok, err := store.Publish(store.Begin(), key, BootNow()+uint64(100*time.Millisecond)); err != nil || !ok {
		t.Fatal(err)
	}
	waitFence(t, order)
	before := order.Handoffs()
	kernel.drain(stale)
	kernel.reconsider(stale)
	if s := order.Handoffs(); s != before {
		t.Fatal("old completion reached replacement", s)
	}
	time.Sleep(120 * time.Millisecond)
	order.Enqueue(5, tcp)
	until = time.Now().Add(time.Second)
	for order.Handoffs().Pending != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if s := order.Handoffs(); s.Pending != 0 || s.Failed != before.Failed+1 || s.Invalidated != before.Invalidated+1 || s.Published != before.Published {
		t.Fatal(s)
	}
	send(false, "expired-before-catchup")
	if ok, err := store.Publish(store.Begin(), key, 0); err != nil || !ok {
		t.Fatal(err)
	}
	waitFence(t, order)
	send(true, "fresh-after-expiry")
	order.Bind(func(uint32) bool { return true })
	if otherUser {
		testForeignSender(t, order, sender, receiver, store, key)
		send(true, "original-after-foreign-send")
	}
	secondPacket, err := lc.ListenPacket(context.Background(), "udp4", sender.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	second := secondPacket.(*net.UDPConn)
	defer second.Close()
	secondRaw, err := second.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var secondCookie uint64
	if err = secondRaw.Control(func(fd uintptr) { secondCookie, err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE) }); err != nil {
		t.Fatal(err)
	}
	if secondCookie == 0 || secondCookie == cookie {
		t.Fatal("cookie fixture is not distinct")
	}
	receiver.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err = second.WriteToUDP([]byte("other-cookie"), receiver.LocalAddr().(*net.UDPAddr))
	checkSendError(err)
	otherCookieBuf := make([]byte, 64)
	if _, _, err = receiver.ReadFromUDP(otherCookieBuf); err == nil {
		t.Fatal("same tuple different cookie inherited permission")
	}
	send(true, "original-cookie-still-live")

	time.Sleep(350 * time.Millisecond)
	send(true, "no-ownership-expiry")
	if err = store.Revoke(); err != nil {
		t.Fatal(err)
	}
	send(false, "policy-revoked")
	// Epoch revocation keeps old map slots. The previous handoff must
	// not open a new generation early, even with the very same cookie.
	order.Enqueue(6, f)
	if ok, err := store.Publish(store.Begin(), key, 0); err != nil || !ok {
		t.Fatal(err)
	}
	send(false, "republished-before-verdict")
	if err = store.Forget(key); err != nil {
		t.Fatal(err)
	}
	order.Verdict(6, true)
	send(false, "late-verdict-after-forget")
	horizon := BootNow() + uint64(150*time.Millisecond)
	if ok, err := store.Publish(store.Begin(), key, horizon); err != nil || !ok {
		t.Fatal(err)
	}
	waitFence(t, order)
	send(true, "temporary-live")
	time.Sleep(170 * time.Millisecond)
	send(false, "temporary-expired")
	if ok, err := store.Publish(store.Begin(), key, 0); err != nil || !ok {
		t.Fatal(err)
	}
	// Exact destination/port separation while the original tuple remains live.
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err = sender.WriteToUDP([]byte("other"), other.LocalAddr().(*net.UDPAddr))
	checkSendError(err)
	buf := make([]byte, 32)
	if _, _, err = other.ReadFromUDP(buf); err == nil {
		t.Fatal("destination permission transferred")
	}
	waitFence(t, order)
	send(true, "original-still-live")
	// Both map writes fail; only confirmed exact-rule detachment can revoke.
	snapshot := func() []map[string]any {
		raw, err := exec.Command("nft", "-j", "list", "table", "inet", "flowgate_connection_receiver").Output()
		if err != nil {
			t.Fatal(err)
		}
		var data struct{ Nftables []map[string]any }
		if err = json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		var kept []map[string]any
		for _, item := range data.Nftables {
			if _, meta := item["metainfo"]; meta {
				continue
			}
			if rule, ok := item["rule"].(map[string]any); ok && rule["chain"] == "socket_output" {
				continue
			}
			kept = append(kept, item)
		}
		return kept
	}
	beforeDetach := snapshot()
	wrapped.fail = true
	if err = store.Close(); err != nil {
		t.Fatal("emergency revocation failed", err)
	}
	send(false, "emergency-detached")
	if !reflect.DeepEqual(beforeDetach, snapshot()) {
		t.Fatal("emergency detach changed non-accelerator rules")
	}
	rawGate, err := exec.Command("nft", "-j", "list", "chain", "inet", "flowgate_connection_receiver", "socket_output").Output()
	if err != nil {
		t.Fatal(err)
	}
	var listing struct{ Nftables []map[string]any }
	json.Unmarshal(rawGate, &listing)
	for _, item := range listing.Nftables {
		if _, ok := item["rule"]; ok {
			t.Fatal("accelerator rule survived")
		}
	}
	if err = store.Close(); err != nil {
		t.Fatal("repeat close failed", err)
	}

	fmt.Println("CONNECTION_RECEIVER_PASS initial/live-after-250ms/policy/temp-expiry/destination/emergency-detach")
}

func keyPublication(q *QueueOrder, k Key) *publication {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.grants[route(k)]
}

// Wait for an observable worker transition, never infer eligibility from elapsed time.
func waitFence(t *testing.T, q *QueueOrder) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		q.mu.Lock()
		done := len(q.fence.pending) == 0 && !q.fence.active
		q.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(q.Handoffs())
		}
		time.Sleep(time.Millisecond)
	}
}
