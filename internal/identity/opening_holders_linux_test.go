package identity

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Run a separate Go process so the threaded owner is distinct from the
// observer, which must always be excluded from negative filtering.
func TestOpeningGoHolderHelper(t *testing.T) {
	port := os.Getenv("FLOWGATE_OPENING_HELPER_PORT")
	if port == "" || os.Getenv("FLOWGATE_BATCH_GUEST") != "1" {
		t.Skip("guest helper only")
	}
	if parent := os.Getenv("FLOWGATE_PARENT_NETNS"); parent == "" || NetNS() == parent {
		t.Fatal("need isolated network")
	}
	conn, err := net.Dial("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Println(conn.LocalAddr().(*net.TCPAddr).Port)
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

// Keep real, independent socket holders alive for both observations.
func TestOpeningGuestHolders(t *testing.T) {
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
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var flows []Flow
	var pids []int
	var channels []*os.File
	var readers []*bufio.Reader
	for i := range 2 {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		channel := os.NewFile(uintptr(pair[0]), "test")
		defer channel.Close()
		other := os.NewFile(uintptr(pair[1]), "child")
		defer other.Close()
		cmd := exec.Command("python3", "-B", "-c", `import socket,sys
c=socket.socket(fileno=3)
s=socket.create_connection(('127.0.0.1',int(sys.argv[1])))
print(s.getsockname()[1],flush=True)
while True:
 op=c.recv(1)
 if op==b'x':break
 if op==b's':socket.send_fds(c,[b's'],[s.fileno()])
 if op==b'c':s.close()
 if op==b't':
  import threading
  stop,started=threading.Event(),threading.Event()
  count=0
  def churn():
   global count
   while not stop.is_set():
    worker=threading.Thread(target=lambda:stop.wait(.001))
    worker.start()
    worker.join()
    count+=1
    started.set()
  boss=threading.Thread(target=churn)
  boss.start()
  started.wait()
 if op==b'u':
  stop.set()
  boss.join()
  assert count>1
 print(1,flush=True)
`, fmt.Sprint(l.Addr().(*net.TCPAddr).Port))
		cmd.ExtraFiles = []*os.File{other}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(20000 + i), Gid: uint32(20000 + i)}}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		other.Close()
		defer func() { channel.Write([]byte("x")); cmd.Wait() }()
		reader := bufio.NewReader(out)
		var port int
		if _, err := fmt.Fscanln(reader, &port); err != nil {
			t.Fatal(err)
		}
		peer, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		flows = append(flows, WithQueueOutputInterface(batchFlow("tcp", fmt.Sprintf("127.0.0.1:%d", port), l.Addr().String()), 1))
		pids = append(pids, cmd.Process.Pid)
		channels = append(channels, channel)
		readers = append(readers, reader)
	}
	t.Run("mixed singleton and Go leader", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run=^TestOpeningGoHolderHelper$")
		cmd.Env = append(os.Environ(), fmt.Sprintf("FLOWGATE_OPENING_HELPER_PORT=%d", l.Addr().(*net.TCPAddr).Port))
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			input.Close()
			if err := cmd.Wait(); err != nil {
				t.Error(err)
			}
		}()
		var port int
		if _, err := fmt.Fscanln(bufio.NewReader(out), &port); err != nil {
			t.Fatal(err)
		}
		peer, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		pid := cmd.Process.Pid
		tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		if err != nil || len(tasks) < 2 {
			t.Fatal("need a multithreaded owner", len(tasks), err)
		}
		goFlow := WithQueueOutputInterface(batchFlow("tcp", fmt.Sprintf("127.0.0.1:%d", port), l.Addr().String()), 1)
		mixed := []Flow{flows[0], goFlow}
		want := []int{pids[0], pid}
		// The strict reference has no negative roster exclusions. In
		// particular, the second target cannot borrow the first one's owner.
		ref := resolveGroup(mixed, MaxResolveBatch, Sockets)
		// Exercise the real initial worker selector with no pending peers.
		// A lone threaded owner must still get both fresh inventories, and
		// neither the holder nor its permission evidence may be inferred.
		resolve := QueueOpeningResolver(nil)
		if resolve == nil {
			t.Fatal("initial resolver unavailable")
		}
		before, checks, negatives := bulkPasses.Load(), bulkChecks.Load(), bulkNegatives.Load()
		solo, ok := resolve(goFlow)
		if !ok || !solo.VisibilityComplete || !solo.FreshConnectionProof() ||
			len(solo.Owners) != 1 || solo.Owners[0].PID != pid ||
			solo.Fingerprint != ref[1].Fingerprint || !reflect.DeepEqual(solo.Application, ref[1].Application) {
			t.Fatalf("single queued threaded owner: %s %v", solo.Status, solo.diagnosticIssues)
		}
		if before == bulkPasses.Load() || checks == bulkChecks.Load() || negatives == bulkNegatives.Load() {
			t.Fatal("missing solo threaded inventory or recheck")
		}
		before, checks, negatives = bulkPasses.Load(), bulkChecks.Load(), bulkNegatives.Load()
		got := resolveOpenings(mixed)
		if before == bulkPasses.Load() || checks == bulkChecks.Load() || negatives == bulkNegatives.Load() {
			t.Fatal("mixed group did not exercise unrelated singleton exclusions and both inventory bookends")
		}
		for i, a := range got {
			if !a.VisibilityComplete || !a.FreshConnectionProof() || a.Application == nil ||
				len(a.Owners) != 1 || a.Owners[0].PID != want[i] || a.Owners[0].ThreadGroup != want[i] ||
				!ref[i].VisibilityComplete || !ref[i].FreshConnectionProof() || a.Fingerprint != ref[i].Fingerprint ||
				!reflect.DeepEqual(a.Application, ref[i].Application) {
				t.Fatalf("mixed owner %d: grouped %s %v, strict %s %v", i, a.Status, a.diagnosticIssues, ref[i].Status, ref[i].diagnosticIssues)
			}
		}
	})
	t.Run("worker selection", func(t *testing.T) {
		const openings = "FLOWGATE_EXPERIMENTAL_OPENINGS"
		t.Setenv("FLOWGATE_EXPERIMENTAL_RECEIVER", "0")
		t.Setenv(openings, "0")
		if QueueOpeningResolver(nil) != nil {
			t.Fatal("explicit solo override ignored")
		}
		if err := os.Unsetenv(openings); err != nil {
			t.Fatal(err)
		}
		resolve := QueueOpeningResolver(nil)
		if resolve == nil {
			t.Fatal("verified roster did not enable the initial resolver")
		}
		a, ok := resolve(flows[0])
		if !ok || !a.VisibilityComplete || len(a.Owners) != 1 || a.Owners[0].PID != pids[0] {
			t.Fatal("solo observation", ok, a.ReasonCode)
		}
		t.Setenv("FLOWGATE_EXPERIMENTAL_RECEIVER", "1")
		if QueueOpeningResolver(nil) != nil {
			t.Fatal("changed the experimental receiver")
		}
	})
	t.Run("ambiguous member", func(t *testing.T) {
		sockets, err := Sockets()
		if err != nil {
			t.Fatal(err)
		}
		matches := receivers(sockets, flows[0])
		if len(matches) != 1 {
			t.Fatal("need one initial socket")
		}
		competitor := matches[0]
		competitor.Inode, competitor.Cookie = 0xfffffffe, "deaddeaddeaddead"
		sockets = append(sockets, competitor)
		before := bulkPasses.Load()
		group := observeGroup(flows, MaxResolveBatch, func() ([]Socket, error) { return sockets, nil }, true)
		if len(group[0].Sockets) != 2 || group[0].Application != nil || bulkPasses.Load() != before {
			t.Fatal("ambiguous flow selected iterator exclusions or a principal", group[0].ReasonCode)
		}
	})
	for i := range 4 {
		var refs [2]Attribution
		solo := func() {
			for j := range flows {
				refs[j] = resolveOne(flows[j])
			}
		}
		if i%2 == 0 {
			solo()
		}
		before, checked := bulkPasses.Load(), bulkChecks.Load()
		group := resolveOpenings(flows)
		if before == bulkPasses.Load() || checked == bulkChecks.Load() {
			t.Fatal("missing fresh inventory bookends")
		}
		if i%2 == 1 {
			solo()
		}
		for j, a := range group {
			if !a.VisibilityComplete || len(a.Owners) != 1 || a.Owners[0].PID != pids[j] || a.Owners[0].UID != uint32(20000+j) || a.Fingerprint != refs[j].Fingerprint || !reflect.DeepEqual(a.Application, refs[j].Application) {
				t.Fatalf("owner %d: %s %v", j, a.Status, a.diagnosticIssues)
			}
		}
	}
	command := func(op string) {
		if _, err := channels[0].Write([]byte(op)); err != nil {
			t.Fatal(err)
		}
		var ok int
		if _, err := fmt.Fscanln(readers[0], &ok); err != nil || ok != 1 {
			t.Fatal("holder synchronization", err)
		}
	}
	command("s")
	oob := make([]byte, unix.CmsgSpace(4))
	_, n, _, _, err := unix.Recvmsg(int(channels[0].Fd()), make([]byte, 1), oob, 0)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:n])
	if err != nil || len(msgs) != 1 {
		t.Fatal("missing rights", err)
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		t.Fatal("missing descriptor", err)
	}
	shared := resolveOpenings(flows)
	// The observer and the sender now both hold this socket. Repeatedly
	// change the sender's live thread set while the descriptor remains
	// shared. An incomplete observation must never invent a unique owner.
	func() {
		defer unix.Close(fds[0])
		command("t")
		defer command("u")
		for range 8 {
			single := resolvePacketOpening(flows[0])
			if single.Application != nil || single.FreshConnectionProof() || (single.VisibilityComplete && len(single.Owners) != 2) {
				t.Fatalf("single shared socket during thread churn: %s (%d owners)", single.ReasonCode, len(single.Owners))
			}
			a := resolveOpenings(flows)[0]
			if a.Application != nil || a.FreshConnectionProof() || (a.VisibilityComplete && len(a.Owners) != 2) {
				t.Fatalf("shared socket during thread churn: %s (%d owners)", a.ReasonCode, len(a.Owners))
			}
		}
	}()
	if shared[0].Application != nil || shared[0].ReasonCode != ReasonMultipleCandidates || len(shared[0].Owners) != 2 || len(shared[1].Owners) != 1 || shared[1].Owners[0].PID != pids[1] {
		t.Fatal("shared descriptor", shared[0].ReasonCode, shared[1].ReasonCode)
	}
	passes := 0
	var closing []Socket
	changed := observeGroup(flows, MaxResolveBatch, func() ([]Socket, error) {
		passes++
		if passes == 2 {
			command("c")
		}
		rows, e := Sockets()
		if passes == 2 {
			closing = rows
		}
		return rows, e
	}, true)
	// Closing a connected client can leave its generation visible in
	// FIN_WAIT with changed state or without an attached file. That is a
	// binding conflict under the two-pass check. Require the precise reason
	// from the observed transition and deny authority in either case.
	if passes != 2 || len(changed[0].Sockets) != 1 || !usableCookie(changed[0].Sockets[0].Cookie) {
		t.Fatal("missing initial generation")
	}
	first := changed[0].Sockets[0]
	want := ReasonSocketChanged
	for _, row := range closing {
		if row.Cookie == first.Cookie && (row.State != first.State || row.Inode != first.Inode) {
			want = ReasonSocketCensusUnavailable
			t.Logf("closing same generation state %d to %d, inode changed %t", first.State, row.State, row.Inode != first.Inode)
		}
	}
	if changed[0].ReasonCode != want || changed[0].Application != nil || changed[0].VisibilityComplete || changed[0].FreshConnectionProof() || changed[0].UDPReviewObserved() || changed[1].ReasonCode != shared[1].ReasonCode || !changed[1].VisibilityComplete || changed[1].Application == nil || !changed[1].FreshConnectionProof() {
		t.Fatal("socket replacement", changed[0].ReasonCode, changed[1].ReasonCode)
	}
}
