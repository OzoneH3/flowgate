package identity

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
)

func TestInventoryLateGroupGuest(t *testing.T) {
	lateGroupGuest(t, true, resolveOne)
}

func TestClosingGroupDirectGuest(t *testing.T) {
	lateGroupGuest(t, false, resolveOne)
}

func TestClosingGroupDirectShapingGuest(t *testing.T) {
	lateGroupGuest(t, false, func(f Flow) Attribution { return ResolveShapingBatch([]Flow{f})[0] })
}

// Arrange real descriptor inheritance strictly after the first recheck list.
// Both holders stay alive until attribution returns. The direct cases have
// no task_file observation at all, including during shaping discovery.
func lateGroupGuest(t *testing.T, iterator bool, resolve func(Flow) Attribution) {
	t.Helper()
	if os.Getenv("FLOWGATE_BATCH_GUEST") != "1" {
		t.Skip("guest only")
	}
	if link("/proc/self/ns/pid") != initialPIDNamespace || NetNS() == os.Getenv("FLOWGATE_PARENT_NETNS") || os.Getenv("FLOWGATE_PARENT_NETNS") == "" {
		t.Fatal("requires initial PID namespace and private network")
	}
	if iterator {
		stop, err := EnableHolderIterator(os.Getenv("FLOWGATE_ITERATOR_TEST_HELPER"), os.Getenv("IT_SHA"))
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
	} else if holderIterator.Load() != nil {
		t.Fatal("direct fixture with iterator enabled")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cmd := exec.Command("python3", "-B", "-c", `import socket,sys,os
s=socket.create_connection(('127.0.0.1',int(sys.argv[1])))
r,w=os.pipe()
print(s.getsockname()[1],flush=True)
sys.stdin.readline()
pid=os.fork()
if pid==0:
 os.close(w)
 os.read(r,1)
 os._exit(0)
os.close(r)
print(pid,flush=True)
try: sys.stdin.readline()
finally:
 os.close(w)
 os.waitpid(pid,0)`, fmt.Sprint(l.Addr().(*net.TCPAddr).Port))
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	var port int
	reader := bufio.NewReader(out)
	if _, err = fmt.Fscanln(reader, &port); err != nil {
		t.Fatal(err)
	}
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	f := WithQueueOutputInterface(batchFlow("tcp", fmt.Sprintf("127.0.0.1:%d", port), l.Addr().String()), 1)
	positive := resolve(f)
	if positive.Application == nil || !positive.VisibilityComplete || len(positive.Owners) != 1 || positive.Owners[0].PID != cmd.Process.Pid || !positive.FreshConnectionProof() {
		t.Fatal("positive control", positive.Status, positive.Reason)
	}
	n, other := 0, 0
	before := bulkChecks.Load()
	provider := holderSource
	defer func() { holderSource = provider }()
	holderSource = func(wanted map[string]bool) holderProc {
		p := provider(wanted)
		groups := p.groups
		p.groups = func() ([]int, error) {
			ids, e := groups()
			n++
			if n == 2 {
				if _, err := fmt.Fprintln(in); err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fscanln(reader, &other); err != nil {
					t.Fatal(err)
				}
				if other <= 0 || slices.Contains(ids, other) {
					t.Fatal("bad scheduling")
				}
			}
			return ids, e
		}
		return p
	}
	got := resolve(f)
	holderSource = provider
	if n < 2 || other <= 0 || iterator != (before != bulkChecks.Load()) {
		t.Fatal("fixture not exercised", n, other, before, bulkChecks.Load())
	}
	subsequent := resolve(f)
	if subsequent.Application != nil || len(subsequent.Owners) != 2 || subsequent.ReasonCode != ReasonMultipleCandidates || !slices.ContainsFunc(subsequent.Owners, func(p Process) bool { return p.PID == other }) {
		t.Fatal("two-holder control", subsequent.Status, subsequent.Reason, len(subsequent.Owners))
	}
	t.Logf("initial=%s post-list=%s holders=%d complete=%t proof=%t subsequent=%s holders=%d", positive.Status, got.Status, len(got.Owners), got.VisibilityComplete, got.FreshConnectionProof(), subsequent.Status, len(subsequent.Owners))
	if got.Application != nil || got.VisibilityComplete || got.FreshConnectionProof() || got.UDPReviewObserved() {
		t.Fatal("ignored competing holder after the first recheck list")
	}
	if n != 3 {
		t.Fatal("unexpected list count", n)
	}
}
