package identity

import (
	"bufio"
	"flowgate/internal/fditer"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTCPRosterTarget(t *testing.T) {
	f := Flow{Protocol: "tcp", Direction: "outgoing"}
	w := map[string]bool{"socket:[42]": true}
	s := Socket{Protocol: "tcp", Inode: 42}
	if rosterTarget(f, w, []Socket{s}) != 42 {
		t.Fatal("missed target")
	}
	for _, bad := range []map[string]bool{nil, {"socket:[42]": false}, {"socket:[41]": true}, {"socket:[42]": true, "socket:[43]": true}} {
		if rosterTarget(f, bad, []Socket{s}) != 0 {
			t.Fatal("unsafe narrowing", bad)
		}
	}
	if rosterTarget(f, w, []Socket{s, s}) != 0 || rosterTarget(f, w, nil) != 0 {
		t.Fatal("wrong number of sockets")
	}
	f.Direction = "incoming"
	if rosterTarget(f, w, []Socket{s}) != 0 {
		t.Fatal("incoming")
	}
	f.Protocol = "udp"
	s.Protocol = "udp"
	if (rosterTarget(f, w, []Socket{s}) != 0) != fditer.UDPBatchEnabled {
		t.Fatal("UDP gate changed")
	}
}

// Use a guest with an initial PID namespace and a private network. The
// recipient takes the descriptor without forking or changing any task IDs.
func TestTCPRosterTransferGuest(t *testing.T) {
	testRosterTransfer(t, "socket.SOCK_STREAM")
}

func TestUDPRosterTransferGuest(t *testing.T) {
	testRosterTransfer(t, "socket.SOCK_DGRAM")
}

func testRosterTransfer(t *testing.T, kind string) {
	if os.Getenv("FLOWGATE_BATCH_GUEST") != "1" {
		t.Skip("guest-only")
	}
	if link("/proc/self/ns/pid") != initialPIDNamespace || os.Getenv("FLOWGATE_PARENT_NETNS") == "" || NetNS() == os.Getenv("FLOWGATE_PARENT_NETNS") {
		t.Fatal("need isolated guest")
	}
	stop, err := EnableHolderIterator(os.Getenv("FLOWGATE_ITERATOR_TEST_HELPER"), os.Getenv("IT_SHA"))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	const init = `import socket,os,sys,array
channel=socket.socket(fileno=3)
`
	child := func(fd int, script string) (int, func(string) string) {
		file := os.NewFile(uintptr(fd), "channel")
		defer file.Close()
		cmd := exec.Command("python3", "-B", "-c", init+script)
		cmd.ExtraFiles = []*os.File{file}
		cmd.Stderr = os.Stderr
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		out := bufio.NewReader(stdout)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
		return cmd.Process.Pid, func(what string) string {
			if what != "" {
				if _, err := fmt.Fprintln(in, what); err != nil {
					t.Fatal(err)
				}
			}
			s, e := out.ReadString('\n')
			if e != nil {
				t.Fatal(e)
			}
			return s
		}
	}
	pid, owner := child(pair[0], `s=socket.socket(type=`+kind+`)
print(os.fstat(s.fileno()).st_ino,flush=True)
input()
socket.send_fds(channel,[b'x'],[s.fileno()])
print('sent',flush=True)
input()`)
	receiver, receive := child(pair[1], `print('ready',flush=True)
input()
data,fds,flags,a=socket.recv_fds(channel,1,1)
print(os.fstat(fds[0]).st_ino,flush=True)
input()`)
	var inode uint64
	first := owner("")
	if _, err := fmt.Sscan(first, &inode); err != nil || inode == 0 || receive("") != "ready\n" {
		t.Fatal("startup", first)
	}
	key := fmt.Sprintf("socket:[%d]", inode)
	want := map[string]bool{key: true}
	scan := func(bulk bool) HolderCensus {
		p := procHolders()
		if bulk {
			p.bulkInodes = []uint64{inode}
			p.doubleInventory = true
		}
		c := p.census(want, defaultHolderLimits)
		if !c.Complete {
			t.Fatal(c.Issues)
		}
		return c
	}
	ref, c := scan(false), scan(true)
	if len(ref.Holders) != 1 || len(c.Holders) != 1 || ref.Holders[0].TGID != pid || c.Holders[0].TGID != pid || c.groups[receiver] == nil || c.groups[receiver].bulkBirth == 0 {
		t.Fatal("expected an excluded recipient", ref.Holders, c.Holders)
	}
	if owner("transfer") != "sent\n" || receive("read") != first {
		t.Fatal("transfer")
	}
	if d := c.RecheckDetail(); !slices.Contains(d.Appeared, key) {
		t.Fatalf("missed new holder %+v", d)
	}
	for _, bulk := range []bool{false, true} {
		fresh := scan(bulk)
		if len(fresh.Holders) != 2 || !slices.ContainsFunc(fresh.Holders, func(h Holder) bool { return h.TGID == receiver }) {
			t.Fatal(fresh.Holders)
		}
	}
}

func TestTCPRosterScreen(t *testing.T) {
	ids := make([]int, 301)
	m := make(map[int]fditer.Singleton)
	for i := range ids {
		ids[i] = 100 + i
		m[100+i] = fditer.Singleton{Born: 60000000000, Descriptors: 2}
	}
	p := holderProc{doubleInventory: true,
		tasks: func(id, max int) ([]int, error) {
			if id%11 == 0 {
				return nil, unix.EACCES
			}
			if id%5 == 1 {
				return []int{id, id + 1}, nil
			}
			return []int{id}, nil
		},
		stat: func(id, tid int) (string, bool, error) {
			if id%17 == 0 {
				return "6001", false, nil
			}
			return "6000", id%13 == 0, nil
		},
	}
	b := holderBudget{}
	lim := defaultHolderLimits
	got := p.screenInventoryGroups(ids, m, lim, &b)
	if len(got) != len(ids) || b.tasks != 0 || b.fds != 0 {
		t.Fatal("precheck affected budget")
	}
	for i, id := range ids {
		if got[i] != (p.confirmNegative(id, m[id], lim, &b) != nil) {
			t.Fatalf("id %d changed result", id)
		}
	}
	rosterLane <- struct{}{}
	busy := p.screenInventoryGroups(ids, m, lim, &b)
	<-rosterLane
	if busy != nil {
		t.Fatal("busy worker")
	}
	lim.Tasks = len(ids) - 1
	if p.screenInventoryGroups(ids, m, lim, &holderBudget{}) != nil {
		t.Fatal("task budget")
	}
	p.doubleInventory = false
	if p.screenInventoryGroups(ids, m, defaultHolderLimits, &holderBudget{}) != nil {
		t.Fatal("cross-protocol scheduling")
	}
}
