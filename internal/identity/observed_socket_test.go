package identity

import (
	"net"
	"os"
	"syscall"
	"testing"
)

// Use real kernel rows, proc links and executable metadata. Model the test
// process as a single task so Go scheduler threads and KCMP availability do
// not decide the result. Close a peer FD after enumeration, before recheck.
func TestObservedNativeSocketIsolation(t *testing.T) {
	pid := os.Getpid()
	var afterTable func() error
	old := holderSource
	t.Cleanup(func() { holderSource = old })
	holderSource = func() holderProc {
		p := procHolders()
		p.iterator = nil
		p.groups = func() ([]int, error) { return []int{pid}, nil }
		p.tasks = func(int, int) ([]int, error) { return []int{pid}, nil }
		fds := p.fds
		p.fds = func(group, task int, visit func(string, string) bool) error {
			if err := fds(group, task, visit); err != nil {
				return err
			}
			if afterTable != nil {
				return afterTable()
			}
			return nil
		}
		return p
	}
	listen := func(address string) net.Listener {
		l, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	selected := listen("127.0.0.1:0")
	peers := []net.Listener{listen("127.0.0.1:0"), listen("127.0.0.1:0")}
	var collector ActivityCollector
	snap := collector.Collect()
	var row ActivityRow
	for _, r := range snap.Rows {
		if r.Socket.Protocol == "tcp" && r.Socket.Local.String() == selected.Addr().String() {
			row = r
		}
	}
	if row.OwnershipCategory != "visible-holder" || len(row.Owners) != 1 {
		t.Fatalf("listener lacks initial identity: %s %v", row.OwnershipCategory, snap.Issues)
	}
	expected := snap.Processes[row.Owners[0]]
	// Two independent closes can exhaust both attempts of a system-wide
	// socket verification. Neither changes the selected listener.
	closed := 0
	afterTable = func() error {
		if closed == len(peers) {
			return nil
		}
		peer := peers[closed]
		closed++
		return peer.Close()
	}
	got, err := VerifyObservedNative(row.ID, expected)
	if err != nil || closed == 0 || got.PID != pid || got.Start != expected.Start || got.Application.Key != expected.Application.Key || got.Application.Revision != expected.Application.Revision {
		t.Fatalf("stable target rejected or changed after %d unrelated closes: %v", closed, err)
	}
	afterTable = func() error { return syscall.EACCES }
	if _, err := VerifyObservedNative(row.ID, expected); err == nil {
		t.Fatal("unreadable descriptor table accepted")
	}
	afterTable = func() error {
		afterTable = nil
		addr := selected.Addr().String()
		if err := selected.Close(); err != nil {
			t.Fatal(err)
		}
		listen(addr)
		return nil
	}
	if _, err := VerifyObservedNative(row.ID, expected); err == nil || afterTable != nil {
		t.Fatal("selected listener replacement during verification was not rejected")
	}
	if _, err := VerifyObservedNative(row.ID, expected); err == nil {
		t.Fatal("old row matched replacement listener at same address")
	}
}
