package identity

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

// Use real kernel rows, proc links and executable metadata. Model the test
// process as a single task so Go scheduler threads and KCMP availability do
// not decide the result.
func observeSingleTask(t *testing.T, setup func(*holderProc)) {
	t.Helper()
	pid := os.Getpid()
	old := holderSource
	t.Cleanup(func() { holderSource = old })
	holderSource = func(map[string]bool) holderProc {
		p := procHolders()
		p.iterator = nil
		p.groups = func() ([]int, error) { return []int{pid}, nil }
		p.tasks = func(int, int) ([]int, error) { return []int{pid}, nil }
		setup(&p)
		return p
	}
}

func TestActivityRechecksClosedSibling(t *testing.T) {
	var closing string
	var peer net.Listener
	observeSingleTask(t, func(p *holderProc) {
		read := p.readlink
		p.readlink = func(path string) (string, error) {
			link, err := read(path)
			if err == nil && closing != "" && link == closing {
				// Return the real link just seen by the group census, but
				// close it before the inspection reads the same descriptor.
				closing = ""
				if err := peer.Close(); err != nil {
					t.Fatal(err)
				}
			}
			return link, err
		}
	})
	addresses := map[string]bool{}
	for i := 0; i < 4; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		addresses[l.Addr().String()] = true
		peer = l
	}
	var collector ActivityCollector
	before := collector.Collect()
	want := map[string]string{}
	var gone string
	for _, row := range before.Rows {
		if row.Socket.Protocol != "tcp" || !addresses[row.Socket.Local.String()] {
			continue
		}
		if row.OwnershipCategory != "visible-holder" || len(row.Owners) != 1 {
			t.Fatal("missing initial owner", row, before.Issues)
		}
		want[row.ID] = row.Owners[0]
		if row.Socket.Local.String() == peer.Addr().String() {
			gone = row.ID
			closing = fmt.Sprintf("socket:[%d]", row.Socket.Inode)
		}
	}
	after := collector.Collect()
	if len(want) != 4 || gone == "" || closing != "" || after.Complete {
		t.Fatal("expected a closed socket and an incomplete snapshot", want, after.Issues)
	}
	for _, row := range after.Rows {
		owner, tracked := want[row.ID]
		if !tracked {
			continue
		}
		delete(want, row.ID)
		if row.ID == gone {
			if len(row.Owners) != 0 || row.OwnershipCategory == "visible-holder" {
				t.Fatal("old owner retained for closed socket", row)
			}
		} else if len(row.Owners) != 1 || row.Owners[0] != owner || row.OwnershipCategory != "visible-holder" {
			t.Fatal("stable listener lost", row, after.Issues)
		}
	}
	if len(want) != 0 {
		t.Fatal("rows lost", want)
	}
}

func TestObservedNativeSocketIsolation(t *testing.T) {
	pid := os.Getpid()
	var afterTable func() error
	observeSingleTask(t, func(p *holderProc) {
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
	})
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
