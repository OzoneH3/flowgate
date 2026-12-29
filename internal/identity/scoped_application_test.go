package identity

import (
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

func scopeShell(t *testing.T) (*exec.Cmd, Process) {
	t.Helper()
	c, _ := pinnedTestShell(t)
	p, err := Inspect(c.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	return c, p
}

func scopePin(t *testing.T, p Process) *SessionProcess {
	t.Helper()
	s, err := PinSessionProcess("test", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func nativeScopeAttribution(p Process) Attribution {
	return Attribution{Owners: []Process{p}, Application: &p.Application, Status: "directly-associated", VisibilityComplete: true, freshConnectionProof: true}
}

func TestScopedApplicationNative(t *testing.T) {
	trigger, p := scopeShell(t)
	other, q := scopeShell(t)
	app, process := scopePin(t, p), scopePin(t, p)
	live := func() bool { return true }
	if !app.ApplicationScopeAvailable() || !app.MatchesApplication(q, nativeScopeAttribution(q)) {
		t.Fatal("matching sibling unavailable for explicit preview")
	}
	if err := app.CommitTemporary(true, live); err != nil {
		t.Fatal(err)
	}
	if err := process.CommitTemporary(false, live); err != nil {
		t.Fatal(err)
	}
	if app.handle.fd >= 0 || process.handle.fd < 0 || app.Matches(p) || process.Matches(q) || process.MatchesApplication(q, nativeScopeAttribution(q)) || process.ApplicationScopeAvailable() {
		t.Fatal("scope or handle mix-up")
	}
	for _, pin := range []*SessionProcess{app, process} {
		if pin.CommitTemporary(true, live) == nil || pin.CommitTemporary(false, live) == nil {
			t.Fatal("permission changed after commit")
		}
	}
	if err := trigger.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = trigger.Wait()
	if app.MatchesApplication(p, nativeScopeAttribution(p)) || !app.MatchesApplication(q, nativeScopeAttribution(q)) || !app.Current() || process.Alive() || process.Current() {
		t.Fatal("exit did not retire only the process scope")
	}
	if err := other.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = other.Wait()
	if stale := StaleSessionPins([]*SessionProcess{app, process}); stale[app] || !stale[process] {
		t.Fatal("inventory used the retired trigger for application scope")
	}
	_, next := scopeShell(t)
	if !app.MatchesApplication(next, nativeScopeAttribution(next)) || process.Matches(next) {
		t.Fatal("later independent launch")
	}
	for name, edit := range map[string]func(*Process){
		"generation":     func(p *Process) { p.Start += "1" },
		"user":           func(p *Process) { p.UID++ },
		"boot":           func(p *Process) { p.BootID += "1" },
		"pid namespace":  func(p *Process) { p.PIDNS += "1" },
		"network":        func(p *Process) { p.NetNS += "1" },
		"mount":          func(p *Process) { p.MountNS += "1" },
		"image revision": func(p *Process) { p.Application.Revision += "1" },
		"runtime":        func(p *Process) { p.ExecutableRevision += "1" },
		"hosted":         func(p *Process) { p.Application.Hosted = &Hosted{} },
		"merged":         func(p *Process) { p.HolderWitness = "other" },
	} {
		m := next
		edit(&m)
		if app.MatchesApplication(m, nativeScopeAttribution(m)) {
			t.Fatal(name)
		}
	}
	a := nativeScopeAttribution(next)
	a.Owners = append(a.Owners, p)
	if app.MatchesApplication(next, a) {
		t.Fatal("shared owner")
	}
	a = nativeScopeAttribution(next)
	a.VisibilityComplete = false
	if app.MatchesApplication(next, a) {
		t.Fatal("incomplete ownership")
	}
	app.facts.Credentials += ":different"
	if app.MatchesApplication(next, nativeScopeAttribution(next)) {
		t.Fatal("supplementary credentials changed")
	}
}

func TestScopedTemporaryTimeAndClose(t *testing.T) {
	_, p := scopeShell(t)
	for _, scope := range []bool{false, true} {
		var live atomic.Bool
		s := scopePin(t, p)
		if s.CommitTemporary(scope, nil) == nil || s.CommitTemporary(scope, live.Load) == nil || !s.Alive() {
			t.Fatal("invalid deadline consumed preview")
		}
		live.Store(true)
		if err := s.CommitTemporary(scope, live.Load); err != nil {
			t.Fatal(err)
		}
		if !s.Current() || StaleSessionPins([]*SessionProcess{s})[s] {
			t.Fatal("live permission")
		}
		live.Store(false)
		if s.Alive() || s.LeaderCurrent() || s.Current() || !StaleSessionPins([]*SessionProcess{s})[s] {
			t.Fatal("expired permission remained live")
		}
		live.Store(true)
		if s.Alive() {
			t.Fatal("expired permission revived")
		}

		fresh := scopePin(t, p)
		if err := fresh.CommitTemporary(scope, live.Load); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = fresh.Alive()
				_ = fresh.Current()
				fresh.Close()
				if fresh.Alive() || fresh.Current() || fresh.MatchesApplication(p, nativeScopeAttribution(p)) {
					t.Error("revoked permission")
				}
			}()
		}
		wg.Wait()
	}
	retired, p := scopeShell(t)
	pin := scopePin(t, p)
	if err := retired.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = retired.Wait()
	if pin.ApplicationScopeAvailable() || pin.CommitTemporary(true, func() bool { return true }) == nil {
		t.Fatal("promoted a retired trigger")
	}
}

// These predicates combine synthetic Windows observations with real Linux
// credentials and pidfds. Only the runtime fixtures can demonstrate that a
// provider supplies the required Wine observation or watch.
func TestScopedApplicationWine(t *testing.T) {
	trigger, p := scopeShell(t)
	_, q := scopeShell(t)
	broker, b := scopeShell(t)
	dir := t.TempDir()
	image, prefix := dir+"/one.exe", dir+"/prefix"
	if err := os.WriteFile(image, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(prefix, 0700); err != nil {
		t.Fatal(err)
	}
	session := scopePin(t, p)
	b.Application = Application{Kind: "wine-unresolved", Runtime: b.Executable, Prefix: prefix}
	provider, lost := &atomic.Bool{}, &atomic.Bool{}
	observed := func(client Process, exe, environment string) Attribution {
		a := executionFixture(exe, environment, "udp")
		x := a.execution
		client.Application = Application{Kind: "wine", Executable: exe, Revision: stamp(exe), Prefix: environment, Runtime: client.Executable}
		client.Application.Key = ApplicationKey(client.UID, client.Application)
		x.client, x.broker = client, b
		var err error
		x.clientFacts, err = ownerFacts(client.PID, client.Start)
		if err != nil {
			t.Fatal(err)
		}
		x.brokerFacts, err = ownerFacts(b.PID, b.Start)
		if err != nil {
			t.Fatal(err)
		}
		x.stopping, x.lost = provider, lost
		x.prefix = prefixIdentity(environment)
		x.socket.UID, x.socket.NetNS = client.UID, client.NetNS
		x.row.PID = uint32(client.PID)
		x.row.Created = uint64(client.PID) + 30
		x.view.WindowsPID = x.row.PID
		x.view.LinuxPID = client.PID
		x.view.LinuxStart = client.Start
		x.object.client = client.PID
		x.object.windows = x.row.PID
		x.object.created = x.row.Created
		a.Sockets[0] = x.socket
		a.Table.Owners[0] = x.row
		a.Table.UID, a.Table.BrokerPID, a.Table.BrokerStart = b.UID, b.PID, b.Start
		*a.Application = client.Application
		a.Application.Runtime = b.Executable
		a.Owners = []Process{b, client}
		if !x.valid(a) {
			t.Fatal("invalid synthetic fixture")
		}
		return a
	}
	initial := observed(p, image, prefix)
	session.app = initial.execution.client.Application
	if session.applicationCurrent() {
		t.Fatal("client image alone is insufficient")
	}
	bh, err := pinLeader(b, "test")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		bh.Close()
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	session.wine = &wineWatch{proof: initial.execution, broker: bh, fd: pair[0]}
	if session.CommitTemporary(true, func() bool { return true }) == nil {
		t.Fatal("synthetic image passed real inspection")
	}
	// Construct post-promotion state for matching only.
	session.application = true
	session.temporary = func() bool { return true }
	session.handle.mu.Lock()
	session.releaseClientLocked()
	session.handle.mu.Unlock()
	if session.handle.fd >= 0 || session.wine.fd >= 0 || bh.fd < 0 {
		t.Fatal("watch ownership")
	}
	if err := trigger.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = trigger.Wait()
	next := observed(q, image, prefix)
	if !session.Current() || !session.MatchesApplication(next.execution.client, next) {
		t.Fatal("independent verified client did not match")
	}
	exe2, env2 := dir+"/two.exe", dir+"/second"
	if err := os.WriteFile(exe2, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(env2, 0700); err != nil {
		t.Fatal(err)
	}
	for _, other := range []Attribution{observed(q, exe2, prefix), observed(q, image, env2)} {
		if session.MatchesApplication(other.execution.client, other) {
			t.Fatal("crossed Windows executable or prefix")
		}
	}
	for name, edit := range map[string]func(*Attribution){
		"observer":           func(a *Attribution) { a.execution.lost = &atomic.Bool{} },
		"generation":         func(a *Attribution) { a.Table.Generation = "new"; a.execution.view.Generation = "new" },
		"build":              func(a *Attribution) { a.execution.view.ProviderSHA256 = "other" },
		"prefix":             func(a *Attribution) { a.execution.prefix[1]++ },
		"broker credentials": func(a *Attribution) { a.execution.brokerFacts.Credentials += "1" },
		"owner credentials":  func(a *Attribution) { a.execution.clientFacts.Credentials += "1" },
		"shared":             func(a *Attribution) { a.Owners = append(a.Owners, p) },
		"stale":              func(a *Attribution) { a.freshConnectionProof = false },
	} {
		changed := observed(q, image, prefix)
		edit(&changed)
		if session.MatchesApplication(changed.execution.client, changed) {
			t.Fatal(name)
		}
	}
	if err := os.Rename(prefix, prefix+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(prefix, 0700); err != nil {
		t.Fatal(err)
	}
	if session.Current() || session.MatchesApplication(next.execution.client, next) {
		t.Fatal("replaced prefix")
	}
	if err := broker.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = broker.Wait()
	if session.Alive() {
		t.Fatal("runtime exit")
	}
	session.Close()
	if bh.fd >= 0 {
		t.Fatal("broker handle leaked")
	}
}
