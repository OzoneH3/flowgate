package identity

import (
	"io"
	"os"
	"sync"
	"testing"
	"time"
)

func TestSessionProcessPin(t *testing.T) {
	p, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	s, err := PinSessionProcess("test", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.Alive() || !s.LeaderCurrent() || !s.Current() || !s.Matches(p) {
		t.Fatal("missing process")
	}
	for name, change := range map[string]func(*Process){
		"start":         func(p *Process) { p.Start += "1" },
		"pid":           func(p *Process) { p.PID++; p.ThreadGroup++ },
		"thread":        func(p *Process) { p.ThreadGroup++ },
		"witness":       func(p *Process) { p.HolderWitness = "merged" },
		"uid":           func(p *Process) { p.UID++ },
		"boot":          func(p *Process) { p.BootID += "x" },
		"mount":         func(p *Process) { p.MountNS += "x" },
		"network":       func(p *Process) { p.NetNS += "x" },
		"pid namespace": func(p *Process) { p.PIDNS += "x" },
		"application":   func(p *Process) { p.Application.Revision += "1" },
		"executable":    func(p *Process) { p.ExecutableRevision += "1" },
		"prefix":        func(p *Process) { p.Application.Prefix += "x" },
		"hosted":        func(p *Process) { p.Application.Hosted = &Hosted{} },
		"AppImage":      func(p *Process) { p.Application.AppImage = &AppImageIdentity{} },
	} {
		q := p
		change(&q)
		if s.Matches(q) {
			t.Fatal("changed process matched", name)
		}
	}
	q := p
	q.Parent++
	if !s.Matches(q) {
		t.Fatal("parent is not process generation evidence")
	}
	// Simulate credentials changing without a change of effective UID.
	credentials := s.facts.Credentials
	s.facts.Credentials += " extra"
	if !s.Alive() || s.LeaderCurrent() || s.Current() {
		t.Fatal("changed credentials still current")
	}
	s.facts.Credentials = credentials
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.Alive(); s.Close() }()
	}
	wg.Wait()
	if s.Alive() || s.LeaderCurrent() || s.Current() {
		t.Fatal("closed pin remains live")
	}
}

func TestSessionProcessChild(t *testing.T) {
	child, input := pinnedTestShell(t)
	p, err := Inspect(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	s, err := PinSessionProcess("test", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sibling, _ := pinnedTestShell(t)
	other, err := Inspect(sibling.Process.Pid)
	if err != nil || other.Application.Key != p.Application.Key || s.Matches(other) {
		t.Fatal("concurrent instance boundary", err)
	}
	if _, err := io.WriteString(input, "go\n"); err != nil {
		t.Fatal(err)
	}
	target := stamp("/bin/sleep")
	deadline := time.Now().Add(3 * time.Second)
	for {
		next, err := Inspect(child.Process.Pid)
		if err == nil && next.ExecutableRevision == target && target != "" {
			if next.Start != p.Start || !s.Alive() || s.Matches(next) || s.LeaderCurrent() || s.Current() {
				t.Fatal("exec must invalidate the original image with the same live PID")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not exec sleep")
		}
		time.Sleep(time.Millisecond)
	}
	// The sibling remains alive after the selected process exits.
	replacement, err := Inspect(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	active, err := PinSessionProcess("test", replacement)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	if s.Alive() || active.Alive() || active.Current() || active.LeaderCurrent() || !InstanceRunning(other.PID, other.Start) {
		t.Fatal("exit did not retire only the selected process")
	}
}

func TestSessionProcessWineBoundaries(t *testing.T) {
	p, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	s, err := PinSessionProcess("test", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Synthetic runtime evidence over a live native leader. Even an exact
	// match of these fields cannot substitute for real runtime inspection.
	image := func(exe, prefix string) Process {
		q := p
		q.Application = Application{Kind: "wine", Executable: exe, Runtime: p.Executable, Prefix: prefix, Revision: "image-stamp"}
		q.Application.Key = ApplicationKey(q.UID, q.Application)
		return q
	}
	a := image("/apps/first.exe", "/prefix-a")
	s.app = a.Application
	if !s.Matches(a) || !s.LeaderCurrent() || s.Current() {
		t.Fatal("Linux identity alone must not establish Wine identity")
	}
	for _, q := range []Process{image("/apps/second.exe", "/prefix-a"), image("/apps/first.exe", "/prefix-b")} {
		if !SessionOwner(q) || s.Matches(q) {
			t.Fatal("different image or prefix", q.Application)
		}
	}
	for _, change := range []func(*Process){
		func(q *Process) { q.Application.Revision += "changed" },
		func(q *Process) { q.Application.Runtime += "changed" },
		func(q *Process) { q.Application.Key = "unverified" },
		func(q *Process) { q.Application.Prefix = "" },
		func(q *Process) { q.ThreadGroup++ },
		func(q *Process) { q.PIDNS = "" },
		func(q *Process) { q.HolderWitness = "shared" },
	} {
		q := a
		change(&q)
		if s.Matches(q) {
			t.Fatal("changed runtime matched", q)
		}
	}
}

func TestSessionInventoryPerPinValidation(t *testing.T) {
	p, err := Inspect(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	var pins []*SessionProcess
	for range 4 {
		s, err := PinSessionProcess("inventory", p)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		pins = append(pins, s)
	}
	reads := 0
	check := func(fail bool) map[*SessionProcess]bool {
		return staleSessionPins(pins, func(pid int, start string) (holderTaskFacts, error) {
			reads++
			if fail {
				return holderTaskFacts{}, os.ErrPermission
			}
			return ownerFacts(pid, start)
		})
	}
	if len(check(false)) != 0 || reads != 1 {
		t.Fatal("repeated leader read", reads)
	}
	pins[1].facts.Credentials += "changed"
	pins[2].Close()
	pins[3].app.Kind = "wine"
	stale := check(false)
	if reads != 2 || len(stale) != 3 || stale[pins[0]] {
		t.Fatal("wrong pin withdrawn", reads, stale)
	}
	pins[1].facts = pins[0].facts
	if len(check(true)) != 4 || reads != 3 {
		t.Fatal("read failure not propagated")
	}
	if stale = check(false); len(stale) != 2 || reads != 4 {
		t.Fatal("state leaked across publications")
	}
}
