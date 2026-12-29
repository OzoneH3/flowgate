package identity

import (
	"os"
	"sync"
	"testing"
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
	if !s.Alive() || !s.Current() || !s.Matches(p) {
		t.Fatal("missing process")
	}
	for _, change := range []func(*Process){
		func(p *Process) { p.Start += "1" }, func(p *Process) { p.PID++ }, func(p *Process) { p.UID++ }, func(p *Process) { p.MountNS += "x" }, func(p *Process) { p.Application.Revision += "1" }, func(p *Process) { p.ExecutableRevision += "1" }, func(p *Process) { p.Application.Prefix += "x" },
	} {
		q := p
		change(&q)
		if s.Matches(q) {
			t.Fatal("changed process matched")
		}
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.Alive(); s.Close() }()
	}
	wg.Wait()
	if s.Alive() || s.Current() {
		t.Fatal("closed pin remains live")
	}
}
