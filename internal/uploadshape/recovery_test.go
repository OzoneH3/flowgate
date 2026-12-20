package uploadshape

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

type crashedWorker struct{ generation string }

func (c crashedWorker) Call(map[string]any) (json.RawMessage, error) {
	return nil, errors.New("worker exited")
}
func (c crashedWorker) Close() error                { return errors.New("signal: killed") }
func (c crashedWorker) lostGeneration(error) string { return c.generation }

func TestCrashRecoveryRechecksPolicyAfterStart(t *testing.T) {
	m := newManager(Options{})
	entered, allow := make(chan string, 1), make(chan struct{})
	worker := &model{}
	m.start = func() (transport, error) { return crashedWorker{"ready"}, nil }
	m.resume = func(g string) (transport, error) { entered <- g; <-allow; return worker, nil }
	defer m.Close()
	config := Config{Enabled: true, Caps: []Cap{{UID: 1, Application: "client", BitsPerSecond: 8_000_000}}}
	if _, err := m.Configure(1, config); err != nil {
		t.Fatal(err)
	}
	select {
	case token := <-entered:
		if token != "ready" {
			t.Error(token)
		}
	case <-time.After(4 * time.Second):
		close(allow)
		t.Fatal("no restart")
	}
	s := m.Snapshot()
	if !s.Recovering || s.Kernel != nil || s.RecoveryAttempts != 1 || s.AppliedVersion != 0 || s.FailureAgeMS == nil {
		t.Errorf("stale recovery snapshot %+v", s)
	}
	_, err := m.Configure(s.Version, Config{})
	close(allow)
	if err != nil {
		t.Fatal(err)
	}
	until(t, func() bool { return m.Snapshot().Status == "Disabled" })
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if len(worker.calls) != 0 || !worker.closed {
		t.Errorf("replayed stale policy or leaked worker: %+v", worker)
	}
}

func TestRecoveryBoundAndUnknownFailure(t *testing.T) {
	for _, token := range []string{"", "ready"} {
		m := newManager(Options{})
		m.start = func() (transport, error) { return crashedWorker{token}, nil }
		m.resume = func(string) (transport, error) { return m.start() }
		if _, err := m.Configure(1, Config{Enabled: true, Caps: []Cap{{Application: "client", BitsPerSecond: 8_000_000}}}); err != nil {
			t.Fatal(err)
		}
		until(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return !m.running })
		s := m.Snapshot()
		want := 0
		if token != "" {
			want = 2
		}
		if s.RecoveryAttempts != want || s.Status != "Unsupported" || s.Recovering || s.Kernel != nil {
			t.Fatalf("unbounded retry or false success: %+v", s)
		}
		m.Close()
	}
}

// Wait can close StdinPipe before the next write sees a broken pipe.
func TestWorkerReapedBeforeNextIPC(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	p := process{in: w}
	if _, err = p.Call(map[string]any{"op": "status"}); !errors.Is(err, os.ErrClosed) || !p.disconnected {
		t.Fatalf("reaped worker not recognized: %v", err)
	}
	if p.lostGeneration(errors.New("signal: killed")) != "" {
		t.Fatal("untrusted error text caused retry")
	}
}

func TestRecoveryReasonIncludesAttemptOnlyWhileChecking(t *testing.T) {
	s := Snapshot{Recovering: true, RecoveryAttempts: 2, RecoveryCause: "Controller process killed."}
	r := CoverageReport{}
	if state, why := r.current(&s, nil, nil); state != "Recovering" || why != "Recovery attempt 2. Controller process killed." {
		t.Fatalf("missing attempt: %s %s", state, why)
	}
	s.Recovering = false
	if state, _ := r.current(&s, nil, nil); state != "Disabled" {
		t.Fatalf("historical attempt masks current state: %s", state)
	}
}
