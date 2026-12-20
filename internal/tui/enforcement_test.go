package tui

import (
	"strings"
	"testing"
	"time"

	"flowgate/internal/daemon"
	"flowgate/internal/uploadshape"
)

func limitExample(now time.Time, state string) model {
	a, rule := liveFixture(now, 1000)
	s := uploadshape.Snapshot{Enabled: true, Version: 2, AppliedVersion: 2, Status: "Partial", Caps: []uploadshape.Cap{{UID: 1000, Application: rule.Filter.Application, BitsPerSecond: 2000000, DownloadBitsPerSecond: 4000000}}}
	ul := uploadshape.Enforcement{UID: 1000, Application: rule.Filter.Application, Direction: "upload", Configured: 2000000, Effective: 2000000, Eligible: 164, Covered: 164, State: "Active"}
	dl := ul
	dl.Direction = "download"
	dl.Configured = 4000000
	dl.Effective = 4000000
	dl.State = state
	if state == "Partial" {
		dl.Covered = 128
		dl.Outside = 36
		dl.Reason = "binding capacity reached"
	}
	s.Enforcement = &uploadshape.CoverageReport{Version: 1, ValidMS: 900, Rows: []uploadshape.Enforcement{ul, dl}}
	r := daemon.Response{Version: 1, Generation: "one", Activity: &a, ServerTime: now, ReadOnly: true,
		Capabilities: []string{"experimental-native-upload-v1", "experimental-native-download-v1", "experimental-traffic-priority-v1", "shaping-enforcement-v1"},
		Permissions:  &daemon.Permissions{Role: "administrator"}, UploadShaping: &s}
	var m model
	m.update(r, now)
	m.limits.accept(result{query: daemon.Request{Operation: "upload-status", Generation: "one"}, reply: r, started: now}, now)
	return m
}

func TestDirectionalIndicatorsAndExpiry(t *testing.T) {
	now := time.Now()
	for _, state := range []string{"Active", "Partial", "Unknown", "Applying"} {
		m := limitExample(now, state)
		for _, dims := range [][2]int{{80, 24}, {120, 30}, {144, 36}, {230, 55}} {
			s, _ := m.render(dims[0], dims[1], now)
			want := "4M" + map[string]string{"Partial": "!", "Applying": "…", "Unknown": "?"}[state]
			if !strings.Contains(plain(s), want) || !strings.Contains(plain(s), "2M") {
				t.Fatalf("%v %s\n%s", dims, state, plain(s))
			}
			if state == "Partial" && dims[0] > 140 && !strings.Contains(plain(s), "128/164") {
				t.Fatalf("missing inspector\n%s", plain(s))
			}
		}
		l, _ := m.limits.lookup(&m.apps[0], now.Add(time.Second))
		_, up, _, _ := l.labels(m.limits.support, 6)
		if up != "2M?" {
			t.Fatalf("stale upload %s", up)
		}
	}
}

func TestCoverageRefreshIndependentOfList(t *testing.T) {
	now := time.Now()
	m := limitExample(now, "Active")
	c := newClient("")
	c.call = func(q daemon.Request) (daemon.Response, error) { return daemon.Response{}, nil }
	c.syncLimits(&m, now)
	c.syncLimits(&m, now.Add(time.Second))
	if !c.readingLimits || !m.limits.next.Equal(now.Add(400*time.Millisecond)) {
		t.Fatal("missing or duplicate read")
	}
	select {
	case res := <-c.results:
		if res.query.Generation != m.generation || res.query.Operation != "upload-status" {
			t.Fatal(res.query)
		}
	case <-time.After(time.Second):
		t.Fatal("no read")
	}
	c.readingLimits = false
	c.syncLimits(&m, now.Add(300*time.Millisecond))
	if c.readingLimits {
		t.Fatal("early read")
	}
	m.live = false
	c.syncLimits(&m, now.Add(time.Second))
	if c.readingLimits {
		t.Fatal("disconnected read")
	}
}

func TestKnownCoverageDoesNotSurviveLegacySnapshot(t *testing.T) {
	var v limitView
	s := uploadshape.Snapshot{Status: "Partial", Enabled: true, Version: 2, AppliedVersion: 2, Enforcement: &uploadshape.CoverageReport{Version: 1, CurrentState: "Active", ValidMS: 10, Rows: []uploadshape.Enforcement{{State: "Active", Eligible: 1, Covered: 1}}}}
	if !v.project(&s) || v.known != "Active" {
		t.Fatal(v.known)
	}
	s.CoverageExpired = true
	if !v.project(&s) || v.known != "Unknown" {
		t.Fatal(v.known)
	}
	s.Enforcement = nil
	if !v.project(&s) || v.known != "" {
		t.Fatal(v.known)
	}
}
