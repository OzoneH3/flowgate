package tui

import (
	"testing"
	"time"

	"flowgate/internal/accounting"
	"flowgate/internal/identity"
)

func sample(at time.Time, down, up string) *accounting.Snapshot {
	return &accounting.Snapshot{
		Version: 1, Epoch: "a", Scope: "machine", Partial: true, SampledAt: &at,
		Sources: []accounting.Source{{Source: accounting.TCP, State: "active"}},
		Entries: []accounting.Entry{{
			ID: "app", UID: 1000, Application: accounting.Application{Key: "native:a", Revision: "v1", Name: "Editor"},
			Source: accounting.TCP, Downloaded: down, Uploaded: up,
		}},
	}
}

func TestObservedRates(t *testing.T) {
	now := time.Now()
	next := now.Add(2 * time.Second)
	var m meter
	a := sample(now, "9007199254740993", "2000")
	b := sample(next, "9007199254740995", "3024")
	a.Unattributed = []accounting.Total{{Source: accounting.TCP, Downloaded: "100", Uploaded: "0"}}
	b.Unattributed = []accounting.Total{{Source: accounting.TCP, Downloaded: "112", Uploaded: "0"}}
	m.sample(a, now)
	if m.current().known {
		t.Fatal("manufactured a first rate")
	}
	m.sample(b, next)
	if m.current() != (rate{7, 512, true}) || m.rates["app"] != (rate{1, 512, true}) {
		t.Fatal("total or app rate", m)
	}
	m.sample(b, next)
	if len(m.history) != 1 {
		t.Fatal("double-counted a repeated snapshot")
	}
	if rows := m.apps(nil); len(rows) != 2 || rows[0].name != "Editor" || rows[1].name != "Unattributed" {
		t.Fatal(rows)
	}
	m.sample(nil, next)
	if m.current().known || len(m.apps(nil)) > 0 {
		t.Fatal("retained stale rates")
	}
}

func TestRateResets(t *testing.T) {
	now := time.Now()
	next := now.Add(time.Second)
	for name, change := range map[string]func(*accounting.Snapshot){
		"epoch":         func(s *accounting.Snapshot) { s.Epoch = "b" },
		"UID":           func(s *accounting.Snapshot) { s.Entries[0].UID++ },
		"revision":      func(s *accounting.Snapshot) { s.Entries[0].Application.Revision = "v2" },
		"overflow":      func(s *accounting.Snapshot) { s.Saturated = true },
		"full":          func(s *accounting.Snapshot) { s.CapacityLimited = true },
		"counter reset": func(s *accounting.Snapshot) { s.Entries[0].Uploaded = "1" },
		"bad counter":   func(s *accounting.Snapshot) { s.Entries[0].Uploaded = "3.1" },
		"scope":         func(s *accounting.Snapshot) { s.Scope = "user" },
		"no signal":     func(s *accounting.Snapshot) { s.Sources[0].State = "unavailable" },
		"old sample":    func(s *accounting.Snapshot) { old := now.Add(-time.Minute); s.SampledAt = &old },
	} {
		t.Run(name, func(t *testing.T) {
			var m meter
			m.sample(sample(now, "30", "30"), now)
			b := sample(next, "60", "60")
			change(b)
			m.sample(b, next)
			if m.current().known {
				t.Fatal("unexpected rate:", m.current())
			}
		})
	}
}

func TestActivityGroupsByLedgerIdentity(t *testing.T) {
	var m meter
	s := identity.ActivitySnapshot{Processes: map[string]identity.ActivityProcess{}}
	for i, id := range []string{"a", "b", "c", "d", "e"} {
		app := identity.Application{Key: "same", Name: "Editor", Revision: "v1", Kind: "native", Executable: "/opt/editor"}
		p := identity.ActivityProcess{Application: app, UID: 1000, PID: 1 + i, Start: "10", BootID: "b", NetNS: "n", ExecutableRevision: "x"}
		if id == "c" {
			p.UID++
		}
		if id == "d" {
			p.Application.Revision = "v2"
		}
		s.Processes[id] = p
		r := identity.ActivityRow{OwnershipCategory: "visible-holder", Owners: []string{id}, Socket: identity.Socket{Protocol: "tcp", NetNS: "n", State: 1}}
		if id == "e" {
			r.Owners = []string{id, "a"}
			r.DisplayApplication = &app
		}
		s.Rows = append(s.Rows, r)
	}
	rows := m.apps(&s)
	if len(rows) != 4 {
		t.Fatalf("expected separate user, revision and unverified rows: %+v", rows)
	}
	unknown, grouped := 0, 0
	for _, r := range rows {
		if r.name == "Unattributed" {
			unknown += r.sockets
		}
		if r.sockets == 2 && r.name == "Editor" {
			grouped++
		}
	}
	if unknown != 1 || grouped != 1 {
		t.Fatal(rows)
	}
}
