package store

import (
	"errors"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDurableRules(t *testing.T) {
	dir, err := os.MkdirTemp("../../.workspace/tmp", "rules-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "rules.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r := policy.Rule{Invocation: &identity.Invocation{Mode: "file", Name: "alpha.py", Path: "/scripts/alpha.py", Revision: "script-a"}, Schema: 2, ID: "r", Action: "allow", Created: now, Expires: now.Add(time.Second), Filter: policy.Filter{Application: "app", Revision: "rev", UID: 1000, Direction: "incoming", Protocol: "udp", LocalPort: 80, RemoteAddress: "127.0.0.1"}}
	if err = s.Replace([]policy.Rule{r}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rs, err := s.Load()
	if err != nil || len(rs) != 1 || !rs[0].Expires.Equal(r.Expires) || rs[0].Invocation == nil || rs[0].Invocation.Name != "alpha.py" {
		t.Fatal(rs, err)
	}
	f, _ := identity.ParseFlow("udp", "incoming", "127.0.0.1:80", "127.0.0.1:9000")
	a := identity.Attribution{Application: &identity.Application{Key: "app", Revision: "rev"}, Owners: []identity.Process{{UID: 1000}}}
	if action, _, _ := policy.Evaluate(rs, f, a, now.Add(2*time.Second)); action != "ask" {
		t.Fatal("expiry reset")
	}
	r.Expires = time.Time{}
	r.Disabled = true
	if err = s.Replace([]policy.Rule{r}); err != nil {
		t.Fatal(err)
	}
	rs, err = s.Load()
	if err != nil || !rs[0].Disabled || !rs[0].Expires.IsZero() {
		t.Fatal(rs, err)
	}
	if action, _, _ := policy.Evaluate(rs, f, a, now); action != "ask" {
		t.Fatal("disabled rule used")
	}
	bad := r
	bad.Schema = 999
	if err = s.Replace([]policy.Rule{bad}); err == nil {
		t.Fatal("unsupported rule saved")
	}
	rs, _ = s.Load()
	if len(rs) != 1 || rs[0].Schema != 2 {
		t.Fatal("failed transaction lost policy")
	}
	if _, err = s.db.Exec("PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if bad, err := Open(path); err == nil {
		bad.Close()
		t.Fatal("unsupported database opened")
	}
}

func TestAuthoritativeWriterExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.db")
	a, err := OpenExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := OpenExclusive(path); err == nil {
		b.Close()
		t.Fatal("two authoritative writers")
	}
	a.Close()
	b, err := OpenExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
}

func TestLargerInventoryReloadRollbackAndArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.db")
	s, err := OpenExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rules := make([]policy.Rule, 1200)
	for i := range rules {
		rules[i] = policy.Rule{Schema: 2, ID: fmt.Sprintf("test-%04d", i), Version: 1, Action: "block",
			Created: now.Add(-2 * expiryArchiveGrace), Expires: now.Add(-expiryArchiveGrace),
			Filter: policy.Filter{Application: "app", Revision: "rev", UID: 1000, Direction: "outgoing",
				Protocol: "tcp", RemoteAddress: "*", RemotePort: uint16(i + 1)}}
	}
	if err := s.Replace(rules); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRules(path); err != nil || !slices.Equal(got, rules) {
		t.Fatalf("boot read: %d rules, %v", len(got), err)
	}
	s, err = OpenExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	oversized := slices.Clone(rules)
	for i := range oversized {
		oversized[i].Executable = "/" + strings.Repeat("x", 4095)
	}
	if err := s.Replace(oversized); !errors.Is(err, policy.ErrInventorySize) {
		t.Fatalf("expected size refusal, got %v", err)
	}
	if got, err := s.Load(); err != nil || !slices.Equal(got, rules) {
		t.Fatalf("rollback: %d rules, %v", len(got), err)
	}
	if kept, err := s.loadCurrent(now, func(string, string, string, uint32) bool { return false }); err != nil || len(kept) != 0 {
		t.Fatalf("archive: %d remaining, %v", len(kept), err)
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM archived_rules").Scan(&count); err != nil || count != len(rules) {
		t.Fatal("incomplete recovery batch", count, err)
	}
}
