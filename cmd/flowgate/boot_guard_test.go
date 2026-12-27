package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"flowgate/internal/policy"
	"flowgate/internal/store"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeBootFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func savedBootstrap(t *testing.T, path string) {
	t.Helper()
	db, err := store.OpenExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	r := policy.Rule{Schema: 5, ID: "saved", Action: "allow", Created: time.Now().UTC(),
		Preset: &policy.Preset{Name: "essential-system-networking", Component: "dhcp", EntryID: "saved", Revision: "validated"},
		Filter: policy.Filter{AllPrograms: true, AllUIDs: true, Direction: "outgoing", Protocol: "udp", RemoteAddress: "*", LocalPort: 68, RemotePort: 67, InterfaceName: "later0"}}
	r.Preset.Digest = policy.PresetDigest(r)
	if err = db.Replace([]policy.Rule{r}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
}

func mutateBootDB(t *testing.T, path, stmt string) {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+url.PathEscape(path)+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(stmt); err != nil {
		t.Fatal(err)
	}
}

func TestBootGuardOptionalPolicy(t *testing.T) {
	present := policy.BootstrapInterface{Name: "present0", IPv4: true, IPv6: true}
	saved := policy.BootstrapInterface{Name: "later0", IPv4: true}
	for _, kind := range []string{"valid", "no-presets", "omitted", "missing", "directory", "empty", "corrupt", "unsupported", "incomplete", "bad-row", "unsafe"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			desired, path := filepath.Join(dir, "mode"), filepath.Join(dir, "rules.db")
			switch kind {
			case "omitted":
				path = ""
			case "missing":
			case "directory":
				path = dir
			case "empty":
				writeBootFile(t, path, "")
			case "corrupt":
				writeBootFile(t, path, strings.Repeat("damaged", 100))
			default:
				savedBootstrap(t, path)
				switch kind {
				case "no-presets":
					mutateBootDB(t, path, "DELETE FROM rules")
				case "unsupported":
					mutateBootDB(t, path, "PRAGMA user_version=9")
				case "incomplete":
					mutateBootDB(t, path, "DROP TABLE rules")
				case "bad-row":
					mutateBootDB(t, path, "INSERT INTO rules VALUES('z','{')")
				case "unsafe":
					if err := os.Chmod(path, 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, mode := range []string{"both", "incoming"} {
				writeBootFile(t, desired, fmt.Sprintf(`{"schema":1,"mode":%q}`, mode))
				for _, fail := range []bool{false, true} {
					discover := func(got []policy.BootstrapInterface) ([]policy.BootstrapInterface, error) {
						if fail {
							return []policy.BootstrapInterface{present}, errors.New("discovery unavailable")
						}
						return append(got, present), nil
					}
					var want []policy.BootstrapInterface
					if kind == "valid" {
						want = append(want, saved)
					}
					if !fail {
						want = append(want, present)
					}
					calls := 0
					install := func(state string, got ...policy.BootstrapInterface) error {
						calls++
						if state != dir || !slices.Equal(got, want) {
							t.Fatalf("%s discovery failure=%v: scopes %+v, want %+v", mode, fail, got, want)
						}
						return nil
					}
					var warn bytes.Buffer
					err := bootGuard(dir, desired, path, discover, install, &warn)
					bad := kind != "valid" && kind != "no-presets" && kind != "omitted"
					if err != nil || calls != 1 || strings.Contains(warn.String(), "saved DHCP bootstrap unavailable") != bad || strings.Contains(warn.String(), "automatic DHCP bootstrap discovery unavailable") != fail {
						t.Fatalf("%s calls=%d err=%v warnings=%q", mode, calls, err, warn.String())
					}
				}
			}
			if kind == "missing" {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("guard created the database")
				}
			}
		})
	}
}

func TestBootGuardRequiresValidIntentAndForwardsFailure(t *testing.T) {
	mode := filepath.Join(t.TempDir(), "mode")
	denied := errors.New("guard ownership refused")
	for _, body := range []string{"", `{"schema":2,"mode":"both"}`, `{"schema":1,"mode":"unknown"}`, `{"schema":1,"mode":"monitoring"}`, `{"schema":1,"mode":"both"}`} {
		if body != "" {
			writeBootFile(t, mode, body)
		}
		installed, discovered := false, false
		var warn bytes.Buffer
		err := bootGuard("state", mode, "missing", func([]policy.BootstrapInterface) ([]policy.BootstrapInterface, error) {
			discovered = true
			return nil, nil
		}, func(string, ...policy.BootstrapInterface) error { installed = true; return denied }, &warn)
		active := body == `{"schema":1,"mode":"both"}`
		if wantGuard := !strings.Contains(body, "monitoring"); wantGuard != installed || active != discovered || errors.Is(err, denied) != wantGuard || (err == nil) != strings.Contains(body, "monitoring") || (warn.Len() > 0) != active {
			t.Fatalf("%s %v %v %v", body, installed, discovered, err)
		}
	}
}

func TestBootGuardBoundsStalledLookup(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	got, err := optionalBootstrap(time.Millisecond, func() ([]policy.BootstrapInterface, error) {
		<-release
		return []policy.BootstrapInterface{{Name: "late", IPv4: true}}, nil
	})
	if !errors.Is(err, context.DeadlineExceeded) || len(got) != 0 {
		t.Fatal(got, err)
	}
}

func TestProtectedRestoreNeverReplacesMissingOrInvalidPolicy(t *testing.T) {
	for _, mode := range []string{"both", "incoming", "monitoring"} {
		for _, kind := range []string{"missing", "empty", "corrupt", "unsupported", "incomplete", "orphan"} {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				dir := t.TempDir()
				desired, path := filepath.Join(dir, "mode"), filepath.Join(dir, "rules.db")
				writeBootFile(t, desired, fmt.Sprintf(`{"schema":1,"mode":%q}`, mode))
				switch kind {
				case "empty":
					writeBootFile(t, path, "")
				case "corrupt":
					writeBootFile(t, path, strings.Repeat("damaged", 100))
				case "unsupported":
					savedBootstrap(t, path)
					mutateBootDB(t, path, "PRAGMA user_version=9")
				case "incomplete":
					savedBootstrap(t, path)
					mutateBootDB(t, path, "DROP TABLE rules")
				case "orphan":
					writeBootFile(t, path+"-journal", "preserve")
				}
				before, readErr := os.ReadFile(path)
				db, err := openDaemonPolicy(path, desired, true)
				if db != nil {
					db.Close()
				}
				if mode == "monitoring" && kind == "missing" {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				if err == nil || db != nil {
					t.Fatal("accepted invalid policy")
				}
				after, afterErr := os.ReadFile(path)
				if !bytes.Equal(before, after) || os.IsNotExist(readErr) != os.IsNotExist(afterErr) {
					t.Fatal("database modified")
				}
				if kind == "orphan" {
					if b, err := os.ReadFile(path + "-journal"); err != nil || string(b) != "preserve" {
						t.Fatal("lost journal")
					}
				}
			})
		}
	}
}

// Capture SQLite's actual spilled pages and journal while the transaction
// is idle. No live writer or lock accompanies the interrupted copy.
func TestBootGuardBeforeSQLiteRollback(t *testing.T) {
	dir := t.TempDir()
	desired, src, path := filepath.Join(dir, "mode"), filepath.Join(dir, "src.db"), filepath.Join(dir, "rules.db")
	writeBootFile(t, desired, `{"schema":1,"mode":"both"}`)
	savedBootstrap(t, src)
	db, err := store.OpenExclusive(src)
	if err != nil {
		t.Fatal(err)
	}
	_, revision, err := db.DecisionTimeout()
	if err != nil {
		t.Fatal(err)
	}
	if err = db.SaveDecisionTimeout(14, revision); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	writer, err := sql.Open("sqlite3", "file:"+url.PathEscape(src)+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	writer.SetMaxOpenConns(1)
	if _, err = writer.Exec("PRAGMA journal_mode=delete; PRAGMA synchronous=FULL; PRAGMA cache_size=2; BEGIN IMMEDIATE; DELETE FROM rules; UPDATE decision_timeout SET seconds=22; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<90) INSERT INTO rules SELECT i,zeroblob(8000) FROM n"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-journal"} {
		b, err := os.ReadFile(src + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if suffix != "" && !bytes.HasPrefix(b, []byte{0xd9, 0xd5, 5, 0xf9, 0x20, 0xa1, 0x63, 0xd7}) {
			t.Fatal("expected a hot journal")
		}
		if err = os.WriteFile(path+suffix, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = writer.Exec("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		var warn bytes.Buffer
		installed := false
		err = bootGuard(dir, desired, path, func(saved []policy.BootstrapInterface) ([]policy.BootstrapInterface, error) { return saved, nil }, func(_ string, scopes ...policy.BootstrapInterface) error {
			installed = true
			if len(scopes) != 0 {
				t.Fatal("used unverified scopes")
			}
			return nil
		}, &warn)
		if err != nil || !installed || !strings.Contains(warn.String(), "saved DHCP bootstrap unavailable") {
			t.Fatal(err, warn.String())
		}
		if _, err = os.Stat(path + "-journal"); err != nil {
			t.Fatal("guard removed journal", err)
		}
	}
	db, err = openDaemonPolicy(path, desired, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rules, err := db.Load()
	if err != nil || len(rules) != 1 || rules[0].ID != "saved" || len(policy.BootstrapFrom(rules, time.Now())) != 1 {
		t.Fatal("policy not restored", rules, err)
	}
	if seconds, rev, err := db.DecisionTimeout(); err != nil || seconds != 14 || rev != revision+1 {
		t.Fatal("settings not restored", seconds, rev, err)
	}
	if _, err = os.Stat(path + "-journal"); !os.IsNotExist(err) {
		t.Fatal("rollback incomplete", err)
	}
	if other, err := openDaemonPolicy(path, desired, true); err == nil {
		other.Close()
		t.Fatal("second writer accepted")
	}
}
