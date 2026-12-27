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
		if active != installed || active != discovered || errors.Is(err, denied) != active || (err == nil) != strings.Contains(body, "monitoring") || (warn.Len() > 0) != active {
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
