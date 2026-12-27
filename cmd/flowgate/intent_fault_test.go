package main

import (
	"bytes"
	"errors"
	"flowgate/internal/policy"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestUnavailableIntentRequiresRecoveryGuard(t *testing.T) {
	for name, body := range map[string]string{
		"missing": "", "truncated": `{"schema":1,"mode":"trunc`, "empty": "", "future": `{"schema":2,"mode":"monitoring"}`,
		"unknown": `{"schema":1,"mode":"invalid"}`, "mode-duplicate": `{"schema":1,"mode":"both","mode":"monitoring"}`,
		"case-alias": `{"schema":1,"mode":"both","Mode":"monitoring"}`, "schema-duplicate": `{"schema":2,"schema":1,"mode":"monitoring"}`,
		"conflicting": `{"schema":1,"mode":"monitoring","other":"both"}`, "large": strings.Repeat(" ", 4096) + `{"schema":1,"mode":"monitoring"}`,
		"trailing": `{"schema":1,"mode":"monitoring"}{}`, "link": "", "directory": "", "fifo": "", "writable": `{"schema":1,"mode":"monitoring"}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "protection.json")
			other := filepath.Join(dir, ".desired-interrupted")
			writeBootFile(t, other, `{"schema":1,"mode":"monitoring"}`)
			var err error
			switch name {
			case "missing":
			case "link":
				err = os.Symlink(other, path)
			case "directory":
				err = os.Mkdir(path, 0700)
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			default:
				writeBootFile(t, path, body)
				if name == "writable" {
					err = os.Chmod(path, 0620)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			denied := errors.New("ownership denied")
			for _, cause := range []error{nil, denied} {
				var warn bytes.Buffer
				calls := 0
				err = bootGuard("state", path, filepath.Join(dir, "absent.db"), func([]policy.BootstrapInterface) ([]policy.BootstrapInterface, error) {
					t.Error("discovery with unknown intent")
					return nil, nil
				}, func(dir string, b ...policy.BootstrapInterface) error {
					calls++
					if dir != "state" || len(b) != 0 {
						t.Errorf("unexpected state or exception: %q %+v", dir, b)
					}
					return cause
				}, &warn)
				if calls != 1 || err == nil || errors.Is(err, denied) != (cause != nil) || !strings.Contains(err.Error(), "recovery") || warn.Len() != 0 {
					t.Fatalf("calls=%d err=%v warnings=%q", calls, err, warn.String())
				}
			}
			if _, err = os.Lstat(filepath.Join(dir, "absent.db")); !os.IsNotExist(err) {
				t.Fatal("created policy")
			}
			if name == "missing" {
				if _, err = os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("manufactured intent")
				}
			}
			if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() {
				if got, err := os.ReadFile(path); err != nil || string(got) != body {
					t.Fatal("mutated intent")
				}
			}
		})
	}
}

func TestInstalledIntentIsRequiredBeforePolicyCreation(t *testing.T) {
	dir := t.TempDir()
	mode, path := filepath.Join(dir, "protection.json"), filepath.Join(dir, "rules.db")
	if db, err := openDaemonPolicy(path, mode, true); err == nil || db != nil {
		t.Fatal("missing intent accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("created database before checking intent")
	}
	// An explicit manual lab start is still possible.
	db, err := openDaemonPolicy(path, mode, false)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
}

func TestInterruptedIntentChangeUsesOnlyCommittedFile(t *testing.T) {
	dir := t.TempDir()
	mode, staged := filepath.Join(dir, "protection.json"), filepath.Join(dir, ".desired-interrupted")
	for _, next := range []string{"monitoring", "incoming", "both", "monitoring"} {
		writeBootFile(t, staged, `{"mode":"`+next+`","schema":1}`)
		check := func(want bool) {
			called := false
			if err := bootGuard("state", mode, "", func([]policy.BootstrapInterface) ([]policy.BootstrapInterface, error) { return nil, nil }, func(string, ...policy.BootstrapInterface) error { called = true; return nil }, &bytes.Buffer{}); err != nil || called != want {
				t.Fatalf("guard=%v, expected=%v: %v", called, want, err)
			}
		}
		if current, err := os.ReadFile(mode); err == nil {
			check(!bytes.Contains(current, []byte("monitoring")))
		}
		if err := os.Rename(staged, mode); err != nil {
			t.Fatal(err)
		}
		check(next != "monitoring")
	}
}
