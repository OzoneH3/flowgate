package hostfirewall

import (
	"encoding/json"
	"errors"
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestGuardStoragePressure(t *testing.T) {
	for _, cause := range []error{syscall.ENOSPC, syscall.EDQUOT} {
		t.Run(cause.Error(), func(t *testing.T) {
			dir := t.TempDir()
			record := guardRecord{Token: decisionlog.NewRecordID(), NetNS: identity.NetNS(), Digest: strings.Repeat("a", 64)}
			b, _ := json.Marshal(record)
			f, err := os.CreateTemp(dir, ".guard-*")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err = f.Write(b[:7]); err != nil {
				t.Fatal(err)
			}
			if err = saveGuardAttribute(f, b, &os.PathError{Op: "write", Path: f.Name(), Err: cause}); err != nil {
				if errors.Is(err, syscall.EOPNOTSUPP) {
					t.Skip("filesystem does not support user attributes")
				}
				t.Fatal(err)
			}
			if err = f.Sync(); err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "guard.json")
			if err = os.Rename(f.Name(), path); err != nil {
				t.Fatal(err)
			}
			if got, err := guardMetadata(dir); err != nil || got != record {
				t.Fatalf("ownership lost: %v", err)
			}
			if err = os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
			if _, err = guardMetadata(dir); err == nil {
				t.Fatal("unsafe ownership record accepted")
			}
			if err = os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = guardMetadata(dir); err == nil {
				t.Fatal("bad JSON bypassed via attribute")
			}
			if err = os.Truncate(path, 0); err != nil {
				t.Fatal(err)
			}
			bad := record
			bad.NetNS = "different"
			payload, _ := json.Marshal(bad)
			if err = unix.Setxattr(path, guardAttribute, payload, unix.XATTR_REPLACE); err != nil {
				t.Fatal(err)
			}
			if _, err = guardMetadata(dir); err == nil {
				t.Fatal("wrong network namespace accepted")
			}
			record.Token = decisionlog.NewRecordID()
			if err = saveGuard(dir, record); err != nil {
				t.Fatal(err)
			}
			if got, err := guardMetadata(dir); err != nil || got != record {
				t.Fatal("normal replacement failed", err)
			}
			if _, err = unix.Getxattr(path, guardAttribute, nil); !errors.Is(err, syscall.ENODATA) {
				t.Fatal("stale attribute after replacement", err)
			}
		})
	}
}

func TestGuardRecordWriteFailures(t *testing.T) {
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, ".guard-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, cause := range []error{syscall.EIO, syscall.EPERM, syscall.EROFS} {
		if got := saveGuardAttribute(f, []byte("x"), cause); got != cause {
			t.Fatal("unexpected fallback", got)
		}
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err = saveGuardAttribute(f, []byte("x"), syscall.ENOSPC); !errors.Is(err, syscall.ENOSPC) || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("missing fallback error: %v", err)
	}
	path := filepath.Join(dir, "guard.json")
	if err = os.Symlink(f.Name(), path); err != nil {
		t.Fatal(err)
	}
	if _, err = guardMetadata(dir); err == nil {
		t.Fatal("symlink accepted")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = guardMetadata(dir); err == nil {
		t.Fatal("empty record accepted")
	}
}
