package hostfirewall

import (
	"encoding/json"
	"errors"
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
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

// A final metadata write can fail after nft commits. Reproduce the resulting
// private pre-record and then flush the owned test table. A token match alone
// must never let that empty table stand in for the required guard.
func TestPartialGuardRetryAfterFlush(t *testing.T) {
	parent := os.Getenv("FLOWGATE_PARENT_NETNS")
	if os.Geteuid() != 0 || parent == "" || parent == identity.NetNS() {
		t.Skip("isolated receiver namespace required")
	}
	dir := t.TempDir()
	if err := InstallGuard(dir); err != nil {
		t.Fatal(err)
	}
	initial, err := inspectGuard(dir)
	if err != nil || initial == nil || initial.record.Digest == "" {
		t.Fatal(initial, err)
	}
	r := initial.record
	r.Digest = ""
	if err = saveGuard(dir, r); err != nil {
		t.Fatal(err)
	}
	if _, err = nft("flush", "table", "inet", GuardTable); err != nil {
		t.Fatal(err)
	}
	if err = InstallGuard(dir, policy.BootstrapInterface{Name: "new0", IPv4: true}); err != nil {
		t.Fatal(err)
	}
	recovered, err := inspectGuard(dir)
	if err != nil || recovered == nil || recovered.handle == initial.handle || recovered.record != initial.record {
		t.Fatal("missing or widened recovery guard", recovered, err)
	}
	if err = InstallGuard(dir); err != nil {
		t.Fatal(err)
	}
	again, err := inspectGuard(dir)
	if err != nil || again == nil || *again != *recovered {
		t.Fatal("unexpected second replacement", again, err)
	}
	if err = RemoveGuard(dir); err != nil {
		t.Fatal(err)
	}
}

func TestGuardRecoverySelection(t *testing.T) {
	for _, err := range []error{syscall.ENOSPC, syscall.EDQUOT, syscall.EROFS, errors.Join(syscall.ENOSPC, syscall.EOPNOTSUPP), errors.Join(syscall.EDQUOT, errGuardAttributeDenied)} {
		if !guardStorageFailure(err) {
			t.Fatalf("missed storage failure %v", err)
		}
	}
	for _, err := range []error{syscall.EIO, syscall.EPERM, syscall.ELOOP, syscall.EWOULDBLOCK, errors.Join(syscall.ENOSPC, syscall.EIO), errors.Join(syscall.ENOSPC, syscall.EPERM), errGuardAttributeDenied, errUnsafeGuard} {
		if guardStorageFailure(err) {
			t.Fatalf("unexpected store switch for %v", err)
		}
	}
	if _, err := recoveryDirectory(t.TempDir(), true); err == nil {
		t.Fatal("alternate state accepted outside installed scope")
	}
}

// Opt in only in a disposable guest. The caller must isolate both mounts and
// networking. Never reuse any installed ownership or firewall state.
func TestRecoveryGuardInitialStorage(t *testing.T) {
	parent := os.Getenv("FLOWGATE_PARENT_NETNS")
	if os.Getenv("FLOWGATE_DISPOSABLE_GUARD_TEST") != "1" || os.Geteuid() != 0 || parent == "" || identity.NetNS() == parent {
		t.Skip("disposable guest with private network and mounts required")
	}
	for _, ns := range []string{"mnt", "net"} {
		a, err := os.Readlink("/proc/1/ns/" + ns)
		b, err2 := os.Readlink("/proc/self/ns/" + ns)
		if err != nil || err2 != nil || a == b {
			t.Fatal("missing isolation", ns)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(unix.Mount("", "/", "", unix.MS_PRIVATE|unix.MS_REC, ""))
	for _, path := range []string{"/run", "/var/lib"} {
		must(unix.Mount("tmpfs", path, "tmpfs", 0, "mode=0755"))
		defer unix.Unmount(path, unix.MNT_DETACH)
	}
	must(os.Mkdir(guardData, 0700))
	must(unix.Mount("", "/run", "", unix.MS_REMOUNT|unix.MS_RDONLY, ""))
	const dir = installedRuntime
	results := make(chan error, 4)
	for i := 0; i < cap(results); i++ {
		go func() { results <- InstallGuard(dir) }()
	}
	for i := 0; i < cap(results); i++ {
		must(<-results)
	}
	g, err := activationGuardState(dir)
	must(err)
	if g.record.BootID != identity.BootID() || g.record.Handle != g.handle {
		t.Fatal("missing boot and generation proof")
	}
	source, err := recoveryDirectory(dir, false)
	must(err)
	for _, mutate := range []func(*guardRecord){
		func(r *guardRecord) { r.BootID = "previous" },
		func(r *guardRecord) { r.Handle++ },
		func(r *guardRecord) { r.Digest = strings.Repeat("a", 64) },
	} {
		bad := g.record
		mutate(&bad)
		must(saveGuard(source, bad))
		if InstallGuard(dir) == nil || RemoveGuard(dir) == nil {
			t.Fatal("accepted invalid proof")
		}
		must(saveGuard(source, g.record))
		got, err := activationGuardState(dir)
		must(err)
		if *got != *g {
			t.Fatal("unverified guard was modified")
		}
	}
	// The same interrupted-publication rule applies on the alternate store.
	partial := g.record
	partial.Handle, partial.Digest = 0, ""
	must(saveGuard(source, partial))
	_, err = nft("flush", "table", "inet", GuardTable)
	must(err)
	if _, err = activationGuardState(dir); err == nil {
		t.Fatal("incomplete handover accepted")
	}
	must(InstallGuard(dir, policy.BootstrapInterface{Name: "new0", IPv4: true}))
	rebuilt, err := activationGuardState(dir)
	must(err)
	if rebuilt.digest != g.digest || rebuilt.handle == g.handle {
		t.Fatal("retry did not rebuild the original restrictions")
	}
	must(RemoveGuard(dir))
	must(RemoveGuard(dir))
	must(InstallGuard(dir))
	before, err := activationGuardState(dir)
	must(err)
	must(unix.Mount("", "/run", "", unix.MS_REMOUNT, ""))
	must(InstallGuard(dir))
	after, err := activationGuardState(dir)
	must(err)
	if *before != *after {
		t.Fatal("changed live proof after storage restoration")
	}
	must(RemoveGuard(dir))
	must(InstallGuard(dir))
	primary, err := activationGuardState(dir)
	must(err)
	if primary.record.BootID != "" || primary.record.Token == before.record.Token {
		t.Fatal("failed to resume primary storage")
	}
	must(RemoveGuard(dir))
	// Even a full copy of the retired alternate guard has a new kernel handle.
	must(batch(guardRules("recovery:" + before.record.Token)))
	if InstallGuard(dir) == nil || RemoveGuard(dir) == nil {
		t.Fatal("adopted copied comment and rules")
	}
	if yes, err := phaseTablePresent(GuardTable); err != nil || !yes {
		t.Fatal("replacement table removed", err)
	}
}
