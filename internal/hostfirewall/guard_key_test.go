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
	"testing"
)

func TestKernelGuardBoundaries(t *testing.T) {
	if _, err := guardKeyName(t.TempDir()); err == nil {
		t.Fatal("kernel ownership outside installed scope")
	}
	r := guardRecord{Token: decisionlog.NewRecordID(), NetNS: identity.NetNS(), BootID: identity.BootID(), Handle: 1, Digest: strings.Repeat("a", 64)}
	b, _ := json.Marshal(r)
	if got, err := decodeGuardRecord(b); err != nil || got != r {
		t.Fatal("valid record rejected", err)
	}
	for _, bad := range []string{string(b) + " ", strings.Replace(string(b), `,"handle":1`, "", 1), strings.Replace(string(b), r.Digest, "", 1), strings.Replace(string(b), r.NetNS, "unrelated", 1)} {
		if _, err := decodeGuardRecord([]byte(bad)); err == nil {
			t.Fatal("invalid boot-bound record accepted")
		}
	}
}

// Test only in a disposable guest. The root user keyring is shared even
// between network namespaces. Never clear a ring or use the host's scope.
func TestKernelGuardEmergency(t *testing.T) {
	if os.Getenv("FLOWGATE_DISPOSABLE_GUARD_TEST") != "1" || os.Geteuid() != 0 || os.Getenv("FLOWGATE_PARENT_NETNS") == "" || identity.NetNS() == os.Getenv("FLOWGATE_PARENT_NETNS") {
		t.Skip("isolated disposable guest required")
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
	const dir = installedRuntime
	must(os.Mkdir(guardData, 0700))
	for _, path := range []string{"/run", "/var/lib"} {
		must(unix.Mount("", path, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""))
	}
	name, err := guardKeyName(dir)
	must(err)
	absent := func() {
		t.Helper()
		if _, err := findGuardKey(name); !errors.Is(err, unix.ENOKEY) {
			t.Fatal("unexpected kernel record", err)
		}
	}
	absent()
	// Simulate exit after the private pre-record but before kernel creation.
	prior := guardRecord{Token: decisionlog.NewRecordID(), NetNS: identity.NetNS(), BootID: identity.BootID()}
	id, err := publishGuardKey(dir, prior)
	must(err)
	must(InstallGuard(dir))
	g, err := activationGuardState(dir)
	must(err)
	if g.source.key != id || g.record.Handle != g.handle || g.record.Token == prior.Token {
		t.Fatal("unsafe publication recovery")
	}
	assertUntouched := func() {
		t.Helper()
		if InstallGuard(dir) == nil || RemoveGuard(dir) == nil {
			t.Fatal("unverified guard accepted")
		}
		if yes, err := phaseTablePresent(GuardTable); err != nil || !yes {
			t.Fatal("guard removed", err)
		}
	}
	for _, change := range []func(*guardRecord){
		func(r *guardRecord) { r.BootID = "previous" },
		func(r *guardRecord) { r.NetNS = "different" },
		func(r *guardRecord) { r.Token = prior.Token },
		func(r *guardRecord) { r.Handle++ },
		func(r *guardRecord) { r.Digest = strings.Repeat("f", 64) },
	} {
		r := g.record
		change(&r)
		must(updateGuardKey(id, r))
		assertUntouched()
		must(updateGuardKey(id, g.record))
		got, err := activationGuardState(dir)
		must(err)
		if *got != *g {
			t.Fatal("mutated guard with unverified record")
		}
	}
	// Simulate death after create, before final proof. The incomplete record
	// cannot authorize handover. Concurrent retries rebuild only once.
	partial := g.record
	partial.Handle, partial.Digest = 0, ""
	must(updateGuardKey(id, partial))
	_, err = nft("flush", "table", "inet", GuardTable)
	must(err)
	if _, err = activationGuardState(dir); err == nil {
		t.Fatal("incomplete handover accepted")
	}
	results := make(chan error, 6)
	for i := 0; i < cap(results); i++ {
		go func() { results <- InstallGuard(dir, policy.BootstrapInterface{Name: "new0", IPv4: true}) }()
	}
	for i := 0; i < cap(results); i++ {
		must(<-results)
	}
	got, err := activationGuardState(dir)
	must(err)
	if got.digest != g.digest || got.handle == g.handle || got.record.Token != partial.Token {
		t.Fatal("incorrect incomplete guard rebuild")
	}
	must(RemoveGuard(dir))
	absent()
	must(RemoveGuard(dir))
	must(InstallGuard(dir))
	live, err := activationGuardState(dir)
	must(err)
	// The same scope remains authoritative when file storage returns.
	for _, path := range []string{"/run", "/var/lib"} {
		must(unix.Mount("", path, "", unix.MS_REMOUNT, ""))
	}
	must(InstallGuard(dir))
	again, err := activationGuardState(dir)
	must(err)
	if *again != *live {
		t.Fatal("unexpected proof migration")
	}
	if _, err = os.Stat(filepath.Join(dir, "guard.json")); !os.IsNotExist(err) {
		t.Fatal("adopted stale primary")
	}
	_, err = unix.KeyctlInt(unix.KEYCTL_UNLINK, live.source.key, unix.KEY_SPEC_USER_KEYRING, 0, 0)
	must(err)
	absent()
	assertUntouched()
	// Even a root-created record with the correct bytes but wrong permissions
	// must not be used. The live test table dies with its isolated namespace.
	b, _ := json.Marshal(live.record)
	bad, err := unix.AddKey("user", name, b, unix.KEY_SPEC_USER_KEYRING)
	must(err)
	defer unix.KeyctlInt(unix.KEYCTL_UNLINK, bad, unix.KEY_SPEC_USER_KEYRING, 0, 0)
	assertUntouched()
}
