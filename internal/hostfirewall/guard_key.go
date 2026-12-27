package hostfirewall

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flowgate/internal/identity"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"runtime"
)

const kernelGuardPrefix = "flowgate:guard:kernel:"

// Only the owning UID has view, read, write, search and link rights. In
// particular, possession of a service's session keyring grants no rights.
const guardKeyPermissions = 0x001f0000

// The user keyring is shared across services, including private systemd
// sessions. Scope its single replaceable record to this boot and netns.
func guardKeyName(dir string) (string, error) {
	boot, ns := identity.BootID(), identity.NetNS()
	if filepath.Clean(dir) != installedRuntime || os.Geteuid() != 0 || os.Getuid() != 0 || os.Getegid() != 0 || boot == "" || ns == "" {
		return "", fmt.Errorf("kernel guard requires installed scope and root boot identity")
	}
	return "flowgate.guard.v1:" + boot + ":" + ns, nil
}

// SEARCH can also find a key in a nested ring. Require a direct link to
// this key serial and independently check type, owner, mode and payload.
func findGuardKey(name string) (int, error) {
	id, err := unix.KeyctlSearch(unix.KEY_SPEC_USER_KEYRING, "user", name, 0)
	if err != nil {
		return 0, err
	}
	desc, err := unix.KeyctlString(unix.KEYCTL_DESCRIBE, id)
	if err != nil || desc != fmt.Sprintf("user;0;0;%08x;%s", guardKeyPermissions, name) {
		return 0, fmt.Errorf("unsafe kernel guard ownership")
	}
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, unix.KEY_SPEC_USER_KEYRING, nil, 0)
	if err != nil || n < 4 || n > 4<<20 {
		return 0, fmt.Errorf("cannot verify guard keyring size")
	}
	ids := make([]byte, n+64)
	n, err = unix.KeyctlBuffer(unix.KEYCTL_READ, unix.KEY_SPEC_USER_KEYRING, ids, 0)
	if err != nil || n < 4 || n > len(ids) || n%4 != 0 {
		return 0, fmt.Errorf("cannot verify guard keyring membership")
	}
	for i := 0; i < n; i += 4 {
		if int(binary.NativeEndian.Uint32(ids[i:])) == id {
			return id, nil
		}
	}
	return 0, fmt.Errorf("guard key missing direct root link")
}

func readGuardKey(id int) (guardRecord, error) {
	var b [maxGuardBytes + 1]byte
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, b[:], 0)
	if err != nil {
		return guardRecord{}, err
	}
	if n <= 0 || n > maxGuardBytes {
		return guardRecord{}, fmt.Errorf("invalid kernel guard record size")
	}
	r, err := decodeGuardRecord(b[:n])
	if err != nil || r.BootID == "" || r.BootID != identity.BootID() {
		return guardRecord{}, fmt.Errorf("invalid kernel guard ownership record")
	}
	return r, nil
}

// Establish private rights before linking. Never alter the service session
// or the root keyring's own permissions. The temporary link is thread-local.
func createGuardKey(name string, b []byte) (int, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	id, err := unix.AddKey("user", name, b, unix.KEY_SPEC_THREAD_KEYRING)
	if err != nil {
		return 0, err
	}
	defer unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_THREAD_KEYRING, 0, 0)
	if err = unix.KeyctlSetperm(id, guardKeyPermissions); err != nil {
		return 0, err
	}
	if _, err = unix.KeyctlInt(unix.KEYCTL_LINK, id, unix.KEY_SPEC_USER_KEYRING, 0, 0); err != nil {
		return 0, err
	}
	return id, nil
}

func updateGuardKey(id int, r guardRecord) error {
	b, _ := json.Marshal(r)
	_, err := unix.KeyctlBuffer(unix.KEYCTL_UPDATE, id, b, 0)
	return err
}

// Only called with the publication locks held and the table absent. An
// interrupted attempt can leave a private record behind. Reuse that slot
// only after checking its identity, with a different nonce on every attempt.
func publishGuardKey(dir string, r guardRecord) (int, error) {
	name, err := guardKeyName(dir)
	if err != nil {
		return 0, err
	}
	if !validNonce(r.Token) || r.NetNS != identity.NetNS() || r.BootID != identity.BootID() || r.Handle != 0 || r.Digest != "" {
		return 0, fmt.Errorf("invalid initial kernel guard record")
	}
	id, err := findGuardKey(name)
	created := false
	switch {
	case errors.Is(err, unix.ENOKEY):
		b, _ := json.Marshal(r)
		id, err = createGuardKey(name, b)
		created = err == nil
	case err == nil:
		if _, err = readGuardKey(id); err == nil {
			err = updateGuardKey(id, r)
		}
	}
	if err != nil {
		return 0, err
	}
	if err = verifyGuardKey(dir, id, r); err != nil {
		// No table has been published. Only withdraw our own newly
		// linked serial, never a pre-existing or replacement record.
		if created {
			_, unlinkErr := unix.KeyctlInt(unix.KEYCTL_UNLINK, id, unix.KEY_SPEC_USER_KEYRING, 0, 0)
			err = errors.Join(err, unlinkErr)
		}
		return 0, err
	}
	return id, nil
}

func verifyGuardKey(dir string, id int, want guardRecord) error {
	name, err := guardKeyName(dir)
	if err != nil {
		return err
	}
	got, err := findGuardKey(name)
	if err != nil {
		return err
	}
	if id != got {
		return fmt.Errorf("kernel guard key changed")
	}
	r, err := readGuardKey(id)
	if err != nil {
		return err
	}
	if r != want {
		return fmt.Errorf("kernel guard record changed")
	}
	return nil
}
