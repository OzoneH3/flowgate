package hostfirewall

// The boot/crash guard has no queue, mark or routing mutations. An ACCEPT here
// never overrides a foreign DROP. New TCP SYN and unestablished UDP fail closed;
// pre-existing connections and narrowly defined DHCP bootstrap are preserved.
import (
	"bytes"
	"encoding/json"
	"errors"
	"flowgate/internal/daemon"
	"flowgate/internal/decisionlog"
	"flowgate/internal/identity"
	"flowgate/internal/policy"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const GuardTable = "flowgate_guard"

// A full runtime tmpfs can still allocate a small inode and its attributes.
// Keep the emergency record on that same private inode so the normal atomic
// replacement, namespace and ownership checks also apply during recovery.
const guardAttribute = "user.flowgate.guard"
const maxGuardBytes = 4096

var errUnsafeGuard = errors.New("unsafe guard ownership metadata")

type guardRecord struct {
	Token  string `json:"token"`
	NetNS  string `json:"netns"`
	Digest string `json:"digest"`
	BootID string `json:"boot_id,omitempty"`
	Handle uint64 `json:"handle,omitempty"`
}

func guardMetadata(dir string) (guardRecord, error) {
	var r guardRecord
	path := filepath.Join(dir, "guard.json")
	st, err := os.Lstat(path)
	if err != nil {
		return r, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return r, errUnsafeGuard
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return r, fmt.Errorf("%w: guard ownership file changed during open", errUnsafeGuard)
	}
	var b []byte
	if opened.Size() == 0 {
		b, err = readGuardAttribute(f)
	} else {
		b, err = io.ReadAll(io.LimitReader(f, maxGuardBytes+1))
	}
	if err != nil {
		return r, err
	}
	return decodeGuardRecord(b)
}

func decodeGuardRecord(b []byte) (guardRecord, error) {
	var r guardRecord
	if len(b) > maxGuardBytes || json.Unmarshal(b, &r) != nil || !validNonce(r.Token) || r.NetNS == "" || r.NetNS != identity.NetNS() {
		return r, fmt.Errorf("invalid guard token/namespace metadata")
	}
	if r.BootID != "" {
		canonical, _ := json.Marshal(r)
		if !bytes.Equal(b, canonical) || (r.Handle == 0) != (r.Digest == "") {
			return r, fmt.Errorf("invalid recovery guard metadata")
		}
	}
	return r, nil
}

func readGuardAttribute(f *os.File) ([]byte, error) {
	var b [maxGuardBytes]byte
	n, err := unix.Fgetxattr(int(f.Fd()), guardAttribute, b[:])
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

func saveGuardAttribute(f *os.File, b []byte, writeErr error) error {
	if !errors.Is(writeErr, syscall.ENOSPC) && !errors.Is(writeErr, syscall.EDQUOT) {
		return writeErr
	}
	// Discard any partial write to the unpublished temporary file. An
	// attribute is never consulted for a nonempty or malformed JSON file.
	if err := f.Truncate(0); err != nil {
		return errors.Join(writeErr, err)
	}
	if err := unix.Fsetxattr(int(f.Fd()), guardAttribute, b, unix.XATTR_CREATE); err != nil {
		// A sandbox can reject the attribute syscall even when the file
		// itself is trusted. Only classify this specific failed operation.
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS) {
			err = fmt.Errorf("%w: %w", errGuardAttributeDenied, err)
		}
		return errors.Join(writeErr, err)
	}
	got, err := readGuardAttribute(f)
	if err != nil || !bytes.Equal(got, b) {
		return errors.Join(writeErr, err, errors.New("guard ownership attribute verification failed"))
	}
	return nil
}

func saveGuard(dir string, r guardRecord) error {
	if !validNonce(r.Token) || r.NetNS == "" || r.NetNS != identity.NetNS() {
		return fmt.Errorf("invalid guard token/namespace metadata")
	}
	b, _ := json.Marshal(r)
	f, err := os.CreateTemp(dir, ".guard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err != nil {
		err = saveGuardAttribute(f, b, err)
	}
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(dir, "guard.json"))
	}
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func guardRules(token string, bootstrap ...policy.BootstrapInterface) string {
	return scopedBootstrap(strings.ReplaceAll(`create table inet flowgate_guard { comment "flowgate:guard:TOKEN"; }
add chain inet flowgate_guard input { type filter hook input priority 9; policy accept; }
add chain inet flowgate_guard output { type filter hook output priority 9; policy accept; }
add rule inet flowgate_guard input meta nfproto ipv4 udp sport 67 udp dport 68 accept
add rule inet flowgate_guard input ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
add rule inet flowgate_guard output meta nfproto ipv4 udp sport 68 udp dport 67 accept
add rule inet flowgate_guard output ip6 daddr { fe80::/10, ff02::1:2 } udp sport 546 udp dport 547 accept
add rule inet flowgate_guard input meta l4proto tcp tcp flags & (syn | ack) == syn drop
add rule inet flowgate_guard output meta l4proto tcp tcp flags & (syn | ack) == syn drop
add rule inet flowgate_guard input ct state established,related accept
add rule inet flowgate_guard output ct state established,related accept
add rule inet flowgate_guard input meta l4proto { tcp, udp } drop
add rule inet flowgate_guard output meta l4proto { tcp, udp } drop
`, "TOKEN", token), GuardTable, bootstrap)
}

// A live table selects exactly one proof source. Never try another
// source after a missing, invalid or changed proof.
type guardSource struct {
	dir string
	key int
}

func (src guardSource) read() (guardRecord, error) {
	if src.key != 0 {
		return readGuardKey(src.key)
	}
	return guardMetadata(src.dir)
}

func (src guardSource) finish(dir string, initial, final guardRecord) error {
	if src.key != 0 {
		if err := verifyGuardKey(dir, src.key, initial); err != nil {
			return err
		}
		if err := updateGuardKey(src.key, final); err != nil {
			return err
		}
		return verifyGuardKey(dir, src.key, final)
	}
	if err := saveGuard(src.dir, final); err != nil {
		return err
	}
	proof, err := guardMetadata(src.dir)
	if err != nil {
		return err
	}
	if proof != final {
		return fmt.Errorf("guard ownership publication changed")
	}
	return nil
}

// The initial private record proves ownership but has no structural digest
// until the creating batch and second metadata write have both completed.
type guardInspection struct {
	source guardSource
	record guardRecord
	handle uint64
	digest string
}

func inspectGuard(dir string) (*guardInspection, error) {
	present, err := phaseTablePresent(GuardTable)
	if err != nil || !present {
		return nil, err
	}
	b, err := nft("-j", "list", "table", "inet", GuardTable)
	if err != nil {
		return nil, err
	}
	var listing struct {
		Objects []struct {
			Table *struct {
				Family, Name, Comment string
				Handle                uint64
			} `json:"table"`
		} `json:"nftables"`
	}
	if err = json.Unmarshal(b, &listing); err != nil {
		return nil, err
	}
	for _, object := range listing.Objects {
		t := object.Table
		if t == nil || t.Family != "inet" || t.Name != GuardTable {
			continue
		}
		// The comment only selects a store. It never proves ownership.
		source, prefix := guardSource{dir: dir}, "flowgate:guard:"
		switch {
		case strings.HasPrefix(t.Comment, kernelGuardPrefix):
			prefix = kernelGuardPrefix
			name, e := guardKeyName(dir)
			if e != nil {
				return nil, e
			}
			source.key, err = findGuardKey(name)
		case strings.HasPrefix(t.Comment, recoveryPrefix):
			prefix = recoveryPrefix
			source.dir, err = recoveryDirectory(dir, false)
		}
		if err != nil {
			return nil, fmt.Errorf("unrecorded guard; refusing: %w", err)
		}
		r, err := source.read()
		if err != nil {
			return nil, fmt.Errorf("unrecorded guard; refusing: %w", err)
		}
		if t.Comment != prefix+r.Token {
			continue
		}
		if prefix == recoveryPrefix || prefix == kernelGuardPrefix {
			if r.BootID == "" || r.BootID != identity.BootID() || t.Handle == 0 || (r.Handle != 0 && r.Handle != t.Handle) {
				return nil, fmt.Errorf("guard recovery boot or generation mismatch")
			}
		} else if r.BootID != "" || r.Handle != 0 {
			return nil, fmt.Errorf("guard ownership store mismatch")
		}
		digest, err := digestTableJSON(b)
		if err != nil {
			return nil, err
		}
		if r.Digest != "" && digest != r.Digest {
			return nil, fmt.Errorf("recorded guard structure changed; refusing automatic removal")
		}
		return &guardInspection{source: source, record: r, handle: t.Handle, digest: digest}, nil
	}
	return nil, fmt.Errorf("guard name occupied without exact FlowGate ownership; not modified")
}

func guardOwned(dir string) (bool, error) {
	current, err := inspectGuard(dir)
	return current != nil, err
}

func activationGuardState(dir string) (*guardInspection, error) {
	g, err := inspectGuard(dir)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, fmt.Errorf("activation guard disappeared")
	}
	if g.record.Digest == "" || g.handle == 0 {
		return nil, fmt.Errorf("incomplete activation guard")
	}
	return g, nil
}

// A store is chosen exactly once, before the create batch. With a live
// guard, only the matching source can complete or release its publication.
func publishGuardOwner(dir string, r *guardRecord, secondary bool, primaryErr error) (guardSource, error) {
	if primaryErr == nil {
		primaryErr = saveGuard(dir, *r)
	}
	if primaryErr == nil {
		return guardSource{dir: dir}, nil
	}
	if !secondary || !guardStorageFailure(primaryErr) {
		return guardSource{}, primaryErr
	}
	r.BootID = identity.BootID()
	source, err := recoveryDirectory(dir, true)
	if err != nil && !guardStorageFailure(err) {
		return guardSource{}, errors.Join(primaryErr, err)
	}
	if err == nil {
		// Preserve parked evidence that is no longer readable or valid.
		if prior, readErr := guardMetadata(source); readErr == nil && prior.BootID == "" {
			err = fmt.Errorf("misplaced guard metadata")
		} else if readErr != nil && !errors.Is(readErr, syscall.ENOENT) {
			if errors.Is(readErr, errUnsafeGuard) || errors.Is(readErr, syscall.ELOOP) {
				return guardSource{}, errors.Join(primaryErr, readErr)
			}
			err = readErr
		}
	}
	if err == nil {
		err = saveGuard(source, *r)
		if err != nil && !guardStorageFailure(err) {
			return guardSource{}, errors.Join(primaryErr, err)
		}
	}
	if err == nil {
		log.Printf("runtime guard storage unavailable (%v); using boot-bound recovery record", primaryErr)
		return guardSource{dir: source}, nil
	}
	id, keyErr := publishGuardKey(dir, *r)
	if keyErr != nil {
		return guardSource{}, fmt.Errorf("guard ownership unavailable; traffic may be unfiltered: %w", errors.Join(primaryErr, err, fmt.Errorf("root guard keyring: %w", keyErr)))
	}
	log.Printf("guard storage unavailable (%v, %v); using kernel ownership", primaryErr, err)
	return guardSource{dir: dir, key: id}, nil
}

func InstallGuard(dir string, bootstrap ...policy.BootstrapInterface) error {
	mkdirErr := os.MkdirAll(dir, 0700)
	if mkdirErr != nil {
		if !guardStorageFailure(mkdirErr) || filepath.Clean(dir) != installedRuntime {
			return mkdirErr
		}
		if _, err := os.Lstat(dir); !errors.Is(err, syscall.ENOENT) {
			return mkdirErr
		}
		if err := daemon.SecureDirectory(filepath.Dir(dir)); err != nil {
			return err
		}
	} else if err := daemon.SecureDirectory(dir); err != nil {
		return err
	}
	return cleanupTransaction(dir, true, func(secondary bool) error {
		var source guardSource
		current, err := inspectGuard(dir)
		if err != nil {
			return err
		}
		var r guardRecord
		var replace string
		if current == nil {
			r = guardRecord{Token: decisionlog.NewRecordID(), NetNS: identity.NetNS()}
			source, err = publishGuardOwner(dir, &r, secondary, mkdirErr)
			if err != nil {
				return err
			}
		} else {
			r = current.record
			source = current.source
			if r.BootID != "" && !secondary {
				return fmt.Errorf("guard recovery lock unavailable")
			}
			if r.Digest != "" {
				if source.key != 0 {
					log.Print("existing emergency guard verified with kernel ownership")
				}
				return nil
			}
			// Interrupted publication. Never adopt the live contents as a
			// baseline. Replace only this exact owned handle atomically and
			// grant no new exceptions while the prior scopes are unknown.
			if current.handle == 0 {
				return fmt.Errorf("cannot verify incomplete guard handle")
			}
			replace = fmt.Sprintf("delete table inet handle %d\n", current.handle)
			bootstrap = nil
		}
		token := r.Token
		if source.key != 0 {
			token = "kernel:" + token
		} else if r.BootID != "" {
			token = "recovery:" + token
		}
		if err = batch(replace + guardRules(token, bootstrap...)); err != nil {
			return err
		}
		installed, err := inspectGuard(dir)
		if err != nil {
			return err
		}
		if installed == nil || installed.source != source || installed.record != r || current != nil && installed.handle == current.handle {
			return fmt.Errorf("cannot verify newly installed guard")
		}
		r.Digest = installed.digest
		if r.BootID != "" {
			r.Handle = installed.handle
		}
		if err = source.finish(dir, installed.record, r); err != nil {
			return err
		}
		if source.key != 0 {
			log.Print("emergency guard verified with kernel ownership; restore storage for normal protection")
		}
		return nil
	})
}

// The proof may only be retired after the exact table was deleted. An
// interruption here leaves a bounded, replaceable slot with no live table.
func (g *guardInspection) remove() error {
	if err := batch(fmt.Sprintf("delete table inet handle %d\n", g.handle)); err != nil {
		return err
	}
	if g.source.key != 0 {
		if _, err := unix.KeyctlInt(unix.KEYCTL_UNLINK, g.source.key, unix.KEY_SPEC_USER_KEYRING, 0, 0); err != nil {
			// The table delete committed. Failing here would abort a
			// healthy handover and skip Stop's absence check. A leftover
			// slot is treated like interruption after delete.
			log.Printf("guard key retirement failed after table deletion: %v", err)
		}
	}
	return nil
}

// RemoveGuard completes Stop or explicit recovery. Handover uses its own
// locked path with a verified active table. A missing or stopped instance
// record alone cannot prove cleanup of the main interception table.
func RemoveGuard(dir string) error {
	check := func() error {
		present, err := phaseTablePresent(Table)
		if err != nil {
			return err
		}
		if present {
			return fmt.Errorf("interception table still present, refusing to release guard")
		}
		return nil
	}
	if _, err := os.Lstat(dir); errors.Is(err, syscall.ENOENT) {
		if filepath.Clean(dir) != installedRuntime || privateGuardDir(guardData) != nil {
			if err := check(); err != nil {
				return err
			}
			if yes, err := guardOwned(dir); err != nil {
				return err
			} else if yes {
				return fmt.Errorf("guard exists without its private state")
			}
			return nil
		}
		if err := daemon.SecureDirectory(filepath.Dir(dir)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if err = daemon.SecureDirectory(dir); err != nil {
		return err
	}
	return cleanupTransaction(dir, true, func(secondary bool) error {
		if err := check(); err != nil {
			return err
		}
		g, err := inspectGuard(dir)
		if err != nil || g == nil {
			return err
		}
		if g.record.BootID != "" && !secondary {
			return fmt.Errorf("guard recovery lock unavailable")
		}
		if g.handle == 0 {
			return fmt.Errorf("cannot verify guard handle")
		}
		if err = g.remove(); err != nil {
			return err
		}
		if yes, err := phaseTablePresent(GuardTable); err != nil {
			return err
		} else if yes {
			return fmt.Errorf("guard cleanup unconfirmed")
		}
		return nil
	})
}

// RecoverContinuous never removes a live daemon's interception. It protects new
// admissions before reclaiming a stale exact-token record for the same netns.
func RecoverContinuous(dir string) error {
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	r, err := Read(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.State == "stopped" {
		return nil
	}
	if !r.Embedded {
		return fmt.Errorf("standalone owned session requires explicit scoped recovery")
	}
	if r.Start != "" && startID(r.PID) == r.Start {
		return fmt.Errorf("continuous consumer still alive; refusing competing owner")
	}
	if err = InstallGuard(dir, r.Bootstrap...); err != nil {
		return err
	}
	return Recover(dir, r.Token)
}
