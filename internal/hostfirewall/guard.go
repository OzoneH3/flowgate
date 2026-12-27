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

type guardRecord struct {
	Token  string `json:"token"`
	NetNS  string `json:"netns"`
	Digest string `json:"digest"`
}

func guardMetadata(dir string) (guardRecord, error) {
	var r guardRecord
	path := filepath.Join(dir, "guard.json")
	st, err := os.Lstat(path)
	if err != nil {
		return r, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return r, fmt.Errorf("unsafe guard ownership metadata")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return r, fmt.Errorf("guard ownership file changed during open")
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
	if len(b) > maxGuardBytes || json.Unmarshal(b, &r) != nil || !validNonce(r.Token) || r.NetNS == "" || r.NetNS != identity.NetNS() {
		return r, fmt.Errorf("invalid guard token/namespace metadata")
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

// The initial private record proves ownership but has no structural digest
// until the creating batch and second metadata write have both completed.
type guardInspection struct {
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
	r, err := guardMetadata(dir)
	if err != nil {
		return nil, fmt.Errorf("unrecorded guard; refusing: %w", err)
	}
	for _, object := range listing.Objects {
		t := object.Table
		if t == nil || t.Family != "inet" || t.Name != GuardTable || t.Comment != "flowgate:guard:"+r.Token {
			continue
		}
		digest, err := digestTableJSON(b)
		if err != nil {
			return nil, err
		}
		if r.Digest != "" && digest != r.Digest {
			return nil, fmt.Errorf("recorded guard structure changed; refusing automatic removal")
		}
		return &guardInspection{record: r, handle: t.Handle, digest: digest}, nil
	}
	return nil, fmt.Errorf("guard name occupied without exact FlowGate ownership; not modified")
}

func guardOwned(dir string) (bool, error) {
	current, err := inspectGuard(dir)
	return current != nil, err
}

func InstallGuard(dir string, bootstrap ...policy.BootstrapInterface) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := daemon.SecureDirectory(dir); err != nil {
		return err
	}
	return evaluationLock(dir, func() error {
		current, err := inspectGuard(dir)
		if err != nil {
			return err
		}
		var r guardRecord
		var replace string
		if current == nil {
			r = guardRecord{Token: decisionlog.NewRecordID(), NetNS: identity.NetNS()}
			if err = saveGuard(dir, r); err != nil {
				return err
			}
		} else {
			r = current.record
			if r.Digest != "" {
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
		if err = batch(replace + guardRules(r.Token, bootstrap...)); err != nil {
			return err
		}
		installed, err := inspectGuard(dir)
		if err != nil {
			return err
		}
		if installed == nil || installed.record != r || current != nil && installed.handle == current.handle {
			return fmt.Errorf("cannot verify newly installed guard")
		}
		r.Digest = installed.digest
		return saveGuard(dir, r)
	})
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
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		if err := check(); err != nil {
			return err
		}
		yes, er := guardOwned(dir)
		if er != nil {
			return er
		}
		if yes {
			return fmt.Errorf("guard exists without its private state")
		}
		return nil
	} else if err != nil {
		return err
	}
	return evaluationLock(dir, func() error {
		if err := check(); err != nil {
			return err
		}
		yes, err := guardOwned(dir)
		if err != nil || !yes {
			return err
		}
		_, err = nft("delete", "table", "inet", GuardTable)
		return err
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
