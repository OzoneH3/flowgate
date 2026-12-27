package hostfirewall

import (
	"errors"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	installedRuntime = "/run/flowgate-enforcement"
	guardData        = "/var/lib/flowgate"
	recoveryPrefix   = "flowgate:guard:recovery:"
)

var errGuardAttributeDenied = errors.New("guard ownership attribute rejected")

// Only capacity and read-only failures before the first kernel batch permit
// publication elsewhere. Never interpret a lock, trust or nft error this way.
func guardStorageFailure(err error) bool {
	// saveGuardAttribute retains the initial write error alongside its own.
	if group, ok := err.(interface{ Unwrap() []error }); ok {
		causes := group.Unwrap()
		if len(causes) != 2 || !(errors.Is(causes[1], syscall.EOPNOTSUPP) || errors.Is(causes[1], errGuardAttributeDenied) || guardStorageFailure(causes[1])) {
			return false
		}
		err = causes[0]
	}
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.EROFS)
}

func privateGuardDir(path string) error {
	if err := daemon.SecureDirectory(path); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return fmt.Errorf("unsafe private guard directory %s", path)
	}
	return nil
}

// Keep generations in separate namespaces. The boot ID in the record prevents
// accepting stale proof when a namespace number is reused across boots.
func recoveryDirectory(dir string, create bool) (string, error) {
	ns := identity.NetNS()
	if filepath.Clean(dir) != installedRuntime || ns == "" || identity.BootID() == "" {
		return "", fmt.Errorf("guard recovery requires installed scope and boot identity")
	}
	if err := privateGuardDir(guardData); err != nil {
		return "", err
	}
	parent := guardData
	for _, part := range []string{"guard-recovery", fmt.Sprintf("%x", ns)} {
		child := filepath.Join(parent, part)
		if create {
			if err := os.Mkdir(child, 0700); err != nil && !os.IsExist(err) {
				return "", err
			}
			d, err := os.Open(parent)
			if err != nil {
				return "", err
			}
			err = d.Sync()
			d.Close()
			if err != nil {
				return "", err
			}
		}
		if err := privateGuardDir(child); err != nil {
			return "", err
		}
		parent = child
	}
	return parent, nil
}

func flockUntil(fd int, deadline time.Time) error {
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
			return fmt.Errorf("evaluation cleanup lock: %w", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// All installed operations (including handover) take the same locks in the
// same order. Flocking the private data directory needs no free inode. Without
// this lock only the original runtime protocol is available.
func cleanupTransaction(dir string, guardOnly bool, fn func(secondary bool) error) error {
	deadline := time.Now().Add(20 * time.Second)
	if guardOnly {
		deadline = time.Now().Add(6 * time.Second)
	}
	secondary := false
	if filepath.Clean(dir) == installedRuntime && privateGuardDir(guardData) == nil {
		fd, err := unix.Open(guardData, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err = flockUntil(fd, deadline); err != nil {
			return err
		}
		secondary = true
	}
	path := filepath.Join(dir, "cleanup.lock")
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil && guardOnly && secondary && (guardStorageFailure(err) || errors.Is(err, unix.ENOENT)) {
		// Still lock an existing file on a read-only mount. ENOENT alone
		// proves no runtime owner can hold the named lock.
		if _, stErr := os.Lstat(path); errors.Is(stErr, unix.ENOENT) {
			return fn(true)
		} else if stErr != nil {
			return stErr
		}
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return fmt.Errorf("unsafe evaluation cleanup lock")
	}
	if err = flockUntil(fd, deadline); err != nil {
		return err
	}
	return fn(secondary)
}
