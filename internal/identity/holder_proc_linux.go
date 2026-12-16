package identity

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"
)

func openHolderFile(path string, flags int) (int, error) {
	for {
		fd, err := unix.Open(path, flags|unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// Walk one fresh /proc directory in bounded chunks. Read names without
// statting entries and keep the directory open for relative descriptor reads.
// An early stop is a caller budget decision. Errors always reach the census.
func walkHolderDir(base string, visit func(int, string) (bool, error)) error {
	fd, err := openHolderFile(base, unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var buf [4096]byte
	var small [32]string
	names := small[:0]
	for {
		n, err := unix.ReadDirent(fd, buf[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return err
		}
		_, _, names = unix.ParseDirent(buf[:n], -1, names[:0])
		for _, name := range names {
			more, err := visit(fd, name)
			if err != nil || !more {
				return err
			}
		}
	}
}

// A kernel socket link is "socket:[<decimal inode>]" (at most 29 bytes
// even for a 64-bit inode). A longer link cannot identify a socket. Never
// compare a truncated link or allocate an unbounded pathname for a non-socket.
func holderSocketLink(dir int, name string) (string, error) {
	var buf [64]byte
	for {
		n, err := unix.Readlinkat(dir, name, buf[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "", err
		}
		if n == len(buf) || !bytes.HasPrefix(buf[:n], []byte("socket:[")) {
			return "", nil
		}
		return string(buf[:n]), nil
	}
}

// readFDTable visits every listed descriptor, including one that closed while
// listing (target ""), so the caller's descriptor budget and deadline count
// every attempt; a vanished entry never matches a wanted socket.
func readFDTable(base string, readlink func(int, string) (string, error), visit func(path, target string) bool) error {
	return walkHolderDir(base, func(dir int, name string) (bool, error) {
		target, err := readlink(dir, name)
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
		if target == "" || err != nil {
			return visit("", ""), nil
		}
		return visit(base+"/"+name, target), nil
	})
}

// readHolderStat samples the live task every time. /proc stat reports
// size zero. Read directly into a bounded buffer to avoid an extra fstat,
// per-task file wrapper and full stat field slice for each generation check.
func readHolderStat(tgid, tid int) (string, bool, error) {
	path := "/proc/" + strconv.Itoa(tgid) + "/task/" + strconv.Itoa(tid) + "/stat"
	fd, err := openHolderFile(path, 0)
	if err != nil {
		return "", false, err
	}
	defer unix.Close(fd)
	var buf [4096]byte
	for used := 0; used < len(buf); {
		n, err := unix.Read(fd, buf[used:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return "", false, err
		}
		if n == 0 {
			return parseHolderStat(buf[:used])
		}
		used += n
	}
	return "", false, errors.New("oversized task stat")
}

func parseHolderStat(b []byte) (string, bool, error) {
	// comm can contain spaces, closing parentheses and newlines.
	i := bytes.LastIndex(b, []byte(") "))
	if i < 0 {
		return "", false, errors.New("task stat unavailable")
	}
	// Linux writes the remaining fields as space-separated ASCII. Walk just
	// through starttime without retaining the stat buffer or allocating a slice
	// for every field. The returned generation owns its bytes.
	tail := b[i+2:]
	if len(tail) < 2 || tail[1] != ' ' {
		return "", false, errors.New("invalid task state")
	}
	zombie := tail[0] == 'Z'
	for field := 3; field < 22; field++ {
		pos := bytes.IndexByte(tail, ' ')
		if pos <= 0 {
			return "", false, errors.New("short task stat")
		}
		tail = tail[pos+1:]
	}
	field, _, complete := bytes.Cut(tail, []byte(" "))
	if !complete {
		return "", false, errors.New("incomplete task start")
	}
	start := string(field)
	if _, err := strconv.ParseUint(start, 10, 64); err != nil {
		return "", false, errors.New("invalid task start")
	}
	return start, zombie, nil
}

// Keep the lexicographic scan order of os.ReadDir. A group listing needs
// only numeric directory names and never consumes metadata for other entries.
func holderGroups(dir string) ([]int, error) {
	var names []string
	err := walkHolderDir(dir, func(_ int, name string) (bool, error) {
		if len(name) > 0 && name[0] >= '0' && name[0] <= '9' {
			names = append(names, name)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	out := make([]int, 0, len(names))
	for _, name := range names {
		if n, err := strconv.Atoi(name); err == nil {
			out = append(out, n)
		}
	}
	return out, nil
}
