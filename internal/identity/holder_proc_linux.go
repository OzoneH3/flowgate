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
		// Cap the name batch at the inline capacity. Parse every remaining
		// entry in this read before fetching another chunk.
		for chunk := buf[:n]; len(chunk) > 0; {
			consumed, _, batch := unix.ParseDirent(chunk, cap(names), names[:0])
			if consumed == 0 {
				return errors.New("incomplete directory record")
			}
			for _, name := range batch {
				more, err := visit(fd, name)
				if err != nil || !more {
					return err
				}
			}
			chunk = chunk[consumed:]
		}
	}
}

// A kernel socket link is "socket:[<decimal inode>]" (at most 29 bytes
// even for a 64-bit inode). A longer link cannot identify a socket. Never
// compare a truncated link or allocate an unbounded pathname for a non-socket.
func holderSocketLink(dir int, name string) (string, error) {
	return wantedSocketLink(dir, name, nil)
}

// Still read and charge every descriptor. A nonmatching socket takes the
// same empty visit as a nonsocket, without constructing its target and path.
func wantedSocketLink(dir int, name string, wanted map[string]bool) (string, error) {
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
		if wanted != nil && !wanted[string(buf[:n])] && !wanted[""] {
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
	fd, err := openHolderStat(tgid, tid)
	if err != nil {
		return "", false, err
	}
	defer unix.Close(fd)
	return sampleHolderStat(fd)
}

func openHolderStat(tgid, tid int) (int, error) {
	return openHolderFile("/proc/"+strconv.Itoa(tgid)+"/task/"+strconv.Itoa(tid)+"/stat", 0)
}

func sampleHolderStat(fd int) (string, bool, error) {
	var buf [4096]byte
	for used := 0; used < len(buf); {
		n, err := unix.Pread(fd, buf[used:], int64(used))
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
	// Scan backwards to the delimiter. A command may itself contain ") ".
	i := bytes.LastIndexByte(b, ')')
	for i >= 0 && (i+1 == len(b) || b[i+1] != ' ') {
		i = bytes.LastIndexByte(b[:i], ')')
	}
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
	// Most fields here are one or two digits. Walk the short spans in
	// place and continue to reject empty or missing fields.
	pos := 0
	for field := 3; field < 22; field++ {
		begin := pos
		for pos < len(tail) && tail[pos] != ' ' {
			pos++
		}
		if pos == begin || pos == len(tail) {
			return "", false, errors.New("short task stat")
		}
		pos++
	}
	tail = tail[pos:]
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

// bindLeader changes only the caller's copy of holderProc, for the duration
// of one group scan or one topology check. A proc stat file is a seq_file:
// a read from offset zero regenerates the record, including the live state.
// Keep all generation checks and task listings. The independent recheck will
// open the path again. The caller must close the returned FD before returning.
func (p *holderProc) bindLeader(tgid int) (int, error) {
	if p.openLeader == nil {
		return -1, nil
	}
	fd, err := p.openLeader(tgid)
	if err != nil || fd < 0 {
		return -1, err
	}
	read := p.stat
	p.stat = func(gid, tid int) (string, bool, error) {
		if gid != tgid || tid != tgid {
			return read(gid, tid)
		}
		start, zombie, err := sampleHolderStat(fd)
		if !holderGone(err) {
			return start, zombie, err
		}
		// A pinned proc file can disappear while the same numeric PID
		// already names another process. Only report an exit if the path
		// is gone too. Never accept a replacement, even in the same tick.
		_, _, current := read(gid, tid)
		if current == nil {
			return "", false, errors.New("group leader replaced")
		}
		return "", false, current
	}
	return fd, nil
}

var errHolderGroupLimit = errors.New("holder group limit")

// Keep the lexicographic scan order of os.ReadDir. A group listing needs
// only numeric directory names and never consumes metadata for other entries.
func holderGroups(dir string) ([]int, error) {
	var first [128]string
	names := first[:0]
	err := walkHolderDir(dir, func(_ int, name string) (bool, error) {
		if len(name) > 0 && name[0] >= '0' && name[0] <= '9' {
			// Bound even the temporary list. Never return a truncated
			// list as a successful observation.
			if len(names) >= defaultHolderLimits.Groups {
				return false, errHolderGroupLimit
			}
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
