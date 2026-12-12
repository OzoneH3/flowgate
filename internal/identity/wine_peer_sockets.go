package identity

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"flowgate/internal/fditer"
)

// Large Wine brokers can hold thousands of ordinary files for a handful of
// UNIX sockets. Use the already-probed task_file reader to skip non-sockets.
// The iterator never supplies a positive peer: re-read each socket link and
// still require the bidirectional UNIX_DIAG peer and the observer image.
// Both sides of an observer request get independent, uncached observations.
func winePeerSockets(pid int, strict bool) (map[uint32]bool, error) {
	if reader := holderIterator.Load(); reader != nil {
		if sockets, ok := peerSocketCandidates(pid, reader.Read); ok {
			return sockets, nil
		}
	}
	return readSocketFDs(pid, strict)
}

func peerSocketCandidates(pid int, read func(int, int, time.Time) ([]fditer.Row, error)) (map[uint32]bool, bool) {
	base := fmt.Sprintf("/proc/%d", pid)
	dir := base + "/fd"
	// Linux exposes the current descriptor count in the directory size on
	// supported kernels. Small tables and unknown counts use the plain walk.
	info, err := os.Stat(dir)
	if err != nil || info.Size() < 256 || info.Size() > fditer.MaxFDs {
		return nil, false
	}
	before, err := readWineScope(pid, true)
	if err != nil || before.Start == "" {
		return nil, false
	}
	fd, err := os.Open(dir)
	if err != nil {
		return nil, false
	}
	defer fd.Close()
	rows, err := read(pid, fditer.MaxFDs, time.Now().Add(100*time.Millisecond))
	if err != nil || int64(len(rows)) != info.Size() {
		return nil, false
	}
	out := make(map[uint32]bool)
	for _, row := range rows {
		if row.Inode == 0 {
			continue
		}
		target, err := os.Readlink(dir + "/" + strconv.FormatUint(uint64(row.FD), 10))
		if err != nil || target != "socket:["+strconv.FormatUint(row.Inode, 10)+"]" || row.Inode > 1<<32-1 {
			return nil, false
		}
		out[uint32(row.Inode)] = true
	}
	after, err := fd.Stat()
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() {
		return nil, false
	}
	end, err := readWineScope(pid, true)
	if err != nil || before != end {
		return nil, false
	}
	return out, true
}
