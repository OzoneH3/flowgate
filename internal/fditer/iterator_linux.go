// Package fditer enumerates fresh descriptor tables with a task_file iterator.
// It supplies observations only. The identity layer retains its task topology,
// generation, sharing, identity and descriptor rechecks. No result is cached.
package fditer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const MaxFDs = 131072
const MaxCensusFDs = 4 * MaxFDs
const rowSize = 16

type Row struct {
	Inode uint64
	FD    uint32
}

// Reader owns the program FDs. A close waits for bounded outstanding reads.
type Reader struct {
	mu      sync.RWMutex
	program *os.File
	sharing *os.File
	roster  *os.File
	slots   chan *readBuffer
	success atomic.Uint64
	failure atomic.Uint64
}

func (r *Reader) Stats() (success, failure uint64) { return r.success.Load(), r.failure.Load() }

// Each of the four existing reader slots owns a separate scratch buffer.
// Only bytes from the current kernel stream may be decoded. Returned rows
// always belong to the caller.
type readBuffer [4096 * rowSize]byte

func New(program *os.File) *Reader {
	r := &Reader{program: program, slots: make(chan *readBuffer, 4)}
	for range cap(r.slots) {
		r.slots <- new(readBuffer)
	}
	return r
}
func (r *Reader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.program == nil {
		return nil
	}
	err := r.program.Close()
	r.program = nil
	if r.roster != nil {
		err = errors.Join(err, r.roster.Close())
		r.roster = nil
	}
	if r.sharing != nil {
		err = errors.Join(err, r.sharing.Close())
		r.sharing = nil
	}
	return err
}

func bpf(cmd int, attr unsafe.Pointer, size uintptr) (int, error) {
	fd, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	if e != 0 {
		return -1, e
	}
	return int(fd), nil
}

// MatchingFD identifies one descriptor and its zero-based position in the
// validated stream. Position counts non-socket and unrelated records too.
type MatchingFD struct {
	Index int
	FD    uint32
}

// Match scans one complete, fresh per-task stream. Retain only descriptors
// for the requested socket. Never expose a partial count or match on error.
func (r *Reader) Match(tid, limit int, deadline time.Time, inode uint64) (int, []MatchingFD, error) {
	if inode == 0 {
		return 0, nil, fmt.Errorf("missing socket inode")
	}
	n := 0
	var matches []MatchingFD
	_, err := r.read(tid, false, limit, deadline, func(row Row) {
		if row.Inode == inode {
			matches = append(matches, MatchingFD{Index: n, FD: row.FD})
		}
		n++
	})
	if err != nil {
		return 0, nil, err
	}
	return n, matches, nil
}

// Read returns a complete, validated stream or no rows at all. Callers may
// retry with /proc after any error, without double-counting partially read FDs.
// The explicit TID selects that task's table, including unshared CLONE_FILES.
func (r *Reader) Read(tid, limit int, deadline time.Time) (rows []Row, err error) {
	return r.read(tid, false, limit, deadline, nil)
}

// VisitGroup walks the TGID, including workers with private descriptor tables.
// Linux skips workers that currently share the leader's table. The visitor must discard all
// observations on error. Group rows cannot prove individual ownership.
func (r *Reader) VisitGroup(tgid, limit int, deadline time.Time, visit func(Row)) error {
	if visit == nil {
		return fmt.Errorf("missing group visitor")
	}
	_, err := r.read(tgid, true, limit, deadline, visit)
	return err
}

func (r *Reader) read(id int, group bool, limit int, deadline time.Time, visit func(Row)) (rows []Row, err error) {
	defer func() {
		if err == nil {
			r.success.Add(1)
		} else {
			r.failure.Add(1)
		}
	}()
	maxRows := MaxFDs
	if group {
		maxRows = MaxCensusFDs
	}
	if id <= 0 || limit < 0 || limit > maxRows || deadline.IsZero() {
		return nil, fmt.Errorf("invalid iterator bounds")
	}
	err = r.iterate(id, group, false, deadline, func(f io.Reader, buf *readBuffer) error {
		var e error
		rows, e = buf.decode(f, limit, deadline, time.Now, group, visit)
		return e
	})
	return rows, err
}

// SharesLeader uses a TID selector in the caller's PID namespace. It returns
// no task identifiers or kernel addresses, only an instantaneous comparison.
// A fresh comparison is required at every topology recheck.
func (r *Reader) SharesLeader(tid int, deadline time.Time) (bool, error) {
	if tid <= 0 || deadline.IsZero() {
		return false, fmt.Errorf("invalid task iterator bounds")
	}
	var same bool
	err := r.iterate(tid, false, true, deadline, func(f io.Reader, _ *readBuffer) error {
		var e error
		same, e = decodeSharing(f)
		return e
	})
	if err != nil {
		return false, err
	}
	if !time.Now().Before(deadline) {
		return false, os.ErrDeadlineExceeded
	}
	return same, nil
}

func decodeSharing(f io.Reader) (bool, error) {
	// Exactly one task, one trailer, then EOF. A disappeared TID yields
	// only the trailer. No table is assumed equal on an empty/error read.
	b, err := io.ReadAll(io.LimitReader(f, 3))
	if err != nil {
		return false, err
	}
	if len(b) != 2 || b[1] != 0 || (b[0] != 1 && b[0] != 2) {
		return false, errors.New("missing or ambiguous task file-table comparison")
	}
	return b[0] == 1, nil
}

func (r *Reader) acquire(deadline time.Time) *readBuffer {
	select {
	case buf := <-r.slots:
		return buf
	default:
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case buf := <-r.slots:
		return buf
	case <-timer.C:
		return nil
	}
}

func (r *Reader) iterate(id int, group, sharing bool, deadline time.Time, consume func(io.Reader, *readBuffer) error) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.program == nil {
		return os.ErrClosed
	}
	program := r.program
	if sharing {
		program = r.sharing
		if id == 0 {
			program = r.roster
		}
		if program == nil {
			return errors.ErrUnsupported
		}
	}
	buf := r.acquire(deadline)
	if buf == nil {
		return os.ErrDeadlineExceeded
	}
	defer func() { r.slots <- buf }()
	if !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	info := &[3]uint32{uint32(id), 0, 0}
	if group {
		info[0], info[1] = 0, uint32(id)
	}
	// iter_info is an address embedded in a syscall ABI integer. Pin it so a
	// stack move cannot invalidate the address while building/calling the syscall.
	var pin runtime.Pinner
	pin.Pin(info)
	defer pin.Unpin()
	attr := struct {
		Program, Target, Attach, Flags uint32
		Info                           uint64
		InfoLen, Pad                   uint32
	}{
		Program: uint32(program.Fd()), Attach: unix.BPF_TRACE_ITER,
		Info: uint64(uintptr(unsafe.Pointer(info))), InfoLen: uint32(unsafe.Sizeof(*info)),
	}
	link, err := bpf(unix.BPF_LINK_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	runtime.KeepAlive(info)
	if err != nil {
		return err
	}
	defer unix.Close(link)
	create := [2]uint32{uint32(link), 0}
	fd, err := bpf(unix.BPF_ITER_CREATE, unsafe.Pointer(&create), unsafe.Sizeof(create))
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "task-file-iterator")
	defer f.Close()
	return consume(f, buf)
}

var ErrBudget = errors.New("descriptor iterator budget exceeded")

func (buf *readBuffer) decode(src io.Reader, limit int, deadline time.Time, now func() time.Time, group bool, visit func(Row)) ([]Row, error) {
	return buf.decodeStream(src, limit, deadline, now, group, visit, nil)
}

func (buf *readBuffer) decodeStream(src io.Reader, limit int, deadline time.Time, now func() time.Time, group bool, visit func(Row), all func(uint32, Row)) ([]Row, error) {
	// One read is at most 4096 records; memory and residence never grow with a
	// hostile task beyond the existing descriptor/deadline budget.
	used := 0
	defer func() { clear(buf[:used]) }()
	var rows []Row
	count := 0
	var lastFD uint32
	ended := false
	var table uint32
	var visited map[uint32]bool
	if group {
		visited = make(map[uint32]bool)
	}
	pending := 0
	empty := 0
	for {
		if !now().Before(deadline) {
			return nil, os.ErrDeadlineExceeded
		}
		n, err := src.Read(buf[pending:])
		n += pending
		used = max(used, n)
		if n == pending && err == nil {
			empty++
			if empty >= 100 {
				return nil, io.ErrNoProgress
			}
		} else {
			empty = 0
		}
		full := n / rowSize * rowSize
		// Size the initial allocation by complete records actually read.
		// A tiny descriptor table need not pay for 1024 possible descriptors.
		if visit == nil && all == nil && rows == nil && full > 0 {
			rows = make([]Row, 0, min(limit, full/rowSize))
		}
		for p := 0; p < full; p += rowSize {
			inode := binary.NativeEndian.Uint64(buf[p:])
			fd := binary.NativeEndian.Uint32(buf[p+8:])
			end := binary.NativeEndian.Uint32(buf[p+12:])
			tag := end >> 2
			status := end & 3
			if ended || status > 1 || (status == 0 && tag == 0) {
				return nil, fmt.Errorf("invalid iterator record")
			}
			if status == 1 {
				if inode != 0 || fd != 0 || tag != 0 {
					return nil, fmt.Errorf("invalid iterator trailer")
				}
				ended = true
				continue
			}
			if count >= limit {
				return nil, ErrBudget
			}
			if tag != table {
				if all != nil && tag < table {
					return nil, fmt.Errorf("non-monotonic global table")
				}
				if table != 0 && (!group || visited[tag]) {
					return nil, fmt.Errorf("iterator table changed unexpectedly")
				}
				table = tag
				if group {
					visited[tag] = true
				}
			} else if count > 0 && fd <= lastFD {
				return nil, fmt.Errorf("iterator descriptor order changed")
			}
			lastFD = fd
			count++
			row := Row{Inode: inode, FD: fd}
			if all != nil {
				all(tag, row)
			} else if visit != nil {
				visit(row)
			} else {
				rows = append(rows, row)
			}
		}
		pending = n - full
		copy(buf[:], buf[full:n])
		if err != nil {
			if err == io.EOF && ended && pending == 0 {
				return rows, nil
			}
			if err == io.EOF {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}
