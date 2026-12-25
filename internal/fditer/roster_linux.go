package fditer

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"time"
)

// Singleton is a live group leader with no observed workers. Born is raw
// start_boottime, not a procfs tick count or an authorization credential.
type Singleton struct {
	Born        uint64
	Descriptors int
}

func (r *Reader) HasRoster() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.roster != nil
}

// Each invocation starts a new iterator. ID zero is reserved for ALL; its
// task IDs are kernel IDs, so callers must establish the initial PID namespace.
func (r *Reader) Roster(limit int, until time.Time) (map[int]Singleton, error) {
	if limit <= 0 || limit > 16384 || until.IsZero() {
		return nil, ErrBudget
	}
	var result map[int]Singleton
	err := r.iterate(0, false, true, until, func(f io.Reader, b *readBuffer) error {
		var e error
		result, e = b.decodeRoster(f, limit, until)
		return e
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (b *readBuffer) decodeRoster(f io.Reader, limit int, until time.Time) (map[int]Singleton, error) {
	return b.inventory(f, limit, until, nil)
}

// On the second pass only groups from the first inventory can survive.
// Mark a matching leader by complementing its nonnegative descriptor count.
// A worker on either side of the leader permanently removes its group.
// This scratch map belongs to Exclude and is discarded on any error.
func (b *readBuffer) inventory(f io.Reader, limit int, until time.Time, prior map[int]Singleton) (map[int]Singleton, error) {
	const width = 24
	groups := prior
	used, pending, count, last := 0, 0, 0, 0
	defer func() { clear(b[:used]) }()
	ended := false
	for {
		if !time.Now().Before(until) {
			return nil, os.ErrDeadlineExceeded
		}
		n, err := f.Read(b[pending:])
		if n == 0 && err == nil {
			return nil, io.ErrNoProgress
		}
		n += pending
		used = max(used, n)
		if groups == nil {
			groups = make(map[int]Singleton, min(limit, n/width))
		}
		pos := 0
		for ; pos+width <= n; pos += width {
			d := b[pos : pos+width]
			u := binary.NativeEndian
			born := u.Uint64(d)
			tid, group := int(u.Uint32(d[8:])), int(u.Uint32(d[12:]))
			threads, state := u.Uint32(d[16:]), u.Uint32(d[20:])
			if ended {
				return nil, fmt.Errorf("task after trailer")
			}
			if tid == 0 && group == 0 && born == 0 && threads == 0 && state == 0 {
				ended = true
				continue
			}
			if tid <= last || group <= 0 || tid > 0x3fffffff || group > 0x3fffffff || state == ^uint32(0) {
				return nil, fmt.Errorf("invalid task inventory")
			}
			last = tid
			count++
			if count > limit {
				return nil, ErrBudget
			}
			// Even a worker preceding a recycled leader disqualifies the
			// entire group. Never rely on nr_threads alone.
			if prior != nil {
				s, ok := groups[group]
				if ok {
					if tid != group || state != 0 || threads != 1 || born == 0 || s.Born != born {
						delete(groups, group)
					} else {
						s.Descriptors = ^s.Descriptors
						groups[group] = s
					}
				}
				continue
			}
			_, seen := groups[group]
			if !seen && tid == group && state == 0 && threads == 1 && born != 0 {
				groups[group] = Singleton{Born: born}
			} else {
				groups[group] = Singleton{}
			}
		}
		pending = copy(b[:], b[pos:n])
		if err != nil {
			if err != io.EOF {
				return nil, err
			}
			if !ended || pending != 0 || count == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			if prior != nil {
				for id, s := range groups {
					if s.Descriptors >= 0 {
						delete(groups, id)
						continue
					}
					s.Descriptors = ^s.Descriptors
					groups[id] = s
				}
			}
			return groups, nil
		}
	}
}

// Exclude returns only singleton groups with no wanted inode in a complete
// traversal, bracketed by independent task observations. A matching row
// disqualifies the whole table. Never publish any map on a stream error.
func (r *Reader) Exclude(inode uint64, tasks, fds int, until time.Time) (map[int]Singleton, error) {
	return r.ExcludeSet([]uint64{inode}, tasks, fds, until)
}

// ExcludeSet requires a positive witness for every requested inode in
// this traversal. A group matching any one must undergo full inspection.
// The input is immutable for this call and no evidence survives a failure.
func (r *Reader) ExcludeSet(inodes []uint64, tasks, fds int, until time.Time) (map[int]Singleton, error) {
	return r.ExcludeSetObserved(inodes, tasks, fds, until, nil)
}

// ExcludeSetObserved has the same negative-only result as ExcludeSet.
// For each matching row, observe receives a kernel TID and an index in
// inodes. A task may have its own descriptor table, so this is not a TGID.
// These are vetoes only. Even a failed stream may have exposed a conflict.
// A callback, or lack of one, never supplies holder or exclusion evidence.
func (r *Reader) ExcludeSetObserved(inodes []uint64, tasks, fds int, until time.Time, observe func(int, int)) (map[int]Singleton, error) {
	if len(inodes) == 0 || len(inodes) > 8 || fds <= 0 || fds > MaxCensusFDs {
		return nil, ErrBudget
	}
	var seen uint16
	for _, inode := range inodes {
		if inode == 0 {
			return nil, ErrBudget
		}
	}
	a, err := r.Roster(tasks, until)
	if err != nil {
		return nil, err
	}
	self := os.Getpid()
	seenSelf := false
	// decodeStream enforces monotonic table tags. Flush each complete
	// table once instead of updating the task inventory on every fd.
	var last int
	var current Singleton
	flush := func() {
		if current.Born != 0 {
			a[last] = current
		}
	}
	matches := make(map[int]bool)
	uncertain := false
	err = r.iterate(0, false, false, until, func(f io.Reader, b *readBuffer) error {
		_, e := b.decodeStream(f, fds, until, time.Now, true, nil, func(t uint32, row Row) {
			id := int(t)
			if id == self {
				seenSelf = true
			}
			if last != id {
				flush()
				last = id
				current = a[id]
			}
			for i, inode := range inodes {
				if row.Inode != inode {
					continue
				}
				if observe != nil {
					observe(id, i)
				}
				seen |= 1 << i
				// A private worker may not even have existed at either
				// bookend. Its file tag alone does not say which leader
				// to disqualify. Discard the entire optimization.
				if current.Born == 0 || len(matches) >= 32 && !matches[id] {
					uncertain = true
				} else {
					matches[id] = true
				}
			}
			current.Descriptors++
		})
		return e
	})
	if err != nil {
		return nil, err
	}
	flush()
	if !seenSelf || uncertain || seen != (1<<len(inodes))-1 {
		return nil, fmt.Errorf("unconfirmed bulk observation")
	}
	err = r.iterate(0, false, true, until, func(f io.Reader, b *readBuffer) error {
		_, e := b.inventory(f, tasks, until, a)
		return e
	})
	if err != nil {
		return nil, err
	}
	for id := range matches {
		if a[id].Born == 0 {
			return nil, fmt.Errorf("matching group changed")
		}
		delete(a, id)
	}
	for id, s := range a {
		if id == self || s.Born == 0 || s.Descriptors > MaxFDs {
			delete(a, id)
		}
	}
	return a, nil
}
