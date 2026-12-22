package identity

import (
	"errors"
	"sync/atomic"
)

var candidateDuplicates, candidateConflicts atomic.Uint64

// socketBinding compares independent observations without hashing formatted
// identifiers. Counters can legitimately advance between the two observations.
// Treat absent IPV6_V6ONLY evidence as distinct from either known value.
type socketBinding struct {
	Socket
	v6Known, v6Only bool
}

func bindingOf(s Socket) socketBinding {
	b := socketBinding{Socket: s}
	b.Counters = nil
	if s.V6Only != nil {
		b.v6Known, b.v6Only = true, *s.V6Only
		b.V6Only = nil
	}
	return b
}

// Both dumps must be independently complete. This rejects direct evidence
// of instability. It cannot detect an omitted row or prove atomicity.
func candidateDump(dump func() ([]Socket, error)) ([]Socket, error) {
	rows, err := dump()
	if err != nil {
		return nil, err
	}
	if repeatedSocket(rows) {
		candidateDuplicates.Add(1)
		return nil, errors.New("repeated socket in diagnostic census")
	}
	return rows, nil
}

func usableCookie(c string) bool {
	return c != "" && c != "ffffffffffffffff" && c != "0000000000000000"
}

// Pair matching rows with the opposite dump before receiver selection. A UDP
// disconnect, connect or device change may move a row out of receivers.
// Different valid cookies on a reused inode are ordinary turnover.
func bindingConflict(candidates, opposite []Socket) bool {
	if len(candidates) == 0 || len(opposite) == 0 {
		return false
	}
	byCookie := make(map[string]int, len(candidates))
	byInode := make(map[uint32]int, len(candidates))
	for i, s := range candidates {
		if usableCookie(s.Cookie) {
			byCookie[s.Cookie] = i
		}
		if s.Inode != 0 {
			byInode[s.Inode] = i
		}
	}
	for _, s := range opposite {
		if i, ok := byCookie[s.Cookie]; ok && bindingOf(candidates[i]) != bindingOf(s) {
			return true
		}
		if i, ok := byInode[s.Inode]; ok && (!usableCookie(s.Cookie) || !usableCookie(candidates[i].Cookie)) {
			return true
		}
	}
	return false
}

func sameBindings(first, last []Socket) bool {
	if len(first) != len(last) {
		return false
	}
	if len(first) == 1 {
		return bindingOf(first[0]) == bindingOf(last[0])
	}
	counts := make(map[socketBinding]int, len(first))
	for _, s := range first {
		counts[bindingOf(s)]++
	}
	for _, s := range last {
		key := bindingOf(s)
		if counts[key] == 0 {
			return false
		}
		counts[key]--
	}
	return true
}
