package identity

import (
	"flowgate/internal/fditer"
	diagnostics "flowgate/internal/serveprofile"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

var holderIterator atomic.Pointer[fditer.Reader]
var holderIteratorReason atomic.Pointer[string]
var iteratorTableCount, iteratorFallbackCount, procTableCount atomic.Uint64

// Group counts refer to started observations. Dump counts include both
// bookends and classify fallback attempts independently of their outcome.
var openingGroups, openingMembers, openingFiltered atomic.Uint64
var openingInvalid, openingUnsupported, openingCapacity atomic.Uint64

type HolderEnumerationStatus struct {
	CandidateDuplicates uint64 `json:"candidate_duplicate_dumps,omitempty"`
	CandidateConflicts  uint64 `json:"candidate_binding_changes,omitempty"`

	CensusEnabled      bool   `json:"census_enabled"`
	CensusRequests     uint64 `json:"census_requests,omitempty"`
	CensusFailures     uint64 `json:"census_failures,omitempty"`
	PrimeFailures      uint64 `json:"census_prime_failures,omitempty"`
	CapacityFailures   uint64 `json:"census_capacity_failures,omitempty"`
	DuplicateFailures  uint64 `json:"census_duplicate_failures,omitempty"`
	FilterFailures     uint64 `json:"census_filter_failures,omitempty"`
	CensusPrimed       uint64 `json:"census_primed,omitempty"`
	CensusMultipart    uint64 `json:"census_multipart,omitempty"`
	CensusFiltered     uint64 `json:"census_filtered,omitempty"`
	CensusFallback     uint64 `json:"census_fallback,omitempty"`
	OpeningGroups      uint64 `json:"opening_groups,omitempty"`
	OpeningMembers     uint64 `json:"opening_members,omitempty"`
	OpeningFiltered    uint64 `json:"opening_filtered,omitempty"`
	OpeningInvalid     uint64 `json:"opening_invalid,omitempty"`
	OpeningUnsupported uint64 `json:"opening_unsupported,omitempty"`
	OpeningCapacity    uint64 `json:"opening_capacity,omitempty"`
	BulkPasses         uint64 `json:"bulk_passes,omitempty"`
	BulkFailures       uint64 `json:"bulk_failures,omitempty"`
	BulkNegatives      uint64 `json:"bulk_negatives,omitempty"`
	BulkChecks         uint64 `json:"bulk_checks,omitempty"`
	Mechanism          string `json:"mechanism"`
	Reason             string `json:"reason,omitempty"`
	IteratorTables     uint64 `json:"iterator_tables"`
	FallbackTables     uint64 `json:"fallback_tables"`
	ProcTables         uint64 `json:"proc_tables"`
}

func HolderEnumeration() HolderEnumerationStatus {
	s := HolderEnumerationStatus{Mechanism: "proc", IteratorTables: iteratorTableCount.Load(), FallbackTables: iteratorFallbackCount.Load(), ProcTables: procTableCount.Load()}
	if holderIterator.Load() != nil {
		s.Mechanism = "task_file_iterator_with_proc_fallback"
	}
	s.BulkPasses, s.BulkFailures, s.BulkNegatives, s.BulkChecks = bulkPasses.Load(), bulkFailures.Load(), bulkNegatives.Load(), bulkChecks.Load()
	s.CandidateDuplicates, s.CandidateConflicts = candidateDuplicates.Load(), candidateConflicts.Load()
	s.CensusEnabled = censusExperiment()
	s.CensusRequests, s.CensusFailures = censusRequests.Load(), censusFailures.Load()
	s.PrimeFailures, s.CapacityFailures = primeFailures.Load(), capacityFailures.Load()
	s.DuplicateFailures, s.FilterFailures = duplicateFailures.Load(), filterFailures.Load()
	s.CensusPrimed, s.CensusMultipart = primedDumps.Load(), multipartDumps.Load()
	s.CensusFiltered, s.CensusFallback = unionDumps.Load(), unionFallback.Load()
	s.OpeningGroups = openingGroups.Load()
	s.OpeningMembers = openingMembers.Load()
	s.OpeningFiltered = openingFiltered.Load()
	s.OpeningInvalid = openingInvalid.Load()
	s.OpeningUnsupported = openingUnsupported.Load()
	s.OpeningCapacity = openingCapacity.Load()
	if p := holderIteratorReason.Load(); p != nil {
		s.Reason = *p
	}
	return s
}

// EnableHolderIterator is an explicit startup capability probe. A failure
// leaves /proc selected. It never changes existing identity/permission rules.
func EnableHolderIterator(helper, expectedSHA256 string) (cleanup func(), result error) {
	defer func() {
		if result != nil {
			reason := result.Error()
			holderIteratorReason.Store(&reason)
		}
	}()
	// task_file TIDs use the reader's active PID namespace. Do not mix them
	// with descriptor paths from a /proc mount belonging to an ancestor.
	selfNS := link("/proc/self/ns/pid")
	if selfNS == "" || link("/proc/1/ns/pid") != selfNS {
		return nil, fmt.Errorf("iterator requires /proc for the current PID namespace")
	}
	load := fditer.Load
	if selfNS == initialPIDNamespace {
		load = fditer.LoadWithRoster
	}
	r, err := load(helper, expectedSHA256)
	if err != nil {
		return nil, err
	}
	if err = probeHolderIterator(r); err != nil {
		r.Close()
		return nil, err
	}
	if !holderIterator.CompareAndSwap(nil, r) {
		r.Close()
		return nil, fmt.Errorf("holder iterator already configured")
	}
	holderIteratorReason.Store(nil)
	return func() { holderIterator.CompareAndSwap(r, nil); r.Close() }, nil
}

func probeHolderIterator(r *fditer.Reader) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	tid := unix.Gettid()
	base := fmt.Sprintf("/proc/self/task/%d/fd", tid)
	before := map[uint32]string{}
	collect := func(path, target string) bool {
		if strings.HasPrefix(target, "socket:[") {
			n, e := strconv.ParseUint(path[strings.LastIndexByte(path, '/')+1:], 10, 32)
			if e == nil {
				before[uint32(n)] = target
			}
		}
		return true
	}
	if err = readFDTable(base, holderSocketLink, collect); err != nil {
		return err
	}
	rows, err := r.Read(tid, fditer.MaxFDs, time.Now().Add(time.Second))
	if err != nil {
		return err
	}
	seen := 0
	for _, row := range rows {
		if row.Inode != 0 {
			seen++
			if before[row.FD] != fmt.Sprintf("socket:[%d]", row.Inode) {
				return fmt.Errorf("iterator startup socket mismatch")
			}
		}
	}
	if seen != len(before) || before[uint32(fd)] == "" {
		return fmt.Errorf("iterator startup socket coverage incomplete")
	}
	after := map[uint32]string{}
	before, after = after, before
	if err = readFDTable(base, holderSocketLink, collect); err != nil {
		return err
	}
	if len(before) != len(after) {
		return fmt.Errorf("iterator startup socket set changed")
	}
	for fd, target := range after {
		if before[fd] != target {
			return fmt.Errorf("iterator startup socket changed")
		}
	}
	return nil
}

// A table may contain thousands of unrelated sockets. Compare the canonical
// target in scratch storage before allocating either a string or a proc path.
// A nil filter requests every socket. Keep empty-key callers on the original
// path because a skipped descriptor is charged with an empty target.
func wantedIteratorSocket(wanted map[string]bool, inode uint64) string {
	if inode == 0 {
		return ""
	}
	var buf [32]byte
	b := append(buf[:0], "socket:["...)
	b = strconv.AppendUint(b, inode, 10)
	b = append(b, ']')
	if wanted != nil && !wanted[string(b)] && !wanted[""] {
		return ""
	}
	return string(b)
}

func visitIteratorRows(tgid, tid int, rows []fditer.Row, wanted map[string]bool, visit func(string, string) bool) {
	for _, row := range rows {
		target := wantedIteratorSocket(wanted, row.Inode)
		var path string
		if target != "" {
			path = fmt.Sprintf("/proc/%d/task/%d/fd/%d", tgid, tid, row.FD)
		}
		// Charge every descriptor to the existing count and deadline, even
		// when no socket matches. Only validated streams reach this loop.
		if !visit(path, target) {
			return
		}
	}
}

// Keep ordinary matching for noncanonical targets and multi-socket requests.
func singleIteratorTarget(wanted map[string]bool) (uint64, string) {
	if len(wanted) == 1 {
		for target, enabled := range wanted {
			if enabled && strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				if inode, err := strconv.ParseUint(target[8:len(target)-1], 10, 64); err == nil && inode != 0 && wantedIteratorSocket(nil, inode) == target {
					return inode, target
				}
			}
		}
	}
	return 0, ""
}

func visitMatchingFDs(tgid, tid, count int, matches []fditer.MatchingFD, target string, visit func(string, string) bool) {
	// Preserve every budget charge and deadline checkpoint at its original
	// position, including those before the first matching descriptor.
	for i := 0; i < count; i++ {
		path, name := "", ""
		if len(matches) > 0 && matches[0].Index == i {
			path = fmt.Sprintf("/proc/%d/task/%d/fd/%d", tgid, tid, matches[0].FD)
			name = target
			matches = matches[1:]
		}
		if !visit(path, name) {
			return
		}
	}
}

func (p holderProc) scanFDTable(tgid, tid, remaining int, wanted map[string]bool, visit func(string, string) bool) error {
	if p.iterator != nil {
		limit := min(max(remaining, 0), fditer.MaxFDs)
		var err error
		if inode, target := singleIteratorTarget(wanted); inode != 0 {
			var count int
			var matches []fditer.MatchingFD
			count, matches, err = p.iterator.Match(tid, limit, p.deadline, inode)
			if err == nil {
				visitMatchingFDs(tgid, tid, count, matches, target, visit)
			}
		} else {
			var rows []fditer.Row
			rows, err = p.iterator.Read(tid, limit, p.deadline)
			if err == nil {
				visitIteratorRows(tgid, tid, rows, wanted, visit)
			}
		}
		if err == nil {
			iteratorTableCount.Add(1)
			diagnostics.Count(diagnostics.HolderIteratorTables, 1)
			return nil
		}
		diagnostics.Count(diagnostics.HolderIteratorFallback, 1)
		iteratorFallbackCount.Add(1)
		if p.late() {
			return os.ErrDeadlineExceeded
		}
	}
	diagnostics.Count(diagnostics.HolderProcTables, 1)
	procTableCount.Add(1)
	return p.fds(tgid, tid, visit)
}

// A TGID walk sees the leader's table and private workers' tables. Its rows
// are suitable for exclusion only. Charge the same cumulative FD budget as
// the per-task walk, including non-socket descriptors.
func (p holderProc) scanGroupSockets(tgid int, wanted map[string]bool, limit int, used *int) (map[string]bool, error) {
	var matches map[string]bool
	err := p.iterator.VisitGroup(tgid, min(max(limit-*used, 0), fditer.MaxCensusFDs), p.deadline, func(row fditer.Row) {
		*used++
		if row.Inode == 0 {
			return
		}
		socket := wantedIteratorSocket(wanted, row.Inode)
		if wanted[socket] {
			if matches == nil {
				matches = map[string]bool{}
			}
			matches[socket] = true
		}
	})
	if err != nil {
		return nil, err
	}
	return matches, nil
}
