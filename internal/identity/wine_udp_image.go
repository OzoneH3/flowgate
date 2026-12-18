package identity

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"flowgate/internal/fditer"
	"golang.org/x/sys/unix"
)

// A version is insufficient to identify Wine's private server ABI. Require
// the peer binary pin before sending the request and its matching observer
// build identifier before using the response.
func udpProcessBuild(version, server string) string {
	switch {
	case version == "11.0" && (server == udpWine11Build || server == udpWine11Build20261014):
		return "wine-11.0 (CachyOS)"
	case version == "11.0" && server == directWine11Build:
		return "wine-11.0 (Staging)"
	case version == "11.20" && server == directWine1120Build:
		return "wine-11.20"
	}
	return ""
}

// The private process list is queried only after an exact server pin. The
// public process list and limited-query image/name/creation APIs must agree
// on the selected pair. A vanished process is a failed observation, not a
// protocol fault that should also retire unrelated TCP observation.
func (w *WineTable) udpProcess(pid uint32, client int) (tableSnapshot, []uint64, udpCheckCode) {
	if w.dead || w.lost.Load() || w.session == nil {
		return tableSnapshot{}, nil, udpObserverLost
	}
	if w.requiredSchema != 3 {
		return tableSnapshot{}, nil, udpUnsupportedSchema
	}
	if pid == 0 || client <= 0 || client > 1<<31-1 {
		return tableSnapshot{}, nil, udpProcessChanged
	}
	build := udpProcessBuild(w.version, w.session.Build)
	if build == "" {
		return tableSnapshot{}, nil, udpUnsupportedBuild
	}
	req := binary.LittleEndian.AppendUint32([]byte{'j'}, pid)
	req = binary.LittleEndian.AppendUint32(req, uint32(client))
	req = append(req, '\n')
	if n, err := w.input.Write(req); err != nil || n != len(req) {
		w.stop()
		return tableSnapshot{}, nil, udpObserverLost
	}
	var result struct {
		tableSnapshot
		Build   string `json:"build_id"`
		Section []uint64
	}
	select {
	case raw, ok := <-w.output:
		if !ok || w.lost.Load() {
			w.stop()
			return tableSnapshot{}, nil, udpObserverLost
		}
		if json.Unmarshal(raw, &result) != nil || result.Kind != "process-images" || result.Schema != 3 ||
			result.Family != 4 || result.Version != w.version || result.Build != build || len(result.Section) != 8 || len(result.Rows) > 1 {
			w.stop()
			return tableSnapshot{}, nil, udpContractMismatch
		}
	case <-time.After(2 * time.Second):
		// Replies have no request ID. Once a response is overdue the
		// stream cannot serve a later request safely. This is a running
		// observer failure, never an initial census timeout.
		w.stop()
		return tableSnapshot{}, nil, udpTimeLimit
	}
	if !result.Complete || result.Error != 0 {
		return tableSnapshot{}, nil, udpUnavailable
	}
	if len(result.Rows) == 0 {
		return tableSnapshot{}, nil, udpMissing
	}
	return result.tableSnapshot, result.Section, udpOK
}

// ProcessImageInformation fields in wire order. Neither a matching filename
// nor matching PE characteristics by themselves establish file identity.
func sectionMatches(headers []byte, size int64, section []uint64) bool {
	if len(headers) < 64 || size <= 0 || size > 1<<32-1 || string(headers[:2]) != "MZ" {
		return false
	}
	pe := int(binary.LittleEndian.Uint32(headers[60:]))
	if pe < 64 || pe > len(headers)-112 || string(headers[pe:pe+4]) != "PE\x00\x00" {
		return false
	}
	h := headers[pe:]
	word := func(n int) uint64 { return uint64(binary.LittleEndian.Uint16(h[n:])) }
	if word(4) != 0x8664 || word(20) < 88 || word(24) != 0x20b {
		return false
	}
	return slices.Equal(section, []uint64{uint64(size), uint64(binary.LittleEndian.Uint32(h[88:])), word(4), word(22), word(94),
		binary.LittleEndian.Uint64(h[96:]), binary.LittleEndian.Uint64(h[104:]), word(92)})
}

// If the client's mapping metadata cannot be read, use the *server's* open
// PE file as independent corroboration. Bind it to the process image section
// and reject a replaced, deleted, mutable-since-launch or redirected file.
// This never reads application memory or opens a client descriptor.
func brokerImageFD(b *Process, app *Application, start string, section []uint64) (string, udpCheckCode) {
	cutoff := processStartUnix(start)
	st, err := os.Stat(app.Executable)
	if err != nil {
		return "", udpIOFailure(err)
	}
	if !st.Mode().IsRegular() {
		return "", udpImageMismatch
	}
	if statStamp(st) != app.Revision {
		return "", udpRevisionMismatch
	}
	if cutoff <= 0 {
		return "", udpProcessChanged
	}
	// The conservative start cutoff has whole-second precision. A file
	// installed just before launch can fail this test without having changed
	// during execution. Neither case proves the original file was loaded.
	if st.Sys().(*syscall.Stat_t).Ctim.Nano() >= cutoff || st.ModTime().UnixNano() >= cutoff {
		return "", udpFileTimeCutoff
	}
	base := fmt.Sprintf("/proc/%d/fd/", b.PID)
	dir, err := os.Open(base)
	if err != nil {
		return "", udpIOFailure(err)
	}
	defer dir.Close()
	names, err := dir.Readdirnames(fditer.MaxFDs + 1)
	if err != nil {
		return "", udpIOFailure(err)
	}
	if len(names) > fditer.MaxFDs {
		return "", udpScanLimit
	}
	deadline := time.Now().Add(200 * time.Millisecond)
	missing := udpBrokerFileMissing
	for _, n := range names {
		if time.Now().After(deadline) {
			return "", udpTimeLimit
		}
		path := base + n
		target, err := os.Readlink(path)
		if err != nil {
			// A disappearing unrelated descriptor is common. Do not claim
			// a complete negative lookup if any link was inaccessible.
			if !errors.Is(err, os.ErrNotExist) {
				missing = udpIOFailure(err)
			}
			continue
		}
		if target != app.Executable {
			continue
		}
		// Pin without opening a device if the server recycles its FD.
		ref, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", udpIOFailure(err)
		}
		pin := os.NewFile(uintptr(ref), path)
		defer pin.Close()
		pinned, err := pin.Stat()
		if err != nil {
			return "", udpIOFailure(err)
		}
		if !pinned.Mode().IsRegular() || !os.SameFile(pinned, st) {
			return "", udpImageMismatch
		}
		if statStamp(pinned) != app.Revision {
			return "", udpRevisionMismatch
		}
		fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", pin.Fd()), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", udpIOFailure(err)
		}
		file := os.NewFile(uintptr(fd), path)
		defer file.Close()
		now, err := file.Stat()
		if err != nil {
			return "", udpIOFailure(err)
		}
		if !os.SameFile(now, st) || !now.Mode().IsRegular() {
			return "", udpImageMismatch
		}
		h, _, err := readPEHeaders(file)
		if err != nil {
			return "", udpIOFailure(err)
		}
		if h == nil {
			return "", udpImageMismatch
		}
		if !sectionMatches(h, st.Size(), section) {
			return "", udpSectionMismatch
		}
		final, err := os.Stat(path)
		if err != nil {
			return "", udpIOFailure(err)
		}
		if statStamp(final) != app.Revision {
			return "", udpRevisionMismatch
		}
		return path, udpOK
	}
	return "", missing
}

var errUDPTaskIdentity = errors.New("unverified client task")

// A failed metadata read alone cannot establish that a task exited. Only
// a missing worker directory permits a fresh observation. A missing leader
// or a readable contradiction always refuses this attempt.
func udpTaskReadError(base string, leader bool) error {
	if !leader {
		if _, err := os.Stat(base); holderGone(err) {
			return errHolderGone
		}
	}
	return errUDPTaskIdentity
}

// Bookend every task in the selected shared table. A readable disagreement
// is terminal. Credentials, PID/start and TGID are mandatory even when exe
// and namespace links are restricted. In that case the Windows/Linux PID
// join, image section, broker file and live Unix peer must all corroborate.
func udpTaskProof(h Holder, b *Process, deadline time.Time) (holderTaskFacts, error) {
	// Keep the window between the thread snapshot and its recheck short.
	// Every member is still inspected. Only reads on disjoint slices overlap.
	if len(h.Members) < parallelTaskThreshold {
		return udpTaskRange(h, b, deadline)
	}
	var results [taskParts]holderTaskFacts
	var failures [taskParts]error
	checkTaskRanges(h.Members, func(i int, batch []HolderMember) {
		part := h
		part.Members = batch
		results[i], failures[i] = udpTaskRange(part, b, deadline)
	})
	// A disappearing worker must not mask a disagreement in a different
	// part of the task list. Check all completed reads before retrying.
	var first holderTaskFacts
	var missing bool
	for i, err := range failures {
		if err != nil {
			if err != errHolderGone {
				return holderTaskFacts{}, err
			}
			missing = true
		}
		if results[i].Group != 0 {
			if first.Group != 0 && !first.sameIdentity(results[i]) {
				return holderTaskFacts{}, errUDPTaskIdentity
			}
			if first.Group == 0 {
				first = results[i]
			}
		}
	}
	if time.Now().After(deadline) {
		return first, errUDPTaskIdentity
	}
	if missing {
		return first, errHolderGone
	}
	return results[0], nil
}

func udpTaskRange(h Holder, b *Process, deadline time.Time) (holderTaskFacts, error) {
	var first holderTaskFacts
	for i, m := range h.Members {
		if time.Now().After(deadline) {
			return first, errUDPTaskIdentity
		}
		base := fmt.Sprintf("/proc/%d/task/%d", h.TGID, m.TID)
		facts := holderTaskFacts{Start: m.Start}
		for _, part := range []struct {
			name     string
			value    *string
			expected string
		}{
			{"/exe", &facts.Exe, ""}, {"/ns/net", &facts.NetNS, b.NetNS}, {"/ns/mnt", &facts.MountNS, b.MountNS}, {"/ns/pid", &facts.PIDNS, b.PIDNS},
		} {
			value, err := os.Readlink(base + part.name)
			if os.IsPermission(err) {
				continue
			}
			if err != nil {
				if holderGone(err) {
					return first, udpTaskReadError(base, m.TID == h.TGID)
				}
				return first, errUDPTaskIdentity
			}
			if value == "" || (part.expected != "" && value != part.expected) {
				return first, errUDPTaskIdentity
			}
			*part.value = value
		}
		if facts.Exe != "" {
			facts.Revision = stamp(base + "/exe")
			if facts.Revision == "" {
				return first, udpTaskReadError(base, m.TID == h.TGID)
			}
		}
		current, err := holderCredentials(base, h.TGID, facts)
		uid := b.UID
		if err != nil {
			return first, udpTaskReadError(base, m.TID == h.TGID)
		}
		if current.UID != uid || !strings.HasPrefix(current.Credentials, fmt.Sprintf("%d:%d:%d:%d/", uid, uid, uid, uid)) ||
			i > 0 && !first.sameIdentity(current) {
			return first, errUDPTaskIdentity
		}
		if i == 0 {
			first = current
		}
	}
	if len(h.Members) == 0 {
		return first, errUDPTaskIdentity
	}
	return first, nil
}
