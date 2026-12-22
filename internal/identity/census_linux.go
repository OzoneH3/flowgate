package identity

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

var primedDumps, multipartDumps, unionDumps, unionFallback atomic.Uint64

// Requests and failures count whole observations. Primed and multipart
// count successful family/protocol dumps within them.
var censusRequests, censusFailures, primeFailures, capacityFailures, duplicateFailures, filterFailures atomic.Uint64

func censusExperiment() bool { return os.Getenv("FLOWGATE_EXPERIMENTAL_CENSUS") == "1" }

// Only ports travel between bookends. No observation, including a negative
// result, may be reused by the next call.
type proofPlan struct {
	ports  map[uint16]bool
	filter []byte
}

func censusPlan(flows []Flow) *proofPlan {
	p := &proofPlan{ports: make(map[uint16]bool, len(flows))}
	distinct := make([]Flow, 0, len(flows))
	for _, f := range flows {
		if port := f.Local.Port(); !p.ports[port] {
			distinct = append(distinct, Flow{Local: f.Local})
			p.ports[port] = true
		}
	}
	// Avoid linear bytecode walks for wide batches. The same selection
	// remains in userspace for unsupported kernels and larger queries.
	if len(distinct) > 0 && len(distinct) <= 64 {
		p.filter = appendPortUnion(nil, distinct)
	}
	return p
}

type proofRead func([]byte, netlink.HeaderType, int, func([]byte) bool, time.Time, bool) ([]netlink.Message, error)

func (p *proofPlan) query(req []byte, limit int, keep func([]byte) bool, until time.Time, read proofRead) ([]netlink.Message, error) {
	if len(p.filter) != 0 {
		filtered := append(req[:len(req):len(req)], p.filter...)
		unexpected := false
		msgs, err := read(filtered, 20, limit, func(b []byte) bool {
			if !p.ports[binary.BigEndian.Uint16(b[4:6])] {
				unexpected = true
				return false
			}
			return keep(b)
		}, until, true)
		if unexpected {
			filterFailures.Add(1)
			return nil, fmt.Errorf("unexpected diagnostic filter result")
		}
		if err == nil {
			unionDumps.Add(1)
			return msgs, nil
		}
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) {
			return nil, err
		}
		unionFallback.Add(1)
	}
	return read(req, 20, limit, keep, until, true)
}

// A completed dump, even one containing a single data batch, is not
// atomic. Reject direct evidence of instability. Never deduplicate peers
// by tuple or treat a missing row as affirmative evidence.
func uniqueProofRows(rows []Socket) ([]Socket, error) {
	if repeatedSocket(rows) {
		duplicateFailures.Add(1)
		return nil, fmt.Errorf("repeated socket in diagnostic census")
	}
	return rows, nil
}

func repeatedSocket(rows []Socket) bool {
	if len(rows) < 2 {
		return false
	}
	inodes := make(map[uint32]bool, len(rows))
	cookies := make(map[string]bool, len(rows))
	for _, r := range rows {
		if inodes[r.Inode] || cookies[r.Cookie] {
			return true
		}
		if r.Inode != 0 {
			inodes[r.Inode] = true
		}
		if usableCookie(r.Cookie) {
			cookies[r.Cookie] = true
		}
	}
	return false
}

func proofCensus(protocols []byte, port uint16, plan *proofPlan) (result []Socket, failure error) {
	censusRequests.Add(1)
	defer func() {
		if failure != nil {
			censusFailures.Add(1)
			if errors.Is(failure, ErrSocketCensusCapacity) {
				capacityFailures.Add(1)
			}
		}
	}()
	until := time.Now().Add(2 * time.Second)
	keep := func(b []byte) bool { return plan == nil || plan.ports[binary.BigEndian.Uint16(b[4:6])] }
	rows, err := shapingSocketRows(protocols, keep, func(req []byte, limit int, selectRow func([]byte) bool) ([]netlink.Message, error) {
		if plan != nil {
			return plan.query(req, limit, selectRow, until, readDiagUntil)
		}
		binary.BigEndian.PutUint16(req[8:], port)
		return readDiagUntil(req, 20, limit, selectRow, until, port == 0)
	})
	if err != nil {
		return nil, err
	}
	return uniqueProofRows(rows)
}
