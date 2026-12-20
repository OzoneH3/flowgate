package identity

import (
	"encoding/binary"
	"errors"
	"slices"

	diagnostics "flowgate/internal/serveprofile"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Linux UAPI inet_diag.h. TCPDIAG_GETSOCK with NLM_F_DUMP uses
// inet_diag_dump_compat, which passes AF_UNSPEC and the complete sockid to
// the TCP dump handler. Unlike a single tuple lookup this visits both
// families, listeners, bound sockets and the established table.
const tcpDiagGetSock = 18

func tcpPortRequest(port uint16) []byte {
	// struct inet_diag_req (not inet_diag_req_v2). Leave destination, both
	// addresses and interface unrestricted. Request all states, as in Sockets.
	req := make([]byte, 60)
	binary.BigEndian.PutUint16(req[4:6], port)
	binary.NativeEndian.PutUint64(req[44:52], ^uint64(0)) // INET_DIAG_NOCOOKIE
	binary.NativeEndian.PutUint32(req[52:56], ^uint32(0))
	return req
}

// Some kernels apply idiag_sport to the established and listening
// tables but still return every bound-inactive socket. Apply the same
// local-port condition to those rows in the kernel as well. This is
// independent of address, device, family, peer and TCP state.
func tcpPortFilter(port uint16) []byte {
	const (
		bytecode    = 1  // INET_DIAG_REQ_BYTECODE
		sourceEqual = 11 // INET_DIAG_BC_S_EQ
	)
	req := append(tcpPortRequest(port), make([]byte, 12)...)
	attr := req[60:]
	binary.NativeEndian.PutUint16(attr, uint16(len(attr)))
	binary.NativeEndian.PutUint16(attr[2:], bytecode)
	// Two inet_diag_bc_op words. Jump to the end for true or one
	// word beyond for false. The operand is host-order unlike idiag_sport.
	attr[4], attr[5] = sourceEqual, 8
	binary.NativeEndian.PutUint16(attr[6:], 12)
	binary.NativeEndian.PutUint16(attr[10:], port)
	return req
}

func tcpPortSockets(port uint16) ([]Socket, error) {
	defer diagnostics.Begin(diagnostics.SocketCensus).End()
	// readDiag bounds retained bytes too. Discard partial answers. On systems
	// without the combined query, use the independent original census.
	return queryTCPPort(port, readDiag)
}
func queryTCPPort(port uint16, query func([]byte, netlink.HeaderType, int, func([]byte) bool) ([]netlink.Message, error)) ([]Socket, error) {
	const limit = 3 * 1024 * 1024 / 72
	msgs, err := query(tcpPortFilter(port), tcpDiagGetSock, limit, nil)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		// Older kernels may not implement S_EQ. Discard the whole reply.
		msgs, err = query(tcpPortRequest(port), tcpDiagGetSock, limit, nil)
	}
	return tcpPortReply(port, msgs, err, Sockets)
}

func tcpPortReply(port uint16, msgs []netlink.Message, err error, full func() ([]Socket, error)) ([]Socket, error) {
	if err != nil {
		if errors.Is(err, ErrSocketCensusCapacity) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return full()
		}
		return nil, err
	}
	// Some kernels return unrelated bound-inactive rows. Decode and validate
	// them too, but retain only rows with the requested local port.
	rows, err := appendSocketRows(nil, msgs, unix.AF_UNSPEC, unix.IPPROTO_TCP, 0, func(b []byte) bool {
		return binary.BigEndian.Uint16(b[4:6]) == port
	})
	if err != nil {
		return nil, err
	}
	// Match the reference IPv4 then IPv6 traversal for attribution and logs.
	slices.SortStableFunc(rows, func(a, b Socket) int { return int(a.Family) - int(b.Family) })
	return rows, nil
}
