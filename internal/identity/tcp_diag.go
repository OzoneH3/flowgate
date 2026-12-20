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

func tcpPortSockets(port uint16) ([]Socket, error) {
	defer diagnostics.Begin(diagnostics.SocketCensus).End()
	// readDiag bounds retained bytes too. Discard partial answers. On systems
	// without the combined query, use the independent original census.
	msgs, err := readDiag(tcpPortRequest(port), tcpDiagGetSock, 3*1024*1024/72, nil)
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
