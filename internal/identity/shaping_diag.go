package identity

import (
	diagnostics "flowgate/internal/serveprofile"
	"fmt"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// A binding proof needs a complete dump, including listeners and inactive
// bindings. Keep the ordinary request (both families, all states, no inode
// filter). Unlike discovery hints, even rows outside the requested ports
// must pass attribute validation. Only selected payloads leave readDiag's
// datagram buffer. Never use a partial family or a previous call's results.
func shapingSocketRows(protocols []byte, keep func([]byte) bool, query func([]byte, int, func([]byte) bool) ([]netlink.Message, error)) ([]Socket, error) {
	defer diagnostics.Begin(diagnostics.SocketCensus).End()
	var result []Socket
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		for _, proto := range protocols {
			var invalid error
			msgs, err := query(diagRequest(family, proto, 0, 0), 3*1024*1024/72, func(row []byte) bool {
				// readDiag validates the fixed header and family before this call.
				if invalid != nil {
					return false
				}
				if keep(row) {
					return true
				}
				_, _, _, invalid = diagAttributes(row[72:], false)
				return false
			})
			if err != nil {
				return nil, err
			}
			if invalid != nil {
				return nil, fmt.Errorf("invalid unrelated socket row: %w", invalid)
			}
			result, err = appendSocketRows(result, msgs, family, proto, 0, nil)
			if err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}
