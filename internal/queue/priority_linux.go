package queue

import (
	"encoding/binary"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
)

// A verdict on the same bound queue socket, using the Linux nfnetlink_queue
// NFQA_PRIORITY attribute (not NFQA_MARK). go-nfqueue v2.1 reads SkbPrio,
// but doesn't expose a priority writer. Preserve the normal verdict deadline.
func priorityVerdict(nf *nfqueue.Nfqueue, queue uint16, packet, priority uint32) error {
	const (
		queueVerdict  netlink.HeaderType = 3<<8 | 1
		verdictHeader                    = 2
		skbPriority                      = 21
	)
	var header [8]byte
	binary.BigEndian.PutUint32(header[:4], nfqueue.NfAccept)
	binary.BigEndian.PutUint32(header[4:], packet)
	attr, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: verdictHeader, Data: header[:]},
		{Type: skbPriority, Data: binary.BigEndian.AppendUint32(nil, priority)},
	})
	if err != nil {
		return err
	}
	data := binary.BigEndian.AppendUint16([]byte{0, 0}, queue)
	if err = nf.Con.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err = nf.Con.Send(netlink.Message{Header: netlink.Header{Type: queueVerdict, Flags: netlink.Request}, Data: append(data, attr...)})
	return err
}
