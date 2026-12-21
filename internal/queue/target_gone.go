package queue

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"flowgate/internal/queuehealth"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// A verdict targets a packet, not a file. NETDEV_DOWN may flush that packet
// while its userspace policy job is still alive. The kernel then sends an
// asynchronous NLMSG_ERROR -ENOENT for the verdict. That is distinct from a
// transport syscall error or losing the queue binding. Config requests finish
// synchronously before the steady-state receive loop; it only sends verdicts.
func verdictTargetGone(err error) bool {
	var op *netlink.OpError
	return errors.As(err, &op) && op.Op == "receive" && op.Sequence != 0 && op.Err == unix.ENOENT
}

// Never continue on an errno alone. Obtain fresh proof that this very socket's
// port still owns this queue in this namespace; unknown/foreign/missing is fatal.
// This is only on the exceptional error path, never established-packet work.
func queueStillOwned(number uint16, port uint32) bool {
	return checkQueueBinding(number, port, nil)
}

// The last enqueued kernel ID includes packets buffered in netlink before
// the receive callback. Sample only at a possible switch to acceleration.
// Equality works across u32 wrap. Unsupported observations stay queued.
func checkQueueBinding(number uint16, port uint32, head *uint32) bool {
	row := sampleKernelQueue(number, port)
	return row != nil && (head == nil || row.Sequence == *head)
}

func sampleKernelQueue(number uint16, port uint32) *queuehealth.KernelSample {
	if port == 0 {
		return nil
	}
	f, err := os.Open("/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		return nil
	}
	defer f.Close()
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil
	}
	return parseKernelQueue(string(b), number, port)
}

func queueBindingMatches(text string, number uint16, port uint32) bool {
	return queueBindingAt(text, number, port, nil)
}

func queueBindingAt(text string, number uint16, port uint32, head *uint32) bool {
	row := parseKernelQueue(text, number, port)
	return row != nil && (head == nil || row.Sequence == *head)
}

func parseKernelQueue(text string, number uint16, port uint32) *queuehealth.KernelSample {
	if port == 0 {
		return nil
	}
	var result *queuehealth.KernelSample
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		var values [9]uint32
		if len(f) != len(values) {
			return nil
		}
		for i, column := range f {
			v, err := strconv.ParseUint(column, 10, 32)
			if err != nil {
				return nil
			}
			values[i] = uint32(v)
		}
		if values[0] > 65535 {
			return nil
		}
		if values[0] != uint32(number) {
			continue
		}
		if result != nil || values[1] != port {
			return nil
		}
		result = &queuehealth.KernelSample{SampledAt: time.Now().UTC(), Packets: values[2], QueueDrops: values[5], UserDrops: values[6], Sequence: values[7]}
	}
	return result
}

func receiveBoundQueueError(ctx context.Context, err error, overflow *atomic.Uint64, fail func(error), stillOwned func() bool, report func(queuehealth.Cause)) int {
	if ctx.Err() != nil {
		return -1
	}
	if verdictTargetGone(err) && stillOwned != nil && stillOwned() {
		report(queuehealth.VerdictTargetGone)
		return 0 // Nothing is approved/replayed; the kernel already removed the packet.
	}
	if errors.Is(err, unix.ENOBUFS) {
		report(queuehealth.NetlinkOverflow)
	} else {
		report(queuehealth.ReceiveFailure)
	}
	return receiveError(ctx, err, overflow, fail)
}
