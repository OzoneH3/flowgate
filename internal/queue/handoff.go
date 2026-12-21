package queue

import (
	"flowgate/internal/queuehealth"
	"time"
)

const kernelQueueDepth = 128

// A failed UDP order check is a rare point where we can distinguish an
// unread notification backlog from slow but already admitted work. The
// order check still requires equality. This state can only change how an
// outgoing opening competes for admission, never the result of that check.
// Owned by packetWorkers.mu, no packet or permission is retained here.
type handoffPressure struct {
	active          bool
	through         uint32
	until           time.Time
	rounds, refused uint64
}

func (w *packetWorkers) observeHandoff(head uint32, row *queuehealth.KernelSample, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	h := &w.handoff
	if w.stopped || row == nil || head == row.Sequence {
		h.active = false
		return
	}
	// Never react to read lag alone. Near saturation the current callback
	// and the following kernel depth form one finite turn, even across
	// wrap. Do not extend or repeat it within the same admission window.
	// The kernel sequence can advance while procfs is being sampled.
	gap := row.Sequence - head
	if gap > kernelQueueDepth || row.Packets > kernelQueueDepth ||
		row.Packets < kernelQueueDepth-SharedAttributionReserve ||
		now.Before(h.until) {
		return
	}
	h.active = true
	h.until = now.Add(AdmissionWait)
	h.through = head + kernelQueueDepth - 1
	h.rounds++
	w.signalCapacity()
}

func (h *handoffPressure) draining(id uint32, now time.Time) bool {
	if h.active && (h.through-id >= kernelQueueDepth || !now.Before(h.until)) {
		h.active = false
	}
	return h.active
}
