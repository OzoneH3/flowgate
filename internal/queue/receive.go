package queue

import (
	"context"
	"sync"
	"time"

	diagnostics "flowgate/internal/serveprofile"
	"github.com/mdlayher/netlink"
)

// receiveSocket owns no packet. It gates the next read, never a message
// already delivered by Receive. A datagram containing multiple messages
// still has to admit each independently. No reservation survives an error.
//
// go-nfqueue v2.1.0 executes configuration only before the receive loop
// and after it exits. Keep that invariant on dependency changes. During
// service the outer Conn permits concurrent Send and Receive, but an
// Execute writer would also serialize later verdicts behind this wait.
// The embedded Conn forwards optional methods (including write deadlines).
type receiveSocket struct {
	*netlink.Conn
	ctx       context.Context
	workers   *packetWorkers
	last      uint32 // only the serial receive loop and its callback
	interrupt chan struct{}
	once      sync.Once
}

func (s *receiveSocket) Send(m netlink.Message) error {
	_, err := s.Conn.Send(m)
	return err
}
func (s *receiveSocket) SendMessages(m []netlink.Message) error {
	_, err := s.Conn.SendMessages(m)
	return err
}

func (s *receiveSocket) wake() { s.once.Do(func() { close(s.interrupt) }) }

func (s *receiveSocket) Close() error {
	s.wake()
	return s.Conn.Close()
}

func (s *receiveSocket) SetReadDeadline(t time.Time) error {
	// The library interrupts a blocking Receive with a past deadline.
	if !t.IsZero() && !t.After(time.Now()) {
		s.wake()
	}
	return s.Conn.SetReadDeadline(t)
}

func (s *receiveSocket) Receive() ([]netlink.Message, error) {
	s.awaitRead()
	return s.Conn.Receive()
}

// A capacity notification is a coalesced hint. Only the current charged
// state under mu can justify pausing. The existing UDP order-pressure
// signal interrupts a pause even if every worker is occupied. No parsed
// packet waits here and no new timer is started on a spurious wake.
func (s *receiveSocket) awaitRead() {
	w := s.workers
	var timer *time.Timer
	started := time.Now()
	for {
		w.mu.Lock()
		now := time.Now()
		full := w.count >= MaxAttributionPackets || w.bytes > MaxAttributionBytes-(65535+40)
		pause := !w.stopped && !w.handoff.draining(s.last+1, now) && (full || w.paceOpeningAdmissionLocked("", now))
		w.mu.Unlock()
		if !pause || s.ctx.Err() != nil || now.Sub(started) >= synTurnWait {
			return
		}
		if timer == nil {
			timer = time.NewTimer(synTurnWait - now.Sub(started))
			defer timer.Stop()
			defer diagnostics.Begin(diagnostics.ReceivePause).End()
			defer func() {
				elapsed := time.Since(started)
				w.mu.Lock()
				w.readPauses++
				w.readTotal += elapsed
				w.readMax = max(w.readMax, elapsed)
				w.mu.Unlock()
			}()
		}
		select {
		case <-s.ctx.Done():
			return
		case <-s.interrupt:
			return
		case <-w.stopping:
			return
		case <-timer.C:
			return
		case <-w.capacity:
		}
	}
}

func (w *packetWorkers) submitNow(ctx context.Context, p packetJob) bool {
	defer diagnostics.Begin(diagnostics.AdmissionWait).End()
	if ctx.Err() != nil {
		return false
	}
	return w.admit(p, false, nil, true)
}
