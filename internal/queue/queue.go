// Package queue connects bounded policy evaluation to NFQUEUE.
package queue

import (
	"context"
	"encoding/binary"
	"errors"
	"flowgate/internal/daemon"
	"flowgate/internal/identity"
	"flowgate/internal/phasea"
	"flowgate/internal/queuehealth"
	diagnostics "flowgate/internal/serveprofile"
	"flowgate/internal/socketgrant"
	"fmt"
	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
	"log"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const Mark = 0x4647

// Parse reads at most an IPv4 header with options and the fixed TCP
// header. IPv6 extension headers are unsupported. Conntrack and Phase A
// evidence are separate netlink attributes.
const queueHeaderBytes = 60 + 20

// packetCharge runs after Parse. NFQA_CAP_LEN is the original skb length
// whenever Linux trims NFQA_PAYLOAD. Never account just the copied prefix.
// Refuse inconsistent metadata, including a missing length on truncated IP.
func packetCharge(b []byte, original *uint32) (int, error) {
	n := len(b)
	if original != nil {
		if *original <= uint32(n) || *original > MaxAttributionBytes {
			return 0, fmt.Errorf("invalid queue packet length")
		}
		n = int(*original)
	}
	declared := int(binary.BigEndian.Uint16(b[2:4]))
	if b[0]>>4 == 6 {
		declared = 40 + int(binary.BigEndian.Uint16(b[4:6]))
	}
	if declared > n {
		return 0, fmt.Errorf("incomplete queue packet length")
	}
	return n, nil
}

func Parse(b []byte, direction string) (identity.Flow, string, error) {
	f := identity.Flow{Direction: direction, NetNS: identity.NetNS()}
	var src, dst netip.Addr
	var p byte
	var offset int
	if len(b) < 20 {
		return f, "", fmt.Errorf("short IP packet")
	}
	switch b[0] >> 4 {
	case 4:
		offset = int(b[0]&15) * 4
		if offset < 20 || len(b) < offset {
			return f, "", fmt.Errorf("invalid IPv4 header")
		}
		if binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
			return f, "", fmt.Errorf("fragment unsupported")
		}
		src = netip.AddrFrom4([4]byte(b[12:16]))
		dst = netip.AddrFrom4([4]byte(b[16:20]))
		p = b[9]
	case 6:
		if len(b) < 40 {
			return f, "", fmt.Errorf("short IPv6 packet")
		}
		offset = 40
		src = netip.AddrFrom16([16]byte(b[8:24]))
		dst = netip.AddrFrom16([16]byte(b[24:40]))
		p = b[6]
	default:
		return f, "", fmt.Errorf("unknown IP version")
	}
	if len(b) < offset+8 {
		return f, "", fmt.Errorf("short transport header")
	}
	t := b[offset:]
	token := "udp"
	switch p {
	case 6:
		if len(t) < 20 || t[13]&0x12 != 2 {
			return f, "", fmt.Errorf("not an initial TCP SYN")
		}
		f.Protocol = "tcp"
		token = fmt.Sprint(binary.BigEndian.Uint32(t[4:8]))
	case 17:
		f.Protocol = "udp"
	default:
		return f, "", fmt.Errorf("unsupported protocol or IPv6 extension header")
	}
	s := netip.AddrPortFrom(src.Unmap(), binary.BigEndian.Uint16(t[:2]))
	d := netip.AddrPortFrom(dst.Unmap(), binary.BigEndian.Uint16(t[2:4]))
	f.Local = d
	f.Remote = s
	if direction == "outgoing" {
		f.Local = s
		f.Remote = d
	}
	return f, token, nil
}
func Run(ctx context.Context, e *daemon.Engine, direction string, ready func() error) error {
	return RunConfigured(ctx, e, direction, 100, true, ready)
}

// Host mode leaves marks untouched; its post-queue nft chain applies a masked OR.
func RunConfigured(ctx context.Context, e *daemon.Engine, direction string, number uint16, labMark bool, ready func() error) error {
	return runConfigured(ctx, e, direction, number, labMark, false, func(context.Context, bool) error { return ready() })
}

// TCPQueue is optional. Only activate a split ruleset after both exclusive
// binds succeed. Traffic on either queue still uses the same policy engine.
const TCPQueue uint16 = 102

func RunProtected(ctx context.Context, e *daemon.Engine, direction string, number uint16, ready func(context.Context, bool) error) error {
	pair := direction == "both" && number == 101 && e.TryOpening != nil && phasea.Live == nil &&
		os.Getenv("FLOWGATE_EXPERIMENTAL_RECEIVER") == "" && os.Getenv("FLOWGATE_EXPERIMENTAL_HANDOFF") == "" && os.Getenv("FLOWGATE_EXPERIMENTAL_UDP_RETRY") == ""
	return runConfigured(ctx, e, direction, number, false, pair, ready)
}

// Packet IDs are local to a netlink binding. Carry the original sink through
// lane changes, displacement, pending decisions and teardown. Never infer it
// from a mutable event, tuple or bare packet ID.
type queueBinding struct {
	nf          *nfqueue.Nfqueue
	number      uint16
	tcp         bool
	order       *socketgrant.QueueOrder
	health      *queuehealth.Session
	phaseItems  sync.Map
	selfUpdates sync.Map
	processor   *packetProcessor
	send        func(uint32, bool) error
	refused     func(uint8)
	mask        uint8 // read and written only by this serial receiver
}

// Only the primary sequence is comparable to the UDP publication fence.
func bindingOrder(order *socketgrant.QueueOrder, tcp bool) *socketgrant.QueueOrder {
	if tcp {
		return nil
	}
	return order
}

func runConfigured(ctx context.Context, e *daemon.Engine, direction string, number uint16, labMark, pair bool, ready func(context.Context, bool) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	copyRange := uint32(65535)
	if os.Getenv("FLOWGATE_EXPERIMENTAL_RECEIVER") == "1" {
		copyRange = queueHeaderBytes
	}
	open := func(number uint16) (*nfqueue.Nfqueue, error) {
		q, err := nfqueue.Open(&nfqueue.Config{NfQueue: number, MaxQueueLen: kernelQueueDepth, MaxPacketLen: copyRange, Copymode: nfqueue.NfQnlCopyPacket, Flags: nfqueue.NfQaCfgFlagConntrack, WriteTimeout: time.Second})
		if err == nil && copyRange != queueHeaderBytes {
			q.Con = sizedReceiver(q.Con)
		}
		return q, err
	}
	nf, err := open(number)
	if err != nil {
		return err
	}
	defer nf.Close()
	order := socketgrant.OrderFrom(ctx)
	health := e.QueueHealth.Start(number, direction)
	defer health.End()
	retained := &Retainer{diagnostic: health.Add, guard: e.RetainedSessionGuard}
	queueErrors := make(chan error, 1)
	fail := func(err error) {
		select {
		case queueErrors <- err:
		default:
		}
		cancel()
	}
	var selfFailures atomic.Uint64
	var selfFailureReason atomic.Pointer[string]
	selfFailure := func(health *queuehealth.Session, err error) {
		selfFailures.Add(1)
		health.Add(queuehealth.SelfTrackingFailure)
		reason := err.Error()
		selfFailureReason.Store(&reason)
	}
	var overloaded, expired, censusOverflow, displaced, receiveOverflow, missingTargets atomic.Uint64
	// Keep one bounded sample, without packet payload or an inferred owner. A
	// capacity rejection occurs before attribution and otherwise leaves no way
	// to distinguish a game's failed admission from unrelated background traffic.
	var overloadedSample atomic.Pointer[identity.Flow]
	var admissionLimits [32]atomic.Uint64
	workers := newPacketBatchLanes(AttributionWorkers, CensusWorkers, func(j packetJob, stopping, census bool) bool {
		return j.binding.processor.processStage(j, stopping, census)
	},
		func(jobs []packetJob, stopping, census bool) bool {
			return jobs[0].binding.processor.processBatch(jobs, stopping, census)
		}, func(p packetJob, cause rejectionCause) {
			health, processor := p.binding.health, p.binding.processor
			if processor.rejectPhase != nil {
				reason := "census_capacity"
				switch cause {
				case rejectShutdown:
					reason = "shutdown"
				case rejectAdmission:
					reason = "fairness_displacement"
				}
				processor.rejectPhase(p.id, reason)
			}
			if cause == rejectShutdown {
				health.Add(queuehealth.Shutdown)
				expired.Add(1)
			} else if cause == rejectAdmission {
				displaced.Add(1)
				health.Add(queuehealth.FairnessDisplacement)
			} else {
				censusOverflow.Add(1)
				health.Add(queuehealth.CensusCapacity)
			}
			p.binding.send(p.id, false)
		})
	workers.enableFirstProofHolding(e.QueuePolicyEpoch)
	workers.mu.Lock()
	workers.sessionObservation = e.NeedsUDPObservation
	workers.mu.Unlock()
	if e.TryOpening != nil && direction != "incoming" {
		// Let charged callers rendezvous even on a small CPU allocation.
		// Pacing can still lend the last turn to stalled openings.
		workers.mu.Lock()
		workers.synWidth = AttributionWorkers - 1
		workers.mu.Unlock()
	}
	var receiver *receiveSocket
	submit := workers.submitWait
	if copyRange == queueHeaderBytes {
		receiver = &receiveSocket{Conn: nf.Con, ctx: ctx, workers: workers, interrupt: make(chan struct{})}
		nf.Con = netlink.NewConn(receiver, nf.Con.PID())
		submit = workers.submitNow
		if identity.GroupedOpeningsEnabled() {
			// Let already-charged SYNs share a scan while keeping one worker
			// outside the normal opening target. The lane experiment also reserves that turn during stalls.
			workers.mu.Lock()
			workers.synWidth = AttributionWorkers - 1
			mode := os.Getenv("FLOWGATE_EXPERIMENTAL_LANES")
			workers.reserveMixed = mode == "reserved"
			workers.mixedLanes = mode == "1" || workers.reserveMixed
			workers.mu.Unlock()
		}
	}
	retryEnabled := order != nil && os.Getenv("FLOWGATE_EXPERIMENTAL_UDP_RETRY") == "1"
	var lastHandoff socketgrant.HandoffStats
	if order != nil {
		port := nf.Con.PID()
		if retryEnabled {
			order.EnableRetry(ctx, func() (uint32, bool) {
				row := sampleKernelQueue(number, port)
				if row == nil || ctx.Err() != nil {
					return 0, false
				}
				return row.Sequence, true
			})
			defer func() {
				order.Close()
				log.Printf("queue %d UDP handoff barriers %+v", number, order.Handoffs())
			}()
		} else {
			defer order.Close()
		}
		if receiver != nil || os.Getenv("FLOWGATE_EXPERIMENTAL_HANDOFF") == "1" {
			order.BindPressure(func(head uint32) bool {
				if ctx.Err() != nil {
					return false
				}
				row := sampleKernelQueue(number, port)
				workers.observeHandoff(head, row, time.Now())
				return row != nil && row.Sequence == head && ctx.Err() == nil
			})
		} else {
			order.Bind(func(head uint32) bool {
				return ctx.Err() == nil && checkQueueBinding(number, port, &head)
			})
		}
	}

	makeBinding := func(nf *nfqueue.Nfqueue, number uint16, order *socketgrant.QueueOrder, health *queuehealth.Session, tcp bool) *queueBinding {
		binding := &queueBinding{nf: nf, number: number, order: bindingOrder(order, tcp), health: health, tcp: tcp}
		order = binding.order
		phaseItems := &binding.phaseItems // Local to this NFQUEUE consumer, including retained packets.

		// valid reports whether a decided Allow may still be re-sent after a write
		// timeout; nil means no such evidence, so a retried Allow becomes Drop.
		submitVerdict := func(id uint32, allow bool, valid func() bool) (bool, error) {
			defer diagnostics.Begin(diagnostics.Verdict).End()
			var item *phasea.Item
			if phasea.Live != nil {
				if current, ok := phaseItems.LoadAndDelete(id); ok {
					item = current.(*phasea.Item)
				}
			}
			if item != nil && item.Held() {
				defer phasea.Live.Finish(item)
			}
			if item != nil && allow && (item.Ordinary() || item.Held()) && item.Issued != 0 {
				prior := valid
				valid = func() bool {
					return (prior == nil || prior()) && e.QueuePolicyEpoch() == item.ReleaseEpoch && time.Now().Before(item.ReleaseUntil)
				}
			}
			if item != nil && allow && (item.Reply || item.Ordinary() || item.Held()) && item.Issued == 0 {
				allow = false
			}
			if item != nil && item.Issued != 0 && (valid == nil || !valid() || !phasea.Live.Valid(item)) {
				allow = false
			}
			if allow && ctx.Err() != nil {
				health.Add(queuehealth.Shutdown)
				allow = false
			}
			var err error
			if update, ok := binding.selfUpdates.LoadAndDelete(id); ok && allow {
				if err = applySelfConnectUpdate(update.(netlink.Message)); err != nil {
					selfFailure(health, err)
					allow = false
				}
			}
			if allow && ctx.Err() != nil {
				health.Add(queuehealth.Shutdown)
				allow = false
			}
			send := func(allow bool) error {
				if allow && item != nil {
					priority := item.Original
					if item.Quarantined {
						priority |= phasea.ResumeOrdinary
					}
					if item.Issued != 0 {
						priority = item.Issued
					}
					return priorityVerdict(nf, number, id, priority)
				}
				if allow && labMark {
					return nf.SetVerdictWithOption(id, nfqueue.NfAccept, nfqueue.WithConnMark(Mark))
				} else if allow {
					return nf.SetVerdict(id, nfqueue.NfAccept)
				}
				return nf.SetVerdict(id, nfqueue.NfDrop)
			}
			keep := func() bool {
				return ctx.Err() == nil && valid != nil && valid() && (item == nil || item.Issued == 0 || phasea.Live.Valid(item))
			}
			allow, err = publishVerdict(send, allow, valid != nil, keep, func() { health.Add(queuehealth.VerdictWriteRetry) })
			if item != nil {
				if err != nil || !allow {
					phasea.Live.Cancel(item)
				} else if item.OriginCookie != 0 {
					phasea.Live.Sent(item)
				}
				phasea.Live.Outcome(item, allow, err)
			}
			if err != nil {
				health.Add(queuehealth.VerdictFailure)
				fail(err)
			}
			if err != nil {
				diagnostics.Count(diagnostics.VerdictError, 1)
			} else if allow {
				diagnostics.Count(diagnostics.VerdictAllow, 1)
			} else {
				diagnostics.Count(diagnostics.VerdictDrop, 1)
			}
			if order != nil {
				if err != nil {
					order.Abort()
				} else {
					order.Verdict(id, allow)
				}
			}
			return allow, err
		}
		verdictPacket := func(id uint32, allow bool) error {
			_, err := submitVerdict(id, allow, nil)
			return err
		}
		processor := packetProcessor{policyEpoch: e.QueuePolicyEpoch, batchObserve: e.PrepareUDPBatch, ctx: ctx, observe: e.Observe, tryObserve: e.TryObserve, retain: func(id uint32, size int, v daemon.Event) bool { return retained.add(binding, id, size, v) }, record: e.RecordPacketOutcome, verdict: submitVerdict, expired: &expired, diagnostic: health.Add}
		if phasea.Live != nil && direction == "both" && !labMark {
			processor.rejectPhase = func(id uint32, reason string) {
				if current, ok := phaseItems.Load(id); ok {
					current.(*phasea.Item).Refusal(reason)
				}
			}
			retained.admit = func(id uint32) bool {
				current, ok := phaseItems.Load(id)
				return ok && phasea.Live.Retain(current.(*phasea.Item))
			}
			retained.resolve = func(p held) string {
				if current, ok := phaseItems.Load(p.id); ok {
					item := current.(*phasea.Item)
					if item.Held() {
						return e.RetainedUDP(item, p.deadline)
					}
					if item.Ordinary() {
						return e.RetainedReceiver(item, p.event, p.fingerprint, p.deadline)
					}
				}
				return e.RetainedState(p.event, p.fingerprint)
			}
			processor.preparePhase = func(id uint32, v *daemon.Event, deadline time.Time) bool {
				current, ok := phaseItems.Load(id)
				if !ok {
					return false
				}
				item := current.(*phasea.Item)
				return e.PreparePhaseA(item, v, deadline)
			}
		}

		processor.decisionObserved = workers.noteInitialDecision
		binding.processor = &processor
		binding.send = verdictPacket
		binding.refused = func(mask uint8) { binding.mask = mask & 31; admissionLimits[binding.mask].Add(1) }
		return binding
	}
	primary := makeBinding(nf, number, order, health, false)
	workers.admissionRejected = primary.refused // single-reader experimental receiver
	var tcp *queueBinding
	var tcpKernel atomic.Pointer[queuehealth.KernelSample]
	if pair {
		secondary, openErr := open(TCPQueue)
		if openErr != nil {
			log.Printf("optional TCP queue unavailable, retaining single queue: %v", openErr)
		} else {
			defer func() {
				if tcp != nil {
					tcp.health.End()
					tcp.nf.Close()
				}
			}()
			session := e.QueueHealth.Start(TCPQueue, direction)

			session.GaugeSource(func() queuehealth.Gauges { return queuehealth.Gauges{Kernel: tcpKernel.Load()} })
			tcp = makeBinding(secondary, TCPQueue, order, session, true)
		}
	}
	// The shared attribution and retention ledgers are reported only on the primary.
	verdictPacket := primary.send
	// Sample outside both the status reader and the admission lock.
	var kernel atomic.Pointer[queuehealth.KernelSample]
	health.GaugeSource(func() queuehealth.Gauges {
		g := workers.healthGauges()
		g.Kernel = kernel.Load()
		g.RetainedPackets, g.RetainedBytes = retained.gauges()
		return g
	})
	var lastFirst firstProofCounters
	report := func() {
		if h := workers.firstProofStats(); h != lastFirst {
			lastFirst = h
			log.Printf("queue %d: first-proof holding admissions=%d reclaimed-denied-tails=%d bounds per-connection=32 packets/256KiB total=48 packets/1MiB; deadlines unchanged", number, h.Admitted, h.Displaced)
		}
		if n := selfFailures.Swap(0); n != 0 {
			reason := "unknown"
			if r := selfFailureReason.Load(); r != nil {
				reason = *r
			}
			log.Printf("queue %d: self-connection tracking failures %d: %s", number, n, reason)
		}
		if n := missingTargets.Swap(0); n != 0 {
			log.Printf("queue %d: %d stale verdict target acknowledgements; queued packet already removed (e.g. device down); own binding verified; continuing protection, no delivery inferred", number, n)
		}
		if n := receiveOverflow.Swap(0); n != 0 {
			log.Printf("queue %d: %d netlink receive overflow notifications; packets may have been dropped; continuing protection", number, n)
		}
		if n := displaced.Swap(0); n != 0 {
			log.Printf("queue %d: dropped %d packets: admission fairness displacement", number, n)
		}
		if n := censusOverflow.Swap(0); n != 0 {
			log.Printf("queue %d: dropped %d packets: census lane capacity exhausted", number, n)
		}
		if n := overloaded.Swap(0); n != 0 {
			if f := overloadedSample.Swap(nil); f != nil {
				log.Printf("queue %d: dropped %d packets: attribution capacity exhausted; sample %s %s %s -> %s (local -> remote; ownership not checked)", number, n, f.Protocol, f.Direction, f.Local, f.Remote)
			} else {
				log.Printf("queue %d: dropped %d packets: attribution capacity exhausted", number, n)
			}
		}
		var limits [32]uint64
		var limitTotal uint64
		for i := range admissionLimits {
			limits[i] = admissionLimits[i].Swap(0)
			limitTotal += limits[i]
		}
		if limitTotal != 0 {
			log.Printf("queue %d: admission rejection last-observed limit masks %v (bits endpoint=1 global=2 census=4 stopped=8 follower-headroom=16; 0=unclassified; overlapping conditions, not ownership or network-loss evidence)", number, limits)
		}
		if n := expired.Swap(0); n != 0 {
			log.Printf("queue %d: dropped %d packets: attribution deadline or shutdown", number, n)
		}
	}
	defer func() {
		cancel()
		workers.stop()
		if err := retained.Flush(time.Now(), e.RetainedState, verdictPacket, true); err != nil {
			log.Printf("queue %d: shutdown verdict: %v", number, err)
		}
		report()
	}()

	register := func(binding *queueBinding, split bool) error {
		nf, number, order, health, processor, verdictPacket := binding.nf, binding.number, binding.order, binding.health, binding.processor, binding.send
		var previousCallback time.Time // owned by the serial notification receiver
		return nf.RegisterWithErrorFunc(ctx, func(a nfqueue.Attribute) int {
			defer diagnostics.Begin(diagnostics.QueueCallback).End()
			if at := diagnostics.ObservationTime(); !at.IsZero() {
				diagnostics.Since(diagnostics.CallbackInterval, previousCallback)
				previousCallback = at
			}
			diagnostics.Count(diagnostics.Offered, 1)
			if a.PacketID == nil {
				return 0
			}
			if receiver != nil {
				receiver.last = *a.PacketID
			}
			if a.Payload != nil && ctx.Err() == nil {
				packetDirection := direction
				if direction == "both" {
					packetDirection = ""
					if a.Hook != nil {
						switch *a.Hook {
						case 1:
							packetDirection = "incoming"
						case 3:
							packetDirection = "outgoing"
						}
					}
				}
				parse := diagnostics.Begin(diagnostics.PacketParse)
				f, token, err := Parse(*a.Payload, packetDirection)
				size := len(*a.Payload)
				if err == nil && copyRange == queueHeaderBytes {
					size, err = packetCharge(*a.Payload, a.CapLen)
				}
				parse.End()
				if packetDirection != "incoming" && packetDirection != "outgoing" {
					err = fmt.Errorf("unsupported queue hook")
				}
				if err == nil && split && (f.Protocol == "tcp") != binding.tcp {
					err = fmt.Errorf("unexpected protocol on queue %d", number)
				}
				if err == nil {
					diagnostics.Count(diagnostics.Parsed, 1)
					if f.Protocol == "udp" {
						diagnostics.Count(diagnostics.ParsedUDP, 1)
					} else if f.Protocol == "tcp" {
						diagnostics.Count(diagnostics.ParsedTCP, 1)
					}
					if a.InDev != nil {
						f.Interface = *a.InDev
					}
					if packetDirection == "outgoing" && a.OutDev != nil {
						f = identity.WithQueueOutputInterface(f, *a.OutDev)
					}
					if order != nil {
						order.Enqueue(*a.PacketID, f)
					}
					if processor.preparePhase != nil && a.SkbPrio != nil {
						if item := phasea.Live.Capture(*a.PacketID, *a.SkbPrio, f, a.Timestamp); item != nil {
							binding.phaseItems.Store(*a.PacketID, item)
							if item.Reply {
								token = phasea.Reply
							} else if item.Response {
								token = phasea.OrdinaryReply
							}

						} else if f.Direction == "incoming" && f.Protocol == "udp" && phasea.ReceiverMark(*a.SkbPrio) {
							verdictPacket(*a.PacketID, false)
							return 0
						}
					}
					if selfConnect(f) {
						var raw []byte
						if a.Ct != nil {
							raw = *a.Ct
						}
						update, updateErr := selfConnectUpdate(f, raw)
						if updateErr != nil {
							// Keep ordinary attribution/prompt/logging when this optional
							// compatibility adjustment cannot be safely prepared.
							selfFailure(health, updateErr)
						} else {
							binding.selfUpdates.Store(*a.PacketID, update)
						}
					}
					if submit(ctx, packetJob{binding: binding, id: *a.PacketID, size: size, flow: f, token: token, deadline: time.Now().Add(AttributionTimeout)}) {
						diagnostics.Count(diagnostics.Admitted, 1)
						return 0
					}
					if processor.rejectPhase != nil {
						reason := "admission_capacity"
						if ctx.Err() != nil {
							reason = "shutdown"
						}
						processor.rejectPhase(*a.PacketID, reason)
					}
					diagnostics.Count(diagnostics.AdmissionRejected, 1)
					overloadedSample.CompareAndSwap(nil, &f)
					overloaded.Add(1)
					if ctx.Err() != nil {
						health.Add(queuehealth.Shutdown)
					} else {
						health.RejectAdmission(binding.mask)
					}
				} else {
					health.Add(queuehealth.ParseRejected)
				}
			} else if ctx.Err() != nil {
				health.Add(queuehealth.Shutdown)
			} else {
				health.Add(queuehealth.PayloadMissing)
			}
			if err := verdictPacket(*a.PacketID, false); err != nil {
				return -1
			}
			return 0
		}, func(err error) int {
			return receiveBoundQueueError(ctx, err, &receiveOverflow, fail, func() bool {
				return queueStillOwned(number, nf.Con.PID())
			}, func(c queuehealth.Cause) {
				health.Add(c)
				if c == queuehealth.VerdictTargetGone {
					missingTargets.Add(1)
				}
			})
		})

	}
	if tcp != nil {
		if err := register(tcp, true); err != nil {
			log.Printf("optional TCP queue bind failed, retaining single queue: %v", err)
			// Registration may fail after the exclusive bind but before
			// starting the receiver. Release it before single-queue cutover.
			tcp.health.End()
			closeErr := tcp.nf.Close()
			tcp = nil
			if closeErr != nil {
				return errors.Join(err, closeErr)
			}
		} else {
			workers.mu.Lock()
			workers.mixedLanes, workers.reserveMixed = true, true
			workers.mu.Unlock()
		}
	}
	if err := register(primary, tcp != nil); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ready(ctx, tcp != nil); err != nil {
		return err
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	reporting := time.NewTicker(time.Second)
	defer reporting.Stop()
	for {
		select {
		case <-ctx.Done():
			select {
			case err := <-queueErrors:
				return err
			default:
				return nil
			}
		case err := <-queueErrors:
			return err
		case <-reporting.C:
			row := sampleKernelQueue(number, nf.Con.PID())
			kernel.Store(row)
			if tcp != nil {
				tcpKernel.Store(sampleKernelQueue(tcp.number, tcp.nf.Con.PID()))
			}
			if retryEnabled {
				if row != nil {
					order.ObserveHead(row.Sequence)
				}
				if s := order.Handoffs(); s != lastHandoff {
					log.Printf("queue %d UDP barrier sample %+v", number, s)
					lastHandoff = s
				}
			}
			report()
		case now := <-ticker.C:
			if err := retained.Flush(now, e.RetainedState, verdictPacket, false); err != nil {
				return err
			}
		}
	}
}

// verdictWriteAttempts bounds how often one identical verdict is re-sent.
const verdictWriteAttempts = 4

// Self-connect preparation and phase handling can block after the worker
// decided. Recheck a worker's decision at the first write too. A retained
// decision without a validator was checked by Flush and is never retryable
// as Allow. Neither path can upgrade a Drop.
func publishVerdict(send func(bool) error, allow, guarded bool, valid func() bool, retried func()) (bool, error) {
	if allow && guarded && !valid() {
		allow = false
	}
	return retryVerdictWrite(send, allow, valid, retried)
}

// retryVerdictWrite re-sends the same verdict only when the netlink write
// deadline expired. The library arms the deadline immediately before the write,
// so a descheduled goroutine can miss it without the kernel receiving anything;
// the packet then remains queued and undecided, and repeating the identical
// verdict changes no permission. Any other error, or a timeout persisting for
// every bounded attempt, is returned to the existing fail-closed path.
//
// Before every retry a decided Allow must still be valid (queue alive, same
// policy epoch, packet and temporary-rule horizons not passed); otherwise the
// retry sends Drop. The returned bool is the verdict actually last sent.
func retryVerdictWrite(send func(bool) error, allow bool, valid func() bool, retried func()) (bool, error) {
	err := send(allow)
	for attempt := 1; err != nil && verdictWriteTimedOut(err) && attempt < verdictWriteAttempts; attempt++ {
		retried()
		if allow && !valid() {
			allow = false
		}
		err = send(allow)
	}
	return allow, err
}

func verdictWriteTimedOut(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

// ENOBUFS reports lost netlink messages, not loss of the queue binding. Continue
// draining; no missing packet is approved. Other receive failures remain fatal.
// After cancellation the library interrupts Receive with a past read deadline;
// that timeout is the requested shutdown, not a queue failure, and must not
// race a clean stop into a retained fail-closed table.
func receiveError(ctx context.Context, err error, overflow *atomic.Uint64, fail func(error)) int {
	if ctx.Err() != nil {
		return -1
	}
	if errors.Is(err, unix.ENOBUFS) {
		overflow.Add(1)
		return 0
	}
	fail(err)
	return -1
}
