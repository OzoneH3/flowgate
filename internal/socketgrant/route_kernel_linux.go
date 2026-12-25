//go:build socketprototype

package socketgrant

/*
#cgo pkg-config: libbpf libnftnl libmnl
#include "route_kernel.h"
#include <stdlib.h>
*/
import "C"
import (
	"embed"
	"errors"
	"fmt"
	"log"
	"sync"
	"syscall"
	"unsafe"
)

// The generated BPF skeleton lives outside this package, so cgo cannot
// see when its inputs change. Include them in the Go build cache key
// without linking a second copy into the daemon.
//
//go:embed bpf/*.c bpf/*.h
var _ embed.FS

// RoutedKernel is prepared for an already-owned private firewall chain. It does
// not establish chain ownership, install a hook, or track link generations. The
// protection-session coordinator must supply those before enabling this backend.
type RoutedKernel struct {
	mu         sync.Mutex
	p          *C.struct_fg_route_gate
	order      *QueueOrder
	orderError sync.Once
}

func OpenRoutedKernel(table, chain string) (*RoutedKernel, error) {
	if unsafe.Sizeof(Key{}) != 24 || unsafe.Sizeof(Value{}) != 16 {
		return nil, errors.New("socket gate ABI mismatch")
	}
	t, c := C.CString(table), C.CString(chain)
	defer C.free(unsafe.Pointer(t))
	defer C.free(unsafe.Pointer(c))
	var result C.int
	p := C.fg_route_open(t, c, &result)
	if p == nil {
		return nil, fmt.Errorf("route gate load: %w", code(result))
	}
	return &RoutedKernel{p: p}, nil
}

// AddInterface must only be called for a link instance whose identity is being
// monitored by the owning session, before the initial Epoch enables grants.
// Reusing a number after link replacement
// requires revocation and reconstruction, never this idempotent call alone.
func (k *RoutedKernel) AddInterface(ifindex uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return errors.New("route gate closed")
	}
	return code(C.fg_route_add(k.p, C.uint32_t(ifindex)))
}

// OrderedBy connects this session's queue before any grants are published.
func (k *RoutedKernel) OrderedBy(order *QueueOrder) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.order = order
	if order != nil {
		if !reviewedGraceKernel() {
			order.disableFence()
			log.Print("UDP acceleration requires a verified queue barrier on this kernel, retaining ordinary inspection")
			return
		}
		order.setRetry(k.reconsider)
		order.bindFence(networkGrace, k.finish)
	}
}

func (k *RoutedKernel) Put(key Key, v Value) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return errors.New("route gate closed")
	}
	var ordered C.int
	if k.order != nil {
		ordered = 1
	}
	if err := code(C.fg_route_put_ordered(k.p, unsafe.Pointer(&key), unsafe.Pointer(&v), ordered)); err != nil {
		return err
	}
	if k.order != nil {
		k.order.track(key, k.drain)
		k.drainLocked(key, nil)
	}
	return nil
}

// A late completion can only lift a scheduling barrier on the current
// kernel grant. It cannot issue, renew or recreate a permission.
func (k *RoutedKernel) drain(g *publication) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p != nil && k.order.current(g) {
		k.drainLocked(g.key, nil)
	}
}

func (k *RoutedKernel) reconsider(g *publication) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p != nil {
		k.drainLocked(g.key, g)
	}
}

func (k *RoutedKernel) drainLocked(key Key, expected *publication) {
	// Read the kernel's slow counter BEFORE proving drain. Another packet
	// choosing the queue in between keeps the counters unequal in BPF.
	var slow C.uint64_t
	if err := code(C.fg_route_slow(k.p, unsafe.Pointer(&key), &slow)); err != nil {
		// A completion can race deletion. Absence is an ordinary outcome.
		if errors.Is(err, syscall.ENOENT) {
			k.order.forget(key)
		} else {
			k.reportOrderError(err)
		}
		return
	}
	k.order.schedule(key, expected, uint64(slow))
}

func (k *RoutedKernel) finish(t fenceTicket) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil || !k.order.current(t.pub) {
		return
	}
	key := t.pub.key
	var expected *publication
	if t.retry {
		expected = t.pub
	}
	var err error
	k.order.publish(key, expected, func() barrierResult {
		slow := C.uint64_t(t.slow)
		rc := C.fg_route_drained(k.p, unsafe.Pointer(&key), slow)
		if rc == 2 {
			k.order.stats.FenceChanged++
			return barrierFailed
		}
		if rc == 1 {
			return barrierUnchanged
		}
		err = code(rc)
		if err != nil {
			return barrierFailed
		}
		return barrierWritten
	})
	if errors.Is(err, syscall.ESTALE) || errors.Is(err, syscall.ENOENT) {
		k.order.forget(key)
	} else if err != nil {
		k.reportOrderError(err)
	}
}

func (k *RoutedKernel) reportOrderError(err error) {
	k.orderError.Do(func() {
		log.Printf("UDP acceleration handoff failed, retaining ordinary inspection on the affected route: %v", err)
	})
}

func (k *RoutedKernel) Delete(key Key) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return errors.New("route gate closed")
	}
	if k.order != nil {
		k.order.forget(key)
	}
	return code(C.fg_route_delete(k.p, unsafe.Pointer(&key)))
}
func (k *RoutedKernel) Epoch(n uint64) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return errors.New("route gate closed")
	}
	if k.order != nil {
		k.order.invalidate(0)
	}
	return code(C.fg_route_epoch(k.p, C.uint64_t(n)))
}
func (k *RoutedKernel) Stats(key Key) (Stats, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out Stats
	if k.p == nil {
		return out, errors.New("route gate closed")
	}
	err := code(C.fg_route_stats(k.p, unsafe.Pointer(&key), unsafe.Pointer(&out)))
	return out, err
}
func (k *RoutedKernel) Totals() (Stats, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out Stats
	if k.p == nil {
		return out, errors.New("route gate closed")
	}
	err := code(C.fg_route_totals(k.p, unsafe.Pointer(&out)))
	return out, err
}
func (k *RoutedKernel) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return nil
	}
	if k.order != nil {
		k.order.invalidate(0)
	}
	if err := code(C.fg_route_close(k.p)); err != nil {
		return err
	}
	k.p = nil
	return nil
}

// CloseAfterTableDeletion rechecks exact rule absence in the kernel; a caller
// assertion alone cannot free the live owner after an epoch-write failure.
func (k *RoutedKernel) CloseAfterTableDeletion() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return nil
	}
	if k.order != nil {
		k.order.invalidate(0)
	}
	if err := code(C.fg_route_release_removed(k.p)); err != nil {
		return err
	}
	k.p = nil
	return nil
}

func (k *RoutedKernel) EmergencyDisable() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return nil
	}
	if k.order != nil {
		k.order.invalidate(0)
	}
	return code(C.fg_route_detach(k.p))
}

// RetireInterface disables only this instance's epoch. Its audited rule stays
// present, matching no packet. Index reuse remains queued until a new session.
func (k *RoutedKernel) RetireInterface(index uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.p == nil {
		return errors.New("route gate closed")
	}
	if k.order != nil {
		k.order.invalidate(index)
	}
	return code(C.fg_route_retire(k.p, C.uint32_t(index)))
}
