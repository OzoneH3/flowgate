//go:build socketprototype && linux && cgo

package phasea

/*
#cgo CFLAGS: -I${SRCDIR}/../../build/phase-a
#cgo LDFLAGS: -lbpf
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include "phase.skel.h"

// Keep links private to this process until the complete object manifest
// exists. A crash before publication releases every staged fd automatically.
static struct phase_gate *stage_gate(int first, int second) {
    struct phase_gate *s=phase_gate__open_and_load();
    if (!s) return NULL;
    int cg=open("/sys/fs/cgroup",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (cg<0) goto fail;
    s->links.send_gate=bpf_program__attach_cgroup(s->progs.send_gate,cg);
    if (!s->links.send_gate) goto fail;
    s->links.reply_gate=bpf_program__attach_cgroup(s->progs.reply_gate,cg);
    if (!s->links.reply_gate) goto fail;
    s->links.release_gate=bpf_program__attach_cgroup(s->progs.release_gate,cg);
    if (!s->links.release_gate) goto fail;
    s->links.wire_first=bpf_program__attach_tcx(s->progs.wire_first,first,NULL);
    if (!s->links.wire_first) goto fail;
    if (second) {
        s->links.wire_second=bpf_program__attach_tcx(s->progs.wire_second,second,NULL);
        if (!s->links.wire_second) goto fail;
    }
    close(cg);
    return s;
fail: {
    int saved=errno;
    if (cg>=0) close(cg);
    phase_gate__destroy(s);
    errno=saved;
    return NULL;
    }
}
static int stage_fd(struct phase_gate *s, const char* name) {
    int fd;
    if (!strcmp(name,"send_gate")) fd=bpf_link__fd(s->links.send_gate);
    else if (!strcmp(name,"reply_gate")) fd=bpf_link__fd(s->links.reply_gate);
    else if (!strcmp(name,"release_gate")) fd=bpf_link__fd(s->links.release_gate);
    else if (!strcmp(name,"wire_first")) fd=bpf_link__fd(s->links.wire_first);
    else if (!strcmp(name,"wire_second")) fd=s->links.wire_second ? bpf_link__fd(s->links.wire_second) : -1;
    else fd=bpf_object__find_map_fd_by_name(s->obj,name);
    if(fd<0) return -1;
    return fcntl(fd,F_DUPFD_CLOEXEC,3);
}
static int inspect_map(int fd, unsigned int k, unsigned int v) {
    struct bpf_map_info m={}; unsigned int n=sizeof(m);
    if (bpf_map_get_info_by_fd(fd,&m,&n)) return -errno;
    if (m.key_size!=k || m.value_size!=v) return -EINVAL;
    return m.id;
}
static int inspect_link(int fd, unsigned int kind, unsigned long long cgid, unsigned int *program) {
    struct bpf_link_info l={}; unsigned int n=sizeof(l);
    if (bpf_link_get_info_by_fd(fd,&l,&n)) return -errno;
    if(kind==BPF_TCX_INGRESS) {
        if(l.type!=BPF_LINK_TYPE_TCX || l.tcx.attach_type!=kind ||
           l.tcx.ifindex!=cgid || !l.prog_id) return -EINVAL;
    } else if (l.type!=BPF_LINK_TYPE_CGROUP || l.cgroup.attach_type!=kind ||
        l.cgroup.cgroup_id!=cgid || !l.prog_id) return -EINVAL;
    *program=l.prog_id;
    return l.id;
}
*/
import "C"

import (
	"crypto/sha256"
	"embed"
	"errors"

	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// The generated BPF skeleton lives outside this package, so cgo cannot
// see when its inputs change. Include them in the Go build cache key
// without linking a second copy into the daemon.
//
//go:embed bpf/*.c bpf/*.h
var _ embed.FS

type provider func(string) (int, error)

func pinFD(name string) (int, error) {
	path := C.CString(filepath.Join(pins, name))
	defer C.free(unsafe.Pointer(path))
	fd, err := C.bpf_obj_get(path)
	if fd < 0 {
		return -1, err
	}
	return int(fd), nil
}

type table[K, V any] struct{ fd int }

func (m *table[K, V]) open(name string, ids map[string]int, getFD provider) error {
	var k K
	var v V
	fd, err := getFD(name)
	if err != nil {
		return err
	}
	id := C.inspect_map(C.int(fd), C.uint(unsafe.Sizeof(k)), C.uint(unsafe.Sizeof(v)))
	if id <= 0 {
		syscall.Close(fd)
		return fmt.Errorf("invalid map %s (%d)", name, int(id))
	}
	ids[name] = int(id)
	m.fd = fd
	return nil
}
func (m table[K, V]) get(k K) (v V, ok bool) {
	rc, err := C.bpf_map_lookup_elem(C.int(m.fd), unsafe.Pointer(&k), unsafe.Pointer(&v))
	if rc != 0 && err != syscall.ENOENT {
		panic(fmt.Errorf("phase-a lookup fd %d: %w", m.fd, err))
	}
	return v, rc == 0
}
func (m table[K, V]) put(k K, v V, mode C.ulonglong) error {
	rc, err := C.bpf_map_update_elem(C.int(m.fd), unsafe.Pointer(&k), unsafe.Pointer(&v), mode)
	if rc != 0 {
		return err
	}
	return nil
}
func (m table[K, V]) remove(k K) error {
	rc, err := C.bpf_map_delete_elem(C.int(m.fd), unsafe.Pointer(&k))
	if rc != 0 && err != syscall.ENOENT {
		return err
	}
	return nil
}
func (m table[K, V]) keys() ([]K, error) {
	var keys []K
	var prev unsafe.Pointer
	for i := 0; i <= 32768; i++ {
		var k K
		rc, err := C.bpf_map_get_next_key(C.int(m.fd), prev, unsafe.Pointer(&k))
		if rc != 0 {
			if err == syscall.ENOENT {
				return keys, nil
			}
			return nil, err
		}
		keys = append(keys, k)
		prev = unsafe.Pointer(&k)
	}
	return nil, fmt.Errorf("unstable BPF iterator")
}
func (m table[K, V]) clear() error {
	keys, err := m.keys()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err = m.remove(k); err != nil {
			return err
		}
	}
	return nil
}

type maps struct {
	arrivals   table[receiptKey, arrival]
	ordinary   table[flow, sent]
	serial     table[uint32, sequence]
	recipients table[uint32, [2]uint64]
	wires      table[uint32, uint32]
	active     table[uint32, lease]
	pending    table[receiptKey, ticket]
	bindings   table[binding, pin]
	returns    table[conversation, reverse]
	health     table[uint32, health]
	denied     table[binding, uint64]
	audit      table[uint32, kernelEvent]
}

var linkKinds = map[string]int{
	"send_gate": C.BPF_CGROUP_INET_EGRESS, "reply_gate": C.BPF_CGROUP_INET_INGRESS,
	"release_gate": C.BPF_CGROUP_INET_SOCK_RELEASE,
	"wire_first":   C.BPF_TCX_INGRESS, "wire_second": C.BPF_TCX_INGRESS,
}

func targetID(name string, cgroup uint64, pair [2]string) (uint64, error) {
	if name != "wire_first" && name != "wire_second" {
		return cgroup, nil
	}
	dev := pair[0]
	if name == "wire_second" {
		dev = pair[1]
	}
	i, err := net.InterfaceByName(dev)
	if err != nil {
		return 0, err
	}
	return uint64(i.Index), nil
}

func (m *maps) inspect(getFD provider, pair [2]string) (map[string]int, error) {
	ids := map[string]int{}
	var st syscall.Stat_t
	if err := syscall.Stat("/sys/fs/cgroup", &st); err != nil {
		return nil, err
	}
	for _, name := range enrolledObjects(pair) {
		kind, link := linkKinds[name]
		if !link {
			continue
		}
		target, err := targetID(name, st.Ino, pair)
		if err != nil {
			return nil, err
		}
		fd, err := getFD(name)
		if err != nil {
			return nil, err
		}
		var program C.uint
		id := C.inspect_link(C.int(fd), C.uint(kind), C.ulonglong(target), &program)
		syscall.Close(fd)
		if id <= 0 {
			return nil, fmt.Errorf("unconfirmed gate %s (%d)", name, id)
		}
		ids[name] = int(id)
		ids[name+"_program"] = int(program)
	}
	for name, open := range map[string]func(string, map[string]int, provider) error{
		"arrivals": m.arrivals.open, "serial": m.serial.open, "recipients": m.recipients.open, "ordinary": m.ordinary.open,
		"wires": m.wires.open, "active": m.active.open, "pending": m.pending.open,
		"bindings": m.bindings.open, "returns": m.returns.open, "liveness": m.health.open,
		"denied": m.denied.open, "audit": m.audit.open,
	} {
		if err := open(name, ids, getFD); err != nil {
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
	}
	return ids, nil
}

// Installation, restart and removal must agree on every owned object. Each
// selected interface gets exactly one ingress hook. The cgroup gates and
// maps are common to the enrollment and never depend on the link count.
func enrolledObjects(pair [2]string) []string {
	names := []string{"send_gate", "reply_gate", "release_gate", "wire_first"}
	if pair[1] != "" {
		names = append(names, "wire_second")
	}
	return append(names, "arrivals", "recipients", "serial", "ordinary", "wires", "active", "pending", "bindings", "returns", "liveness", "denied", "audit")
}

func validInventory(pair [2]string, ids map[string]int) bool {
	expected := 0
	for _, name := range enrolledObjects(pair) {
		if ids[name] <= 0 {
			return false
		}
		expected++
		if _, link := linkKinds[name]; link {
			if ids[name+"_program"] <= 0 {
				return false
			}
			expected++
		}
	}
	return len(ids) == expected
}

func objectHash() (string, error) {
	var size C.size_t
	obj := C.phase_gate__elf_bytes(&size)
	if obj == nil || size == 0 || size > 1<<26 {
		return "", fmt.Errorf("invalid embedded gate object")
	}
	return fmt.Sprintf("%x", sha256.Sum256(C.GoBytes(unsafe.Pointer(obj), C.int(size)))), nil
}

func (m *maps) close() {
	for _, p := range []*int{&m.arrivals.fd, &m.recipients.fd, &m.serial.fd, &m.ordinary.fd, &m.wires.fd, &m.active.fd, &m.pending.fd, &m.bindings.fd, &m.returns.fd, &m.health.fd, &m.denied.fd, &m.audit.fd} {
		if *p > 0 {
			syscall.Close(*p)
		}
		*p = 0
	}
}

func stagePins(pair [2]string, save func(map[string]int) error) error {
	first, err := targetID("wire_first", 0, pair)
	if err != nil {
		return err
	}
	var second uint64
	if pair[1] != "" {
		second, err = targetID("wire_second", 0, pair)
		if err != nil {
			return err
		}
		if second == first {
			return errors.New("duplicate ingress target")
		}
	}
	s, err := C.stage_gate(C.int(first), C.int(second))
	if s == nil {
		return fmt.Errorf("stage gate: %w", err)
	}
	defer C.phase_gate__destroy(s)
	get := func(name string) (int, error) {
		n := C.CString(name)
		defer C.free(unsafe.Pointer(n))
		fd, err := C.stage_fd(s, n)
		if fd < 0 {
			return -1, fmt.Errorf("stage %s: %w", name, err)
		}
		return int(fd), nil
	}
	var tmp maps
	defer tmp.close()
	ids, err := tmp.inspect(get, pair)
	if err != nil {
		return err
	}
	if err = save(ids); err != nil {
		return err
	}
	if err = os.Mkdir(pins, 0700); err != nil {
		return err
	}
	for _, name := range enrolledObjects(pair) {
		fd, err := get(name)
		if err != nil {
			return err
		}
		path := C.CString(filepath.Join(pins, name))
		rc, err := C.bpf_obj_pin(C.int(fd), path)
		C.free(unsafe.Pointer(path))
		syscall.Close(fd)
		if rc != 0 {
			return fmt.Errorf("pin %s: %w", name, err)
		}

	}
	return nil
}

// Validate even a partial set against the pre-published kernel IDs. Never
// recursively remove a bpffs subtree or trust a pin name alone.
func checkPin(name string, ids map[string]int, pair [2]string) error {
	fd, err := pinFD(name)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	path := fmt.Sprintf("/proc/self/fdinfo/%d", fd)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	key := "map_id:"
	if k, link := linkKinds[name]; link {
		var st syscall.Stat_t
		if err := syscall.Stat("/sys/fs/cgroup", &st); err != nil {
			return err
		}
		kind := C.uint(k)
		target, err := targetID(name, st.Ino, pair)
		if err != nil {
			return err
		}
		var program C.uint
		id := C.inspect_link(C.int(fd), kind, C.ulonglong(target), &program)
		if id <= 0 || int(id) != ids[name] || int(program) != ids[name+"_program"] {
			return fmt.Errorf("unconfirmed gate owner: %s", name)
		}
		key = "link_id:"
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == key && ids[name] > 0 && fields[1] == fmt.Sprint(ids[name]) {
			return nil
		}
	}
	return fmt.Errorf("unexpected pinned object: %s", name)
}

func unpin(ids map[string]int, pair [2]string) error {
	entries, err := os.ReadDir(pins)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	found := map[string]bool{}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("unexpected symlink %s", e.Name())
		}
		known := false
		for _, name := range enrolledObjects(pair) {
			if name == e.Name() {
				known = true
			}
		}
		if !known {
			return fmt.Errorf("foreign object in gate directory: %s", e.Name())
		}
		if err = checkPin(e.Name(), ids, pair); err != nil {
			return err
		}
		found[e.Name()] = true
	}
	for _, name := range enrolledObjects(pair) {
		if found[name] {
			if err = checkPin(name, ids, pair); err != nil {
				return err
			}
			if err = os.Remove(filepath.Join(pins, name)); err != nil {
				return err
			}

		}
	}
	return os.Remove(pins)
}
