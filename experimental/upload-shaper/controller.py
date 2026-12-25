#!/usr/bin/env python3
"""M1 isolated, opt-in upload controller. Not wired into serve or the updater.
Socket binding is shaping accounting, NEVER permission authority.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from collections import Counter

MAX_APPS = 16
PER_APP = 1024
WINE_PER_APP = 64
WINE_TOTAL = 128
WINE_GROUP = 8
RESERVED = 64
MAX_BINDINGS = 2048  # Must match FG_MAX_BINDINGS in binding_limits.h.
MIN_RATE = 1_000_000
MAX_RATE = 1_000_000_000
# Reserved class minors in both trees (application ids are 1..MAX_APP_MINOR).
MAX_APP_MINOR = 0xffef
BUDGET_MINOR = 0xfff0
BYPASS_MINOR = 0xfff1
SPARSE_MINOR = 0xfff2
DEFAULT_MINOR = 0xfffe
# Traffic priority: provisional FlowGate constants (validated in the isolated
# guest only; not NetLimiter behaviour and not kernel requirements).
PRIORITIES = ('low', 'normal', 'high')
# Stable logical ranks in the controller protocol. Linux stores a leaf's
# active band separately from its configured prio until the queue drains.
# Keep one band and change the byte deficit refill used on every round.
HTB_PRIO = {'high': 0, 'normal': 1, 'low': 2}
# A one-MTU minimum is too small for aggregated packets. Keep the
# ratio while allowing low-ranked leaves to serve a short train.
SERVICE_QUANTA = (36, 12, 4)  # MTUs per service round, indexed by logical rank
FLOOR_PERCENT = {'low': 10, 'normal': 15, 'high': 20}
FLOOR_POOL = (3, 5)          # all floors together never exceed 60 % of the budget
MIN_FLOOR = 256_000
MIN_BUDGET = 16_000_000
MAX_BUDGET = 10_000_000_000


def priority(value):
    if value in (None, ''):
        return 'normal'
    if value not in PRIORITIES:
        raise ValueError('traffic priority must be low, normal or high')
    return value


def budget(value):
    if value in (None, 0):
        return 0
    if type(value) is not int or not MIN_BUDGET <= value <= MAX_BUDGET:
        raise ValueError('supported budget range: integer 16Mbit/s..10Gbit/s, or 0 for none')
    return value


def allocate(budget_bits, entries):
    """Pure deterministic floor allocation for ONE direction.

    entries: {key: (priority, cap)} for the configured population, including the
    aggregate default as ('normal', 0); cap 0 means uncapped. Returns
    {key: (floor, ceil, htb_prio)} with floor <= ceil = min(cap, budget) and
    sum(floor) <= 3/5 budget. Raises allocation_below_minimum rather than
    admitting a floor below MIN_FLOOR. Integer arithmetic only.
    """
    nominal = {k: min(budget_bits * FLOOR_PERCENT[prio] // 100, cap or budget_bits)
               for k, (prio, cap) in entries.items()}
    total = sum(nominal.values())
    pool = budget_bits * FLOOR_POOL[0] // FLOOR_POOL[1]
    out = {}
    for k in sorted(entries):
        prio, cap = entries[k]
        floor = nominal[k] if total <= pool else nominal[k] * pool // total
        if floor < MIN_FLOOR:
            raise ValueError('allocation_below_minimum')
        out[k] = (floor, min(cap or budget_bits, budget_bits), HTB_PRIO[prio])
    return out


def rate(value):
    if type(value) is not int or not MIN_RATE <= value <= MAX_RATE:
        raise ValueError('supported cap range: integer 1Mbit/s..1Gbit/s')
    return value


def rates(req):
    # Independent upload/download caps (absent/0 = none) plus one traffic
    # priority for both directions. At least one cap or a non-Normal priority.
    up, down = req.get('rate') or 0, req.get('download_rate') or 0
    prio = priority(req.get('priority'))
    if not up and not down and prio == 'normal':
        raise ValueError('upload/download rate or non-Normal traffic priority required')
    return (rate(up) if up else 0), (rate(down) if down else 0), prio


def zone_entry(e):
    zones = e.get('zones') or {}
    if not isinstance(zones, dict) or any(z not in ('local', 'internet') for z in zones):
        raise ValueError('invalid zone scope')
    out = {}
    for z, v in zones.items():
        if not isinstance(v, dict): raise ValueError('invalid zone setting')
        up, down = v.get('rate') or 0, v.get('download_rate') or 0
        entry = {'rate': rate(up) if up else 0, 'download_rate': rate(down) if down else 0}
        if 'priority' in v: entry['priority'] = priority(v['priority'])
        if not up and not down and 'priority' not in entry: raise ValueError('empty zone setting')
        out[z] = entry
    return out


def zone_tuples(entry, parent, capkey, budgeted):
    """Child floors share the parent's allocation; ceilings remain cumulative.
    An explicit Normal overrides inheritance. Unknown uses only all settings.
    HTB priority is a leaf parameter, never an interior scheduling guarantee.
    """
    zones = entry.get('zones', {})
    prios = {z: priority(zones.get(z, {}).get('priority', entry.get('priority'))) for z in ('', 'local', 'internet')}
    weights = {z: FLOOR_PERCENT[p] if budgeted else FLOOR_PERCENT['normal'] for z, p in prios.items()}
    total = sum(weights.values())
    out = {}
    for z in weights:
        ceiling = min(parent[1], zones.get(z, {}).get(capkey) or parent[1])
        floor = min(ceiling, parent[0] * weights[z] // total)
        if floor < MIN_FLOOR: raise ValueError('allocation_below_minimum')
        out[z] = (floor, ceiling, HTB_PRIO[prios[z]] if budgeted else 0)
    return out


def queue_bytes(bits, mtu, gso=0):
    # At most ~25 ms of qdisc bytes, subject to a two-MTU floor; not TCP send buffers.
    # With segmentation offload one skb may carry gso bytes of payload (64 KiB by
    # default). fq_codel's memory_limit counts skb truesize (payload plus page and
    # header overhead), so the floor reserves three superpackets' worth to make
    # room for at least two queued superpackets; the bound grows to 16
    # superpackets so a sustained cap is not starved by one skb. CoDel target/interval are congestion-control parameters, not a hard
    # latency bound. Superpacket serialization and socket buffering still
    # matter; see the documented supported-rate profile.
    floor = max(2 * mtu, 3 * gso)
    ceiling = max(262144, 16 * gso)
    return min(ceiling, max(floor, bits // 8 // 40))


def burst_bytes(bits, mtu, gso=0):
    # HTB token-bucket size: ~5 ms of rate, never below two MTUs, and with
    # segmentation never below one superpacket (gso_max_size). Tokens refill at
    # the configured rate; a superpacket larger than the accumulated tokens is
    # still dequeued once the bucket is non-negative and the deficit is repaid
    # before the next dequeue. The transient excess over the long-run rate is
    # therefore bounded by one bucket (burst) plus at most one superpacket, not
    # a renewed free allowance per interval.
    return max(2 * mtu, gso, bits // 8 // 200)


def structural(value):
    if isinstance(value, dict):
        return {k: structural(v) for k, v in value.items()
                if k not in ('refcnt', 'direct_packets_stat')}
    if isinstance(value, list):
        return [structural(v) for v in value]
    return value


class IncompleteTCBatch(RuntimeError):
    pass


def decode_tc_batch(text, count):
    """tc emits one JSON array per show command, not a single outer array."""
    decoder = json.JSONDecoder()
    rows = []
    rest = text.lstrip()
    while rest:
        value, end = decoder.raw_decode(rest)
        if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
            raise RuntimeError('invalid traffic-control batch output')
        rows.append(structural(value))
        if len(rows) > count:
            raise RuntimeError('extra traffic-control batch output')
        rest = rest[end:].lstrip()
    if len(rows) != count:
        raise IncompleteTCBatch('incomplete traffic-control batch output')
    return rows


# NETLINK_ROUTE UAPI: nlmsghdr, nlattr, tcmsg, and tc_htb_opt. Keep the
# kernel's exact options in the ownership record, including 64-bit rates,
# ratespec fields and buffer ticks. No conversion through tc's text printer.
NL_HEADER = struct.Struct('=IHHII')
NL_ATTR = struct.Struct('=HH')
TC_MESSAGE = struct.Struct('=B3xiIII')
HTB_PARAMETERS = struct.Struct('=BBHhHIBBHhHIIIIII')


def aligned_records(data, header):
    while data:
        if len(data) < header.size:
            raise RuntimeError('truncated traffic-control netlink header')
        fields = header.unpack_from(data)
        length = fields[0]
        stride = (length + 3) & ~3
        if not header.size <= length <= stride <= len(data):
            raise RuntimeError('invalid traffic-control netlink length')
        yield fields, data[header.size:length]
        data = data[stride:]


def tc_attributes(data, pad=None):
    attrs = {}
    for (_, kind), value in aligned_records(data, NL_ATTR):
        if kind == pad and not value:
            continue
        # Kernels may mark nested attributes, but these scalar values are
        # never in network byte order.
        kind &= ~0x8000
        if kind in attrs or kind & 0x4000:
            raise RuntimeError('ambiguous traffic-control netlink attributes')
        attrs[kind] = value
    return attrs


def tc_handle(value):
    return f'{value >> 16:x}:' + (f'{value & 0xffff:x}' if value & 0xffff else '')


def decode_tc_class(data, ifindex, stats=False):
    if len(data) < TC_MESSAGE.size:
        raise RuntimeError('truncated traffic-control class identity')
    family, device, handle, parent, info = TC_MESSAGE.unpack_from(data)
    if family != socket.AF_UNSPEC or device != ifindex or not handle:
        raise RuntimeError('unexpected traffic-control class identity')
    attrs = tc_attributes(data[TC_MESSAGE.size:], pad=9)  # TCA_PAD
    kind = attrs.get(1, b'')  # TCA_KIND
    if not re.fullmatch(rb'[A-Za-z0-9_]+\0', kind):
        raise RuntimeError('missing or invalid traffic-control class kind')
    row = {'class': kind[:-1].decode('ascii'), 'handle': tc_handle(handle)}
    if parent == 0xffffffff:  # TC_H_ROOT
        row['root'] = True
    else:
        row['parent'] = tc_handle(parent)
    if info:
        row['leaf'] = hex(info >> 16)
    if row['class'] != 'htb':
        # Any foreign class still reaches topology verification. fq_codel flow
        # buckets continue to be ignored by the same caller as with tc JSON.
        return row
    if set(attrs) - {1, 2, 3, 4, 5, 6, 7}:
        raise RuntimeError('unsupported HTB class attributes')
    options = tc_attributes(attrs.get(2, b''), pad=8)  # TCA_OPTIONS, TCA_HTB_PAD
    if set(options) - {1, 6, 7} or len(options.get(1, b'')) != HTB_PARAMETERS.size:
        raise RuntimeError('missing or unsupported HTB class options')
    parms = HTB_PARAMETERS.unpack(options[1])
    def rate(option, narrow):
        if option not in options:
            return narrow
        if len(options[option]) != 8:
            raise RuntimeError('invalid 64-bit HTB class rate')
        return struct.unpack('=Q', options[option])[0]
    actual_rate, actual_ceil = rate(6, parms[5]), rate(7, parms[11])
    if not 0 < actual_rate <= actual_ceil:
        raise RuntimeError('invalid HTB class rates')
    row.update(rate=actual_rate, ceil=actual_ceil, rate_spec=list(parms[:6]), ceil_spec=list(parms[6:12]),
               buffer_ticks=parms[12], cbuffer_ticks=parms[13], quantum=parms[14], level=parms[15])
    if not parms[15]:
        row['prio'] = parms[16]
    if stats:
        counters = tc_attributes(attrs[7], pad=6)  # TCA_STATS2, TCA_STATS_PAD
        byte_count, packet_count = struct.unpack_from('=QI', counters[1])  # TCA_STATS_BASIC
        if 8 in counters:  # TCA_STATS_PKT64
            packet_count, = struct.unpack('=Q', counters[8])
        qlen, backlog, drops, requeues, overlimits = struct.unpack('=IIIII', counters[3])
        row['stats'] = dict(bytes=byte_count, packets=packet_count, qlen=qlen,
                            backlog=backlog, drops=drops, requeues=requeues, overlimits=overlimits)
    return row


def rtnetlink_classes(dev, stats=False):
    """Fresh, bounded RTM_GETTCLASS dump. Any incomplete dump is unusable."""
    deadline = time.monotonic() + 3
    index = socket.if_nametoindex(dev)
    rows = {}
    total = 0
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as conn:
        conn.bind((0, 0))
        port, _ = conn.getsockname()
        payload = TC_MESSAGE.pack(socket.AF_UNSPEC, index, 0, 0, 0)
        conn.sendto(NL_HEADER.pack(NL_HEADER.size + len(payload), 42, 0x301, 1, port) + payload, (0, 0))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('traffic-control class dump deadline exceeded')
            conn.settimeout(remaining)
            data, _, flags, sender = conn.recvmsg(65536)
            total += len(data)
            if sender != (0, 0) or flags & socket.MSG_TRUNC or not data or total > 2 * 1024 * 1024:
                raise RuntimeError('invalid or oversized traffic-control class dump')
            done = False
            for (_, kind, flags, seq, pid), body in aligned_records(data, NL_HEADER):
                if done or seq != 1 or pid != port or flags & 0x10:  # NLM_F_DUMP_INTR
                    raise RuntimeError('interrupted or unrelated traffic-control class dump')
                if kind == 3 and len(body) == 4 and struct.unpack('=i', body)[0] == 0:  # NLMSG_DONE
                    done = True
                    continue
                if kind != 40 or not flags & 2:  # RTM_NEWTCLASS, NLM_F_MULTI
                    raise RuntimeError('unsuccessful traffic-control class dump')
                row = decode_tc_class(body, index, stats)
                if row['handle'] in rows:
                    raise RuntimeError('duplicate traffic-control class handle')
                rows[row['handle']] = row
            if done:
                if socket.if_nametoindex(dev) != index:
                    raise RuntimeError('interface changed during traffic-control class dump')
                return list(rows.values())


def reader_identity(st):
    if (not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022
            or not st.st_mode & 0o100):
        raise RuntimeError('invalid shaping reader file')
    return st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size


class KernelWorker:
    reader_pin = None

    def spawn(self):
        opts = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    bufsize=0, start_new_session=self.private_session)
        if self.reader_pin is None:
            return subprocess.Popen(self.command, **opts)
        # Compare the opened object and execute that very object. A package
        # replacement requires a new controller generation, never a retry.
        fd = os.open(self.command[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if reader_identity(os.fstat(fd)) != self.reader_pin:
                raise RuntimeError('shaping reader changed')
            return subprocess.Popen(self.command, executable=f'/proc/self/fd/{fd}',
                                    pass_fds=(fd,), **opts)
        finally:
            os.close(fd)

    """Private bounded RPC; completion is an explicit native success ACK."""
    def __init__(self, command, timeout=3, *, private_session=False):
        self.private_session = private_session
        self.timeout = timeout
        self.command = command
        self.process = None

    def close(self):
        p, self.process = self.process, None
        if p is None:
            return
        try:
            p.stdin.close()
        except BrokenPipeError:
            pass
        try:
            p.wait(timeout=.2)
        except subprocess.TimeoutExpired:
            # A stalled optional startup can have a loader child. The
            # unreaped session leader keeps its process group ID reserved.
            if self.private_session:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                p.kill()
            p.wait()
        p.stdout.close()

    def call(self, op, pin, *args):
        return self.exchange([(op, pin, *args)])[0]

    def exchange(self, requests):
        # Private serial workers still validate every line and emit one
        # completion marker per operation. Bound both pipe directions.
        if not 1 <= len(requests) <= 64:
            raise RuntimeError('invalid worker group')
        frames = []
        for request in requests:
            words = list(map(str, request))
            if any(not re.fullmatch(r'[A-Za-z0-9_./:-]+', w) for w in words):
                raise RuntimeError('invalid kernel worker argument')
            if len(requests) > 1 and words[0] not in ('exists', 'bind', 'retarget'):
                raise RuntimeError('unsupported worker group')
            frame = (' '.join(words) + '\n').encode()
            if len(frame) >= (65536 if words[0] == 'prove' else 1024):
                raise RuntimeError('kernel worker input bound')
            frames.append(frame)
        wire = b''.join(frames)
        deadline = time.monotonic() + self.timeout
        try:
            if self.process is None:
                self.process = self.spawn()
            p = self.process
            if len(wire) > 4096 or len(frames) > 1:
                # Larger than PIPE_BUF. Bound writing by the same RPC deadline.
                os.set_blocking(p.stdin.fileno(), False)
                with selectors.DefaultSelector() as sel:
                    sel.register(p.stdin, selectors.EVENT_WRITE)
                    while wire:
                        left = deadline - time.monotonic()
                        if left <= 0 or not sel.select(left):
                            raise RuntimeError('proof worker input deadline')
                        wire = wire[os.write(p.stdin.fileno(), wire):]
            elif p.poll() is not None or p.stdin.write(wire) != len(wire):
                raise RuntimeError('kernel worker exited or short write')
            data = b''
            results = []
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    if left <= 0 or not sel.select(left):
                        raise RuntimeError('kernel worker timed out')
                    part = os.read(p.stdout.fileno(), 65536)
                    if not part:
                        raise RuntimeError('kernel worker failed without completion')
                    data += part
                    if len(data) > 2 * 1024 * 1024:
                        raise RuntimeError('kernel worker output bound')
                    while b'\x1e' in data:
                        payload, ack = data.split(b'\x1e', 1)
                        if len(ack) < 3 and b'OK\n'.startswith(ack):
                            break
                        if not ack.startswith(b'OK\n'):
                            raise RuntimeError('invalid kernel worker completion')
                        results.append(payload.decode())
                        data = ack[3:]
                        if len(results) == len(frames):
                            if data:
                                raise RuntimeError('trailing worker output')
                            return results
        except BaseException:
            self.close()
            raise


NIC_TOPOLOGIES = ('single-queue-default-fq_codel', 'single-queue-default-pfifo_fast')
PFIFO_FAST_ROOT = {'kind': 'pfifo_fast', 'handle': '0:', 'root': True, 'options': {
    'bands': 3, 'priomap': [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1], 'multiqueue': False}}
DEFAULT_QDISC = Path('/proc/sys/net/core/default_qdisc')


def compatibility(link, topology, features=None, default_qdisc=None):
    """Pure, conservative preflight. A positive result is not activation consent."""
    reasons = []
    kind = link.get('linkinfo', {}).get('info_kind')
    veth = kind == 'veth'
    # netdevsim is the kernel's software NIC simulator: TSO/GSO capable, default
    # fq_codel root. It exists only when root loads it and is accepted so the
    # isolated guest can prove segmentation handling; it is not a host device class.
    nic = (not kind and link.get('link_type') == 'ether'
           and link.get('parentbus') in ('pci', 'virtio', 'netdevsim'))
    if not (veth or nic):
        reasons.append('device must be veth or a directly attached PCI/virtio Ethernet NIC')
    # Superpacket bound: the largest of the per-family GSO maxima and the TSO
    # maximum the link advertises (BIG TCP may raise the IPv6 value).
    gso = max([v for v in (link.get('gso_max_size'), link.get('gso_ipv4_max_size'), link.get('tso_max_size')) if isinstance(v, int)] or [0])
    if nic and not 1500 <= gso <= 262144:
        reasons.append('gso_max_size unavailable or outside the bounded queue model (1500..262144)')
    if not 576 <= link.get('mtu', 0) <= 9000:
        reasons.append('MTU outside bounded queue model')
    if nic and ('UP' not in link.get('flags', []) or 'LOWER_UP' not in link.get('flags', [])):
        reasons.append('NIC must be administratively up with carrier')
    if nic and (link.get('master') or link.get('xdp')):
        reasons.append('enslaved devices and XDP are unsupported')
    if nic and link.get('num_tx_queues') != 1:
        reasons.append('only one transmit queue is supported; mq is unsupported')
    if any(topology.get(k) for k in ('classes', 'egress', 'ingress', 'root_filters', 'class_filters')):
        reasons.append('foreign classes or filters present')
    q = topology.get('qdiscs', [])
    root = q[0] if len(q) == 1 else {}
    default = (root.get('kind') == 'fq_codel' and root.get('handle') == '0:'
               and root.get('root') is True and default_qdisc in (None, 'fq_codel'))
    # Only the kernel-created default root, never an administrator-created handle.
    # Exact restoration is verified after deletion; custom options are refused.
    options = root.get('options', {})
    expected = {'limit': 10240, 'flows': 1024, 'quantum': link.get('mtu', 0)+14,
                'target': 4999, 'interval': 99999, 'memory_limit': 33554432,
                'ecn': True, 'drop_batch': 64}
    default = default and options == expected
    pfifo = (root == PFIFO_FAST_ROOT and default_qdisc == 'pfifo_fast'
             and type(link.get('txqlen')) is int and link['txqlen'] > 0)
    if not ((veth and root.get('kind') == 'noqueue') or (nic and (default or pfifo))):
        reasons.append('requires a restorable kernel default fq_codel or pfifo_fast handle 0 (veth: noqueue)')
    segmentation = None
    if nic:
        if features is None:
            reasons.append('offload state unavailable')
        else:
            # Segmentation offloads may be on or off: sizing uses gso_max_size, which
            # bounds superpackets regardless of flags (explicit UDP_SEGMENT builds
            # them even with every offload off). Hardware TC offload could move
            # classification/scheduling out of the kernel path we verify: refused.
            # Explicit observed 'off' is required: a missing or unparsable flag is refused.
            if features.get('hw-tc-offload') != 'off':
                reasons.append('hw-tc-offload must report off; controller never changes offloads')
            flags = {k: features.get(k) for k in ('tcp-segmentation-offload', 'generic-segmentation-offload',
                                                  'tx-udp-segmentation', 'scatter-gather')}
            segmentation = {'offloads': flags, 'gso_max_size': gso, 'gso_max_segs': link.get('gso_max_segs'),
                            'profile': 'segmentation-capable' if 'on' in flags.values() else 'segmentation-off',
                            'superpacket_bytes': gso, 'burst_floor_bytes': gso, 'leaf_memory_floor_bytes': 3 * gso,
                            'superpacket_serialisation_ms_at_1mbit': gso * 8 // 1000,
                            'recommended_min_rate_bps': gso * 8 * 10,
                            'leaf_memory_ceiling_bytes': max(262144, 16 * gso),
                            'udp_segment': 'per-segment accounting: UDP packets queued to userspace for attribution are segmented before the egress hook'}
    layout = 'veth-noqueue' if veth else (
        'single-queue-default-pfifo_fast' if root.get('kind') == 'pfifo_fast' else 'single-queue-default-fq_codel')
    return {'supported': not reasons, 'topology': layout,
            'reasons': reasons, 'offloads': features, 'segmentation': segmentation,
            'default_qdisc_observed': default_qdisc, 'host_activation': False,
            'coverage': 'Partial: verified bound sockets only; first packets may escape'}


def parse_features(text):
    out = {}
    for line in text.splitlines():
        if ':' in line:
            key, value = line.strip().split(':', 1)
            value = value.strip().split()
            if value and value[0] in ('on', 'off'):
                out[key] = value[0]
    return out


def journal_empty(d, actual, pin_exists, boot, ns, index, dev):
    if pin_exists:
        return False
    previous_boot = d.get('boot_id') is not None and d['boot_id'] != boot
    if previous_boot:
        major = d.get('major')
        if type(major) is not int or not 0x100 <= major < 0xff00:
            return False
        prefix = f'{major:x}:'
        return not any(str(obj.get('handle', '')).startswith(prefix)
                       for obj in actual.get('qdiscs', []) + actual.get('classes', []))
    same_device = d.get('netns') == ns and d.get('ifindex') == index and d.get('interface') == dev
    return same_device and d.get('original') == actual


def validate_deployment_mode(parent, host_trial, current, uid):
    if uid != 0:
        raise ValueError('root required')
    if host_trial:
        if parent:
            raise ValueError('host-trial and lab parent namespace are mutually exclusive')
    elif not re.fullmatch(r'net:\[\d+\]', parent or '') or parent == current:
        raise ValueError('disposable child namespace or explicit host-trial startup opt-in required')

def validate_activation_topology(result, host_trial):
    if not result['supported']:
        raise ValueError('Unsupported: ' + '; '.join(result['reasons']))
    if host_trial and result['topology'] not in NIC_TOPOLOGIES:
        raise ValueError('Unsupported: host trial requires a direct single-queue NIC with a restorable default root')

MAX_RECORD = 65536
MAX_SETUP_LOG = 64 * (MAX_RECORD + 66)


def setup_frame(payload):
    # A complete, independently verifiable snapshot, never a relative delta.
    return hashlib.sha256(payload).hexdigest().encode() + b' ' + payload + b'\n'


def owner_record(raw):
    # Stable and legacy journals are single JSON objects. During initial
    # installation only, fsync each checkpoint on the same durable inode.
    if raw.startswith(b'{'):
        if len(raw) > MAX_RECORD:
            raise ValueError('oversized ownership record')
        return json.loads(raw)
    if len(raw) > MAX_SETUP_LOG:
        raise ValueError('oversized setup journal')
    previous = None
    # A torn final append has no newline. No operation depending on that
    # intent could have started before its successful sync.
    for frame in raw.split(b'\n')[:-1]:
        digest, sep, payload = frame.partition(b' ')
        if (not sep or len(payload) > MAX_RECORD or
                hashlib.sha256(payload).hexdigest().encode() != digest):
            raise ValueError('damaged ownership checkpoint')
        current = json.loads(payload)
        if current.get('pending_setup') is not True or (previous and
                current['token'] != previous['token']):
            raise ValueError('mixed setup generation')
        previous = current
    if not previous:
        raise ValueError('missing setup checkpoint')
    return previous


def limit_service_tree(tree, app, ceiling):
    """Keep the tighter aggregate ceiling until the selector move completes.
    Reserve the minimum in each service leaf before distributing the rest.
    """
    parent = app['minor']
    rate, old, rank = tree[parent]
    if old <= ceiling:
        return False
    leaves = [m for m in app['zone_minors'].values() if m in tree]
    rate = min(rate, ceiling)
    remaining = rate - len(leaves) * MIN_FLOOR
    if remaining < 0:
        raise RuntimeError('invalid transitional allocation')
    excess = sum(tree[m][0] - MIN_FLOOR for m in leaves)
    tree[parent] = rate, ceiling, rank
    for m in leaves:
        floor, limit, priority = tree[m]
        if excess > remaining:
            floor = MIN_FLOOR + (floor - MIN_FLOOR) * remaining // excess
        tree[m] = floor, min(limit, ceiling), priority
    return True


def stable_layout(classes, root):
    """Bound even intermediate observations while children are added/removed.
    This only selects filter query targets. Ownership still requires equality
    with the complete recorded topology, including all filter hooks.
    """
    if not re.fullmatch(r'[0-9a-f]{1,4}:', root):
        return False
    budget, bypass, default, sparse = (f'{root}{m:x}' for m in (
        BUDGET_MINOR, BYPASS_MINOR, DEFAULT_MINOR, SPARSE_MINOR))
    rows = {r.get('handle', ''): r for r in classes}
    if not {budget, bypass, default}.issubset(rows) or len(rows) != len(classes):
        return False
    for h, row in rows.items():
        if row.get('class') != 'htb':
            return False
        if h in (budget, bypass):
            if not row.get('root') and row.get('parent') != root:
                return False
        elif h in (default, sparse):
            if row.get('parent') != budget:
                return False
        elif (not re.fullmatch(root + r'[1-9a-f][0-9a-f]{0,3}', h)
              or int(h.split(':')[1], 16) > MAX_APP_MINOR):
            return False
    app = {h: r.get('parent') for h, r in rows.items()
           if h not in (budget, bypass, default, sparse)}
    count = {h: 0 for h, p in app.items() if p == budget}
    for p in app.values():
        if p != budget:
            if p not in count or count[p] >= 3:
                return False
            count[p] += 1
    # One admission unit for a flat parent with one leaf. A scoped
    # application costs four, including at a half-built two-leaf step.
    return sum(1 if n <= 1 else 4 for n in count.values()) <= MAX_APPS


def parents_for(classes, qdiscs, stable=False):
    # The optional sparse queue has its own class alongside the budget,
    # bypass and default. It does not consume an application class slot.
    reserved = (BUDGET_MINOR, BYPASS_MINOR, DEFAULT_MINOR, SPARSE_MINOR)
    if len(classes) > (2 if stable else 1) * MAX_APPS + len(reserved):
        raise RuntimeError('Unsupported: class inspection bound exceeded')
    parents = [c.get('handle', '') for c in classes]
    roots = [q.get('handle', '') for q in qdiscs if q.get('root') and q.get('kind') == 'htb']
    if len(roots) > 1:
        raise RuntimeError('Unsupported: multiple classful roots')
    if stable and len(classes) >= MAX_APPS + len(reserved):
        if not stable_layout(classes, roots[0] if roots else ''):
            raise RuntimeError('Unsupported: unexpected service leaf layout')
    elif len(classes) == MAX_APPS + len(reserved):
        # Only extend the previous inspection bound for the full sparse
        # layout. Still query every filter and verify the actual topology.
        root = roots[0] if roots else ''
        required = {f'{root}{minor:x}' for minor in reserved}
        if (not re.fullmatch(r'[0-9a-f]{1,4}:', root) or not required.issubset(parents) or
                any(c.get('class') != 'htb' for c in classes) or
                any(not re.fullmatch(root + r'[1-9a-f][0-9a-f]{0,3}', h) or
                    int(h.split(':')[1], 16) > MAX_APP_MINOR for h in parents if h not in required)):
            raise RuntimeError('Unsupported: unexpected full class layout')
    # TC_H_ROOT and an HTB major parent are distinct filter hooks.
    # Inspect both; a filter at major: is not reported by `show root`.
    parents += [p for p in roots if p not in parents]
    if (any(not re.fullmatch(r'[0-9a-fA-F]+:[0-9a-fA-F]*', p) for p in parents)
            or len(set(parents)) != len(parents)):
        raise RuntimeError('Unsupported: unrecognized class identity')
    return parents

class AdapterUnavailable(RuntimeError):
    pass


# RTM_GETLINK single-object response. Read anew for every verification.
# Creation, recovery and teardown retain the full iproute2 observations.
LINK_MESSAGE = struct.Struct('=BxHiII')
LINK_FIELDS = ('ifindex', 'address', 'parentbus', 'parentdev', 'link_type', 'mtu',
               'num_tx_queues', 'gso_max_size', 'gso_ipv4_max_size', 'tso_max_size')


def decode_link(data, dev, index, port):
    rows = list(aligned_records(data, NL_HEADER))
    if len(rows) != 1:
        raise RuntimeError('ambiguous adapter observation')
    (_, kind, flags, seq, pid), body = rows[0]
    if (kind, flags, seq, pid) != (16, 0, 1, port) or len(body) < LINK_MESSAGE.size:
        raise RuntimeError('invalid adapter response')
    _, hwtype, observed, bits, _ = LINK_MESSAGE.unpack_from(body)
    attrs = tc_attributes(body[LINK_MESSAGE.size:])

    def string(raw):
        if not raw.endswith(b'\0') or b'\0' in raw[:-1]:
            raise RuntimeError('invalid adapter string')
        return raw[:-1].decode('utf-8', 'strict')

    if (hwtype != 1 or observed != index or string(attrs.get(3, b'')) != dev
            or len(attrs.get(1, b'')) != 6):
        raise RuntimeError('adapter identity changed')
    row = dict(ifname=dev, ifindex=index, link_type='ether', address=attrs[1].hex(':'),
               flags=[name for mask, name in ((1, 'UP'), (65536, 'LOWER_UP')) if bits & mask])
    for key, name in ((4, 'mtu'), (13, 'txqlen'), (31, 'num_tx_queues'), (41, 'gso_max_size'),
                      (59, 'tso_max_size'), (63, 'gso_ipv4_max_size')):
        if key in attrs:
            if len(attrs[key]) != 4:
                raise RuntimeError('invalid adapter scalar')
            row[name] = struct.unpack('=I', attrs[key])[0]
    for key, name in ((20, 'ifalias'), (56, 'parentdev'), (57, 'parentbus')):
        if key in attrs:
            row[name] = string(attrs[key])
    if 18 in attrs:
        info = tc_attributes(attrs[18])
        if 1 in info:
            row['linkinfo'] = {'info_kind': string(info[1])}
    return row


def observed_link(dev, index):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as conn:
        conn.bind((0, 0))
        port, _ = conn.getsockname()
        conn.settimeout(3)
        body = LINK_MESSAGE.pack(socket.AF_UNSPEC, 0, index, 0, 0)
        conn.sendto(NL_HEADER.pack(NL_HEADER.size + len(body), 18, 1, 1, port) + body, (0, 0))
        data, _, flags, sender = conn.recvmsg(65536)
        if sender != (0, 0) or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise RuntimeError('incomplete adapter observation')
        return decode_link(data, dev, index, port)


ROUTE_HEADER = struct.Struct('=8BI')


def selected_route(data, seq, port, local, remote):
    # Accept only one complete unicast RTM_NEWROUTE for this exact query.
    # Extended, multipart or ambiguous replies take the ordinary ip path.
    head, body = next(aligned_records(data, NL_HEADER))
    if head != (len(data), 24, 0, seq, port) or len(body) < ROUTE_HEADER.size:
        raise RuntimeError('unexpected route response')
    family, dstlen, srclen, _, _, _, _, kind, _ = ROUTE_HEADER.unpack_from(body)
    af = socket.AF_INET if local.version == 4 else socket.AF_INET6
    if (family, dstlen, srclen, kind) != (af, local.max_prefixlen, local.max_prefixlen, 1):
        raise RuntimeError('incomplete unicast route')
    attrs = tc_attributes(body[ROUTE_HEADER.size:])
    if (attrs.get(1) != remote.packed or attrs.get(2) != local.packed or
            len(attrs.get(4, b'')) != 4 or 9 in attrs):
        raise RuntimeError('ambiguous route')
    return struct.unpack('=I', attrs[4])[0]


def route_batch(pairs, commands):
    # One fresh RTM_GETROUTE per socket, including repeated destinations.
    # Never carry a response, socket or ownership result into another group.
    try:
        until = time.monotonic() + 1
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as conn:
            conn.bind((0, 0))
            port, _ = conn.getsockname()
            indices = []
            for seq, (local, remote) in enumerate(pairs, 1):
                if local.version != remote.version or time.monotonic() >= until:
                    raise RuntimeError('unsupported route batch')
                af = socket.AF_INET if local.version == 4 else socket.AF_INET6
                bits = local.max_prefixlen
                body = ROUTE_HEADER.pack(af, bits, bits, 0, 0, 0, 0, 0, 0)
                for key, addr in ((1, remote), (2, local)):
                    body += NL_ATTR.pack(4 + len(addr.packed), key) + addr.packed
                conn.settimeout(max(.001, until - time.monotonic()))
                conn.sendto(NL_HEADER.pack(16 + len(body), 26, 1, seq, port) + body, (0, 0))
                data, _, flags, sender = conn.recvmsg(65536)
                if sender != (0, 0) or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                    raise RuntimeError('incomplete route response')
                indices.append(selected_route(data, seq, port, local, remote))
            return indices
    except (OSError, RuntimeError, StopIteration):
        return subprocess.run(['ip', '-j', '-batch', '-'], input=''.join(commands),
                              text=True, capture_output=True, timeout=3)


def maintenance_wait(last, now):
    # IPC remains interruptible. The next verification is due one second
    # after the last completed pass, regardless of earlier IPC wakeups.
    return max(0., min(1., last + 1 - now))


class Controller:
    stable_leaves = False
    service_inspection = False
    service_drain_timeouts = 0

    def filter_parents(self, classes, qdiscs):
        return parents_for(classes, qdiscs, self.service_inspection)

    def __init__(self, args):
        self.args = args
        # A previous generation can require more inspection even when the
        # new one did not opt in. Never infer activation from a journal.
        inspect_new = (
            os.environ.get('FLOWGATE_EXPERIMENTAL_SHAPING_STABLE_LEAVES') == '1'
            and os.environ.get('FLOWGATE_EXPERIMENTAL_SHAPING_RETARGET') == '1'
            and not getattr(args, 'host_trial', False))
        self.dev = args.interface
        self.base = Path(args.helpers).resolve()
        self.state = Path(args.state).absolute()
        self.ns = os.readlink('/proc/self/ns/net')
        validate_deployment_mode(args.lab_parent_netns, getattr(args, 'host_trial', False), self.ns, os.geteuid())
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', self.dev):
            raise ValueError('invalid interface')
        self.state.mkdir(mode=0o700, parents=False, exist_ok=True)
        for p in [self.state, *self.state.parents]:
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise ValueError('state requires root-owned non-writable ancestors')
        if self.state.stat().st_mode & 0o777 != 0o700:
            raise ValueError('private state directory mode0700 required')
        self.lock = os.open(self.state / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.manifest = self.state / 'owner.json'
        try:
            self.link = self.get_link()
        except RuntimeError:
            if getattr(args, "resume_generation", "") or not self.manifest.exists():
                raise
            try:
                self.retire_missing_adapter()
            finally:
                if getattr(self, 'kernel_worker', None):
                    self.kernel_worker.close()
            if getattr(args, 'cleanup_only', False):
                self.closed = True
                return
            raise RuntimeError('Adapter removed. Owned resources retired. Select a verified adapter before restarting shaping.')
        self.index = self.link['ifindex']
        self.mtu = self.link['mtu']
        self.apps = {}
        self.bindings = {}
        self.next_minor = 1
        # Session-scoped traffic policy: configured population, per-direction
        # budgets (0 = none, legacy recipe) and applied class tuples.
        self.policy_apps = {}
        self.budgets = {'ul': 0, 'dl': 0}
        self.applied_budget = {'ul': 0, 'dl': 0}
        self.class_state = {'ul': {}, 'dl': {}}
        self.partial = []
        self.applying = True
        self.closed = False
        self.fault = None
        # Observation record of the last SUCCESSFUL verification (any caller): start anchor,
        # published only on success. Status reads report it and never refresh it.
        self.verified_at = None
        self.verifications = 0
        self.status_reports = 0
        self.manifest = self.state / 'owner.json'
        resume = getattr(args, 'resume_generation', '')
        if resume or self.manifest.exists():
            try:
                self.reconcile()
            finally:
                if getattr(self, 'kernel_worker', None):
                    self.kernel_worker.close()
        if getattr(args, 'cleanup_only', False):
            self.closed = True
            return
        self.service_inspection = inspect_new
        before = self.topology()
        self.compatibility = self.preflight(before)
        validate_activation_topology(self.compatibility, getattr(args, 'host_trial', False))
        self.original = before
        self.restore_txqlen = self.link['txqlen'] if self.compatibility['topology'] == 'single-queue-default-pfifo_fast' else None
        self.class_source = getattr(self, 'class_source', 'tc')
        self.token = secrets.token_hex(16)
        self._setup_file = None
        self.major = 0x100 + secrets.randbelow(0xfe00)
        # Download adapter: one owned IFB per generation with its own HTB major.
        self.dl_major = ((self.major - 0x100 + 1 + secrets.randbelow(0xfdff)) % 0xfe00) + 0x100
        self.ifb = 'fgdl' + self.token[:8]
        self.ifb_index = None
        if subprocess.run(['ip', '-j', 'link', 'show', 'dev', self.ifb], capture_output=True, timeout=3).returncode == 0:
            raise ValueError('Unsupported: owned IFB name already exists')
        self.pin = Path('/sys/fs/bpf') / ('fg-m1-' + self.token)
        self.pin.mkdir(mode=0o700)
        self.expected = before
        self.pending_setup = True
        self.setup_step = None
        self.setup_tc_intent = None
        self.setup_templates = {}
        self.ifb_detail_expected = None  # new generation, never inherit reconciled queues
        self.ids = None
        self.save()  # journal intent before any kernel object creation
        try:
            features = self.k('load', str(self.base / 'classify.bpf.o'))
            self.sparse_upload = (features or '').strip() == 'sparse-upload-v1'
            self.ids = json.loads(self.k('ids'))
            self.save()
            # Check for foreign hooks before changing the root. No application
            # bindings or budget flags are set at this point.
            self.verify()
            self.tcx = self.attach_links()
            default_options = ['limit', '128', 'memory_limit', '65536', 'flows', '128'] if self.compatibility['topology'] == 'veth-noqueue' else []
            self.defer_upload = self.prepare_download_only(default_options)
            if not self.defer_upload:
                self.install_upload(default_options)
            if not self.tcx:
                self.mutate('qdisc', 'add', 'dev', self.dev, 'clsact')
                self.mutate('filter', 'add', 'dev', self.dev, 'egress', 'pref', '10000', 'handle', '1', 'bpf', 'da', 'pinned', str(self.pin / 'program'))
            # Ingress adapter: owned IFB (journalled name before creation), its own
            # HTB tree, then the ingress redirect program. Only bound packets are
            # redirected; everything else never touches the IFB.
            self.link_mutate('add', self.ifb, 'address', self.ifb_address(), 'type', 'ifb')
            self.link_mutate('set', self.ifb, 'alias', 'flowgate:' + self.token)
            self.link_mutate('set', self.ifb, 'mtu', str(self.mtu))
            self.link_mutate('set', self.ifb, 'up')
            self.mutate('qdisc', 'add', 'dev', self.ifb, 'root', 'handle', self.dl_handle(), 'htb', 'default', f'{BYPASS_MINOR:x}')
            for minor, parent in ((BUDGET_MINOR, self.dl_handle()), (BYPASS_MINOR, self.dl_handle()), (DEFAULT_MINOR, self.dl_handle(BUDGET_MINOR))):
                self.mutate('class', 'add', 'dev', self.ifb, 'parent', parent, 'classid', self.dl_handle(minor), 'htb', 'rate', '100gbit', 'ceil', '100gbit', 'quantum', str(self.mtu))
            self.mutate('qdisc', 'add', 'dev', self.ifb, 'parent', self.dl_handle(0xfffe), 'handle', 'fffe:', 'fq_codel', *default_options)
            self.k('download', str(self.dl_major), str(self.ifb_index), '0')
            if not self.tcx:
                self.mutate('filter', 'add', 'dev', self.dev, 'ingress', 'pref', '10000', 'handle', '2', 'bpf', 'da', 'pinned', str(self.pin / 'ingress'))
            self.pending_setup = False
            self.save()
            self.default_leaf_options = {'ul': default_options, 'dl': default_options}
            # Negotiate once against the original representation. Never
            # switch readers on a failed live verification.
            self.direct_links = self.supports_link_reader()
            self.applying = False
            self.last_tick = 0.0
            self.retarget = False
            if (os.environ.get('FLOWGATE_EXPERIMENTAL_SHAPING_RETARGET') == '1'
                    and not getattr(args, 'host_trial', False)):
                try:
                    self.retarget = self.k('retarget-version').strip() == 'retarget-v1'
                except RuntimeError:
                    pass  # Older helper. Never switch modes during a live edit.
            self.recover_readers = (
                os.environ.get('FLOWGATE_EXPERIMENTAL_SHAPING_READERS') == '1'
                and not getattr(args, 'host_trial', False))
            if self.recover_readers:
                self.reader_pin = reader_identity(os.lstat(self.base / 'probe'))
            self.stable_leaves = self.service_inspection and self.retarget
            if (os.environ.get('FLOWGATE_EXPERIMENTAL_SHAPING_ITERATOR') == '1'
                    and not getattr(args, 'host_trial', False)):
                self.proof_worker = self.start_proof_worker(iterator=True)
        except BaseException:
            # Reconciliation only removes objects matching the durable identity.
            # An interrupted mutation not represented in the journal refuses takeover.
            self.fault = 'startup incomplete; leases expire, inspect journal'
            if getattr(self, 'kernel_worker', None):
                self.kernel_worker.close()
            raise

    def call(self, *args):
        p = subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=3)
        if p.returncode:
            raise RuntimeError(' '.join(map(str, args))[:256] + ': ' + (p.stderr.strip()[:1024] or 'helper failed'))
        if len(p.stdout) > 2 * 1024 * 1024:
            raise RuntimeError('bounded helper output exceeded')
        return p.stdout

    def upload_setup(self, options):
        yield ('qdisc', 'replace' if self.compatibility['topology'] != 'veth-noqueue' else 'add',
               'dev', self.dev, 'root', 'handle', self.handle(), 'htb', 'default', f'{BYPASS_MINOR:x}')
        for minor, parent in ((BUDGET_MINOR, self.handle()), (BYPASS_MINOR, self.handle()), (DEFAULT_MINOR, self.handle(BUDGET_MINOR))):
            yield ('class', 'add', 'dev', self.dev, 'parent', parent, 'classid', self.handle(minor),
                   'htb', 'rate', '100gbit', 'ceil', '100gbit', 'quantum', str(self.mtu))
        yield ('qdisc', 'add', 'dev', self.dev, 'parent', self.handle(DEFAULT_MINOR),
               'handle', 'fffe:', 'fq_codel', *options)

    @classmethod
    def isolated_templates(cls, parent, dev, mtu, source, commands):
        # Called in a throwaway network namespace. No aliases, pins or
        # persistent resources. Never mutate a device in the parent.
        if os.readlink('/proc/self/ns/net') == parent or socket.if_nameindex() != [(1, 'lo')]:
            raise RuntimeError('missing isolated setup namespace')
        model = object.__new__(cls)
        model.class_source = source
        model.call('ip', 'link', 'add', dev, 'mtu', mtu, 'type', 'ifb')
        templates = {}
        for command in commands:
            actual = command.copy()
            if actual[1] == 'replace':
                actual[1] = 'add'
            model.call('tc', *actual)
            templates[model.setup_queue_key(tuple(actual))] = {
                'command': command, 'after': model.detailed_queues(dev)}
        return templates

    def prepare_download_only(self, options):
        if not self.tcx:
            return False
        commands = list(self.upload_setup(options))
        args = [self.ns, self.dev, self.mtu, self.class_source, commands]
        # An independent device supplies the same detailed kernel templates as
        # the physical upload tree. Each real IFB mutation still requires an
        # exact journalled before/after pair and fresh readback.
        program = ("import json,runpy,sys; "
                   "c=runpy.run_path(sys.argv[1])['Controller']; "
                   "print(json.dumps(c.isolated_templates(*json.loads(sys.argv[2]))))")
        try:
            templates = json.loads(self.call('unshare', '--net', sys.executable, '-I', '-B', '-c',
                                             program, __file__, json.dumps(args)))
            if not isinstance(templates, dict) or set(templates) != {self.setup_queue_key(c) for c in commands}:
                return False
        except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError):
            return False
        self.setup_templates = templates
        return True

    def install_upload(self, options):
        self.k('init', str(self.major))
        for command in self.upload_setup(options):
            self.mutate(*command)
        self.defer_upload = False

    def require_upload(self):
        # Re-enter the normal setup journal for the first upload policy. Keep
        # the existing IFB, download classes, cookies and rate state intact.
        self.verify()
        self.ifb_detail_expected = self.detailed_queues(self.ifb)
        self.pending_setup = True
        self.save()
        self.install_upload(self.default_leaf_options['ul'])
        self.pending_setup = False
        self.save()

    def attach_links(self):
        # The worker acquires both links or exits, dropping even a partial pair.
        # Only explicit pre-attach lack of kernel support allows legacy setup.
        mode = self.k('tcx-start', self.index, self.ids['program'], self.ids['ingress']).strip()
        if mode not in ('tcx', 'legacy'):
            raise RuntimeError('invalid classifier attachment result')
        return mode == 'tcx'

    def check_links(self, release=False):
        if getattr(self, 'tcx', False):
            if self.k('tcx-stop' if release else 'tcx-check').strip() != 'tcx':
                raise RuntimeError('classifier links changed')
            if release:
                self.tcx = False

    def k(self, op, *args):
        if op not in ('tcx-start', 'tcx-check', 'tcx-stop', 'ids', 'beat', 'health', 'stats', 'bind', 'bind-until', 'retarget', 'del'):
            return self.call(self.base / 'kernel', op, self.pin, *args)
        if getattr(self, 'kernel_worker', None) is None:
            self.kernel_worker = KernelWorker([str(self.base / 'kernel'), 'serve'])
        return self.kernel_worker.call(op, self.pin, *args)

    def supports_link_reader(self):
        try:
            link = observed_link(self.dev, self.index)
            ifb = observed_link(self.ifb, self.ifb_index)
            return (all(link.get(k) == self.link.get(k) for k in (*LINK_FIELDS, 'txqlen'))
                    and self.ifb_identity_matches(ifb) and 'UP' in ifb['flags'])
        except (RuntimeError, ValueError, OSError):
            return False

    def get_link(self):
        try:
            return json.loads(self.call('ip', '-d', '-j', 'link', 'show', 'dev', self.dev))[0]
        except RuntimeError as err:
            raise AdapterUnavailable(f'Adapter {self.dev} unavailable: {err}') from err

    def new_reader(self, command, **opts):
        worker = KernelWorker(command, **opts)
        worker.reader_pin = getattr(self, 'reader_pin', None)
        return worker

    def check_reader(self, name):
        # Only replace an *idle* read-only helper killed between commands.
        # A partial response, timeout, protocol error or a kernel worker
        # death still aborts the transaction. No command is ever replayed.
        if not getattr(self, 'recover_readers', False):
            return
        if name not in ('proof_worker', 'socket_worker'):
            raise RuntimeError('invalid reader')
        worker = getattr(self, name, None)
        if worker is None or worker.process is None or worker.process.poll() != -signal.SIGKILL:
            return
        now = time.monotonic()
        if now - getattr(self, 'last_reader_restart', -60) < 60:
            raise RuntimeError('read worker restart limit')
        self.last_reader_restart = now
        worker.close()
        if name == 'proof_worker':
            iterator = self.proof_source == 'iterator_with_proc_fallback'
            self.proof_tables = None
            self.proof_worker = self.start_proof_worker(iterator)
            if iterator and self.proof_source != 'iterator_with_proc_fallback':
                raise RuntimeError('proof worker restart readiness failed')
        else:
            self.socket_worker = self.new_reader([str(self.base / 'probe'), 'serve-sockets'])
        self.reader_restarts = getattr(self, 'reader_restarts', 0) + 1
        self.last_reader = name

    def exists(self, descriptor):
        # Fresh generation existence, never ownership/permission authority.
        self.check_reader('socket_worker')
        if getattr(self, 'socket_worker', None) is None:
            self.socket_worker = self.new_reader([str(self.base / 'probe'), 'serve-sockets'])
        data = json.dumps(descriptor, separators=(',', ':')).encode().hex()
        result = json.loads(self.socket_worker.call('exists', data))
        if type(result) is not bool:
            raise RuntimeError('invalid exact socket response')
        return result

    def tc_batch(self, commands, detailed):
        tc = ['tc', *(['-d'] if detailed else []), '-j']
        p = subprocess.run([*tc, '-batch', '-'],
                           input=''.join(' '.join(c) + '\n' for c in commands),
                           capture_output=True, text=True, timeout=3)
        if p.returncode or len(p.stdout) > 2 * 1024 * 1024:
            raise RuntimeError('traffic-control query batch failed: ' + p.stderr[:1024])
        return decode_tc_batch(p.stdout, len(commands))

    def query_tc(self, commands, detailed=False):
        # Each result must be associated with a specific read-only query. Never
        # infer the position of an empty class response in a mixed tc batch.
        is_class = lambda c: len(c) == 4 and c[:3] == ('class', 'show', 'dev')
        if getattr(self, 'class_source', None) != 'rtnetlink':
            try:
                return self.tc_batch(commands, detailed)
            except (IncompleteTCBatch, json.JSONDecodeError):
                if getattr(self, 'class_source', None) == 'tc':
                    raise  # An existing tc-format journal can't change representations.
                candidates = [c for c in commands if is_class(c)]
                if len(candidates) != 1:
                    raise
                probe = subprocess.run(['tc', '-j', *candidates[0]], capture_output=True, text=True, timeout=3)
                if (probe.returncode or probe.stderr or not
                        (not probe.stdout or re.fullmatch(r'(?:class [^\n]+\n)+', probe.stdout))):
                    raise
                self.class_source = 'rtnetlink'
        other = [c for c in commands if not is_class(c)]
        results = iter(self.tc_batch(other, detailed) if other else [])
        return [rtnetlink_classes(c[3]) if is_class(c) else next(results) for c in commands]

    def topology(self, expected=None):
        fields = ('qdiscs', 'classes', 'egress', 'ingress', 'root_filters')
        commands = [('qdisc', 'show', 'dev', self.dev),
                    ('class', 'show', 'dev', self.dev),
                    ('filter', 'show', 'dev', self.dev, 'egress'),
                    ('filter', 'show', 'dev', self.dev, 'ingress'),
                    ('filter', 'show', 'dev', self.dev, 'root')]
        veth = self.link.get('linkinfo', {}).get('info_kind') == 'veth'
        nic = self.service_inspection or not veth
        # Expected classes select query targets, never supply observed evidence.
        # A successful finite process is required; fresh class equality below
        # proves that every actual parent was queried. Dumps are not atomic.
        combined = nic and expected is not None
        parents = self.filter_parents(expected['classes'], expected['qdiscs']) if combined else []
        queries = [('filter', 'show', 'dev', self.dev, 'parent', p) for p in parents]
        previous_ifb = (expected or {}).get('ifb')
        download = self.ifb_queries(previous_ifb) if previous_ifb else []
        rows = self.query_tc(commands + queries + download)
        if len(rows) != len(commands) + len(queries) + len(download):
            raise RuntimeError('incomplete traffic-control observation')
        split = len(commands) + len(queries)
        rows, download_rows = rows[:split], rows[split:]
        out = dict(zip(fields, rows[:5]))
        # tc hides qdisc size tables unless details are requested. A size
        # table on the original or on our replacement is foreign state.
        if any(q.get('kind') == 'pfifo_fast' for q in
               out['qdiscs'] + getattr(self, 'original', {}).get('qdiscs', [])):
            out['qdiscs'] = self.query_tc(commands[:1], detailed=True)[0]
        out['classes'] = [x for x in out['classes'] if x.get('class') != 'fq_codel']
        if combined and out['classes'] != expected['classes']:
            raise RuntimeError('Unsupported: traffic-control classes changed; refusing observation')
        if nic:
            parents = self.filter_parents(out['classes'], out['qdiscs'])
            out['class_filters'] = []
            if parents:
                filters = rows[5:] if combined else self.query_tc(
                    [('filter', 'show', 'dev', self.dev, 'parent', p) for p in parents])
                for parent, fs in zip(parents, filters):
                    if fs:
                        out['class_filters'].append({'parent': parent, 'filters': fs})
            # Keep old empty veth journals comparable after a restart.
            if veth and not out['class_filters']:
                del out['class_filters']
        if getattr(self, 'ifb', None) and self.ifb_link() is not None:
            out['ifb'] = self.ifb_topology(previous_ifb, download_rows)
        return out

    def ifb_queries(self, expected):
        # Query the previous parents in the same tc process. The actual
        # parent list must match exactly, otherwise no results are usable.
        planned = self.filter_parents(expected['classes'], expected['qdiscs']) if expected else []
        extra = [('filter', 'show', 'dev', self.ifb, 'parent', p) for p in planned]
        return [('qdisc', 'show', 'dev', self.ifb), ('class', 'show', 'dev', self.ifb),
                              ('filter', 'show', 'dev', self.ifb, 'root'),
                              ('filter', 'show', 'dev', self.ifb, 'ingress'),
                              ('filter', 'show', 'dev', self.ifb, 'egress')] + extra

    def ifb_topology(self, expected=None, rows=None):
        planned = self.filter_parents(expected['classes'], expected['qdiscs']) if expected else []
        if not rows:
            rows = self.query_tc(self.ifb_queries(expected))
        rows[1] = [x for x in rows[1] if x.get('class') != 'fq_codel']
        parents = self.filter_parents(rows[1], rows[0])
        if expected:
            if planned != parents or len(rows) != len(planned) + 5:
                raise RuntimeError('Unsupported: IFB filter parents changed')
            filters = rows[5:]
        else:
            filters = self.query_tc([('filter', 'show', 'dev', self.ifb, 'parent', p) for p in parents]) if parents else []
        return {'qdiscs': rows[0], 'classes': [x for x in rows[1] if x.get('class') != 'fq_codel'],
                      'root_filters': rows[2], 'ingress': rows[3], 'egress': rows[4],
                      'class_filters': [{'parent': p, 'filters': f} for p, f in zip(parents, filters) if f]}


    def preflight(self, topology=None):
        link = self.get_link()
        self.link = link
        features = None
        default = None
        if link.get('linkinfo', {}).get('info_kind') != 'veth':
            try:
                features = parse_features(self.call('ethtool', '-k', self.dev))
                default = DEFAULT_QDISC.read_text().strip()
            except (OSError, RuntimeError):
                pass
        return compatibility(link, self.topology() if topology is None else topology, features, default)

    def handle(self, minor=None):
        return f'{self.major:x}:' + (f'{minor:x}' if minor is not None else '')

    def dl_handle(self, minor=None):
        return f'{self.dl_major:x}:' + (f'{minor:x}' if minor is not None else '')

    def ifb_address(self):
        # Disjoint 40 random bits beside the name's 32; created atomically.
        return '02:' + ':'.join(self.token[i:i+2] for i in range(8, 18, 2))

    def ifb_identity_matches(self, link):
        if link.get('ifname') != self.ifb or link.get('linkinfo', {}).get('info_kind') != 'ifb' or link.get('address') != self.ifb_address():
            return False
        if self.ifb_index is not None and link.get('ifindex') != self.ifb_index:
            return False
        alias = link.get('ifalias', '')
        if alias == 'flowgate:' + self.token:
            return True
        # ip link add does not retain IFLA_IFALIAS on the tested kernel. The
        # name+MAC creation marker covers only these two journalled windows.
        return not alias and getattr(self, 'pending_setup', False) and getattr(self, 'setup_step', None) in (
            ['link', 'add', self.ifb, 'address', self.ifb_address(), 'type', 'ifb'],
            ['link', 'set', self.ifb, 'alias', 'flowgate:' + self.token])

    def ifb_link(self):
        # Owned IFB identity: journalled random name, kind ifb, recorded ifindex.
        if not getattr(self, 'ifb', None):
            return None
        if getattr(self, 'direct_links', False) and not getattr(self, 'cleaning', False):
            link = observed_link(self.ifb, self.ifb_index)
        else:
            p = subprocess.run(['ip', '-d', '-j', 'link', 'show', 'dev', self.ifb], capture_output=True, text=True, timeout=3)
            if p.returncode:
                return None
            link = json.loads(p.stdout)[0]
        if not self.ifb_identity_matches(link):
            raise RuntimeError('Unsupported: IFB ownership identity mismatch')
        if not getattr(self, 'pending_setup', False) and not getattr(self, 'cleaning', False) and 'UP' not in link.get('flags', []):
            raise RuntimeError('Unsupported: owned IFB is down')
        return link

    def link_mutate(self, op, name, *args):
        # ip-link mutation of the owned IFB only, journalled like tc mutations.
        self.verify()
        if getattr(self, 'pending_setup', False) and not getattr(self, 'cleaning', False):
            self.setup_step = ['link', op, name, *args]
            self.save()
        self.call('ip', 'link', op, 'dev' if op != 'add' else 'name', name, *args)
        if op == 'add':
            self.ifb_index = self.ifb_link()['ifindex']
        elif op == 'del':
            self.ifb_index = None
        self.expected = self.topology()
        if op != 'add':
            self.setup_step = None
        self.save()

    def save(self):
        data = {'schema': 1, 'token': self.token, 'major': self.major, 'pin': str(self.pin),
                'dl_major': getattr(self, 'dl_major', None), 'ifb': getattr(self, 'ifb', None), 'ifb_index': getattr(self, 'ifb_index', None),
                'netns': self.ns, 'interface': self.dev, 'ifindex': self.index,
                'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'expected': self.expected, 'ids': self.ids, 'original': self.original, 'pending_setup': getattr(self, 'pending_setup', False), 'compatibility': getattr(self, 'compatibility', None), 'setup_step': getattr(self, 'setup_step', None),
                'setup_tc_intent': getattr(self, 'setup_tc_intent', None),
                'ifb_detail_expected': getattr(self, 'ifb_detail_expected', None),
                'ul_detail_expected': getattr(self, 'ul_detail_expected', None),
                'restore_txqlen': getattr(self, 'restore_txqlen', None),
                'class_source': getattr(self, 'class_source', 'tc'),
                'link_identity': {k: self.link.get(k) for k in ('ifindex','address','parentbus','parentdev','link_type')}}
        if self.service_inspection:
            data['service_layout'] = 1
        payload = json.dumps(data, separators=(',', ':')).encode()
        if len(payload) > MAX_RECORD:
            raise RuntimeError('ownership record exceeds recovery bound')
        pending = data['pending_setup'] and not getattr(self, 'cleaning', False)
        if pending:
            payload = setup_frame(payload)
            checkpoint = getattr(self, '_setup_file', None)
            if checkpoint:
                fd = os.open(self.manifest, os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW)
                with os.fdopen(fd, 'ab', buffering=0) as f:
                    st = os.fstat(fd)
                    if ((st.st_dev, st.st_ino, st.st_size) != checkpoint or
                            st.st_size + len(payload) > MAX_SETUP_LOG):
                        raise RuntimeError('setup journal changed or exhausted')
                    if f.write(payload) != len(payload):
                        raise RuntimeError('short setup checkpoint')
                    os.fsync(fd)
                    self._setup_file = (st.st_dev, st.st_ino, st.st_size + len(payload))
                return
        p = self.state / 'owner.new'
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(payload)
                f.flush()
                os.fsync(fd)
                st = os.fstat(fd)
            os.replace(p, self.manifest)
            fd = os.open(self.state, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            self._setup_file = (st.st_dev, st.st_ino, st.st_size) if pending else None
        finally:
            p.unlink(missing_ok=True)

    def verify(self):
        verify_started = time.monotonic()
        link = (observed_link(self.dev, self.index)
                if getattr(self, 'direct_links', False) and not getattr(self, 'cleaning', False)
                else self.get_link())
        identity_fields = LINK_FIELDS
        if getattr(self, 'cleaning', False):
            identity_fields = tuple(k for k in identity_fields if k not in ('mtu', 'gso_max_size', 'gso_ipv4_max_size', 'tso_max_size'))
        if os.readlink('/proc/self/ns/net') != self.ns or any(link.get(k) != self.link.get(k) for k in identity_fields):
            raise RuntimeError('interface/namespace generation changed')
        root, *_ = getattr(self, 'original', {}).get('qdiscs') or [{}]
        if root.get('kind') == 'pfifo_fast':
            txqlen = getattr(self, 'restore_txqlen', None)
            if (root != PFIFO_FAST_ROOT or type(txqlen) is not int or txqlen <= 0
                    or link.get('txqlen') != txqlen or link.get('num_tx_queues') != 1
                    or not {'UP', 'LOWER_UP'}.issubset(link.get('flags', []))
                    or DEFAULT_QDISC.read_text().strip() != 'pfifo_fast'):
                raise RuntimeError('Unsupported: pfifo_fast restoration inputs changed or unavailable; refusing mutation')
        elif root.get('kind') == 'fq_codel' and not getattr(self, 'cleaning', False):
            if DEFAULT_QDISC.exists() and DEFAULT_QDISC.read_text().strip() != 'fq_codel':
                raise RuntimeError('Unsupported: default qdisc changed; restoration requires review')
        actual = self.topology(self.expected)
        if actual != self.expected:
            (self.state / 'ownership-mismatch.json').write_text(json.dumps({'expected': self.expected, 'actual': actual}))
            raise RuntimeError('Unsupported: traffic-control objects changed; refusing mutation')
        self.check_links()
        if self.ids is not None and json.loads(self.k('ids')) != self.ids:
            raise RuntimeError('Unsupported: kernel object identity changed')
        if getattr(self, 'ifb_index', None) is not None and not getattr(self, 'cleaning', False) and 'ifb' not in actual:
            raise RuntimeError('Unsupported: owned IFB disappeared')
        if getattr(self, 'pending_setup', False):
            self.verify_ul_checkpoint(actual)
        if (getattr(self, 'pending_setup', False) and 'ifb' in actual
                and getattr(self, 'setup_step', None) and len(self.setup_step) >= 4
                and self.setup_step[1:4] == ['add', 'dev', self.ifb]):
            # Recheck detailed intent before each cleanup mutation too; normal
            # steady-state observations intentionally retain their old contract.
            self.verify_ifb_intent(actual, allow_before=True)
        elif getattr(self, 'pending_setup', False) and 'ifb' in actual:
            self.verify_ifb_checkpoint(actual)
        self.verified_at = verify_started
        self.verifications = getattr(self, 'verifications', 0) + 1

    def detailed_queues(self, dev):
        q, c = self.query_tc([('qdisc', 'show', 'dev', dev),
                              ('class', 'show', 'dev', dev)], detailed=True)
        return {'qdiscs': q, 'classes': [x for x in c if x.get('class') != 'fq_codel']}

    def ul_setup_details(self):
        details = self.detailed_queues(self.dev)
        # clsact is independently covered by topology/filter identities and is
        # removed first during cleanup; retain the complete owned HTB tree.
        return dict(details, qdiscs=[q for q in details['qdiscs'] if q.get('kind') != 'clsact'])

    def verify_ul_checkpoint(self, actual):
        # Ordinary tc dumps omit options such as quantum. During startup,
        # require the detailed post-operation journal before deleting a tree.
        if any(q.get('kind') == 'htb' and q.get('root') for q in actual.get('qdiscs', [])):
            expected = getattr(self, 'ul_detail_expected', None)
            if expected is None or self.ul_setup_details() != expected:
                raise RuntimeError('Unsupported: upload setup details lack matching ownership proof; preserving resources')

    def reject_ambiguous_ul_step(self):
        step = getattr(self, 'setup_step', None) or []
        if (getattr(self, 'pending_setup', False) and len(step) >= 4
                and step[0] in ('qdisc', 'class') and step[2:4] == ['dev', self.dev]):
            raise RuntimeError('Unsupported: interrupted upload setup operation has no exact durable intent; preserving resources')

    @staticmethod
    def setup_queue_key(args):
        if args[:2] not in (('qdisc', 'add'), ('qdisc', 'replace'), ('class', 'add')):
            return None
        if args[0] == 'class' and 'htb' in args and 'classid' in args:
            # One template per reserved setup class (budget, bypass, default).
            return 'class:' + str(args[list(args).index('classid') + 1]).split(':')[-1]
        if args[0] == 'qdisc' and 'htb' in args and 'root' in args:
            return 'root'
        if args[0] == 'qdisc' and 'fq_codel' in args:
            return 'leaf'
        return None

    def prepare_ifb_intent(self, args):
        # The three fixed IFB operations repeat the already observed UL setup.
        # Capture each phase separately: adding a leaf also changes class.leaf.
        key = self.setup_queue_key(args)
        template = self.setup_templates.get(key)
        if template is None:
            raise RuntimeError('Unsupported: no validated setup template')
        def translate(value):
            if isinstance(value, dict):
                return {k: translate(v) for k, v in value.items()}
            if isinstance(value, list):
                return [translate(v) for v in value]
            if isinstance(value, str):
                if value == self.dev:
                    return self.ifb
                if value.startswith(self.handle()):
                    return self.dl_handle() + value[len(self.handle()):]
            return value
        command = translate(template['command'])
        command[1] = 'add'
        if command != list(args):
            raise RuntimeError('Unsupported: IFB command differs from setup template')
        link = self.ifb_link()
        if not link or link.get('mtu') != self.mtu or type(link.get('txqlen')) is not int:
            raise RuntimeError('Unsupported: IFB setup link parameters changed')
        after = translate(template['after'])
        # Kernel HTB default is device-dependent; make this option explicit.
        qlen = max(2, link['txqlen'])
        for q in after['qdiscs']:
            if q.get('kind') == 'htb' and q.get('root'):
                q['options']['direct_qlen'] = qlen
        if key == 'root':
            command += ['direct_qlen', str(qlen)]
        before = self.detailed_queues(self.ifb)
        previous = (getattr(self, 'ifb_detail_expected', None) if key != 'root' else
                    {k: self.expected['ifb'][k] for k in ('qdiscs', 'classes')})
        if before != previous:
            raise RuntimeError('Unsupported: IFB pre-operation details changed')
        return {'schema': 1, 'command': command, 'before': before,
                'after': after, 'template': template, 'mtu': self.mtu, 'txqlen': link['txqlen']}

    def verify_ifb_intent(self, actual, allow_before=False):
        intent = getattr(self, 'setup_tc_intent', None)
        observed = self.detailed_queues(self.ifb)
        valid = (isinstance(intent, dict) and intent.get('schema') == 1
                 and intent.get('command') == self.setup_step
                 and isinstance(intent.get('before'), dict) and isinstance(intent.get('after'), dict)
                 and self.ids and json.loads(self.k('ids')) == self.ids)
        # No change outside the owned IFB is licensed by this pending operation.
        valid = valid and {k: v for k, v in actual.items() if k != 'ifb'} == {
            k: v for k, v in self.expected.items() if k != 'ifb'}
        old, new = self.expected.get('ifb', {}), actual.get('ifb', {})
        valid = valid and {k: v for k, v in old.items() if k not in ('qdiscs', 'classes')} == {
            k: v for k, v in new.items() if k not in ('qdiscs', 'classes')}
        valid = valid and (observed == intent['after'] or
                          (allow_before and actual == self.expected and observed == intent['before']))
        if not valid:
            (self.state / 'pending-ifb-mismatch.json').write_text(json.dumps({
                'command': self.setup_step, 'intent': intent, 'expected': self.expected,
                'actual': actual, 'observed_details': observed}, indent=2))
            raise RuntimeError('Unsupported: pending IFB operation mismatch; preserving all resources; inspect pending-ifb-mismatch.json')
        return observed

    def verify_ifb_checkpoint(self, actual):
        # A successful TC-add journal save must not discard detailed authority
        # while startup is still pending (e.g. crash before the next operation).
        intended = getattr(self, 'ifb_detail_expected', None)
        if intended is None and not any(q.get('kind') == 'htb' for q in actual['ifb']['qdiscs']):
            return  # link-only creation, before the first TC operation
        observed = self.detailed_queues(self.ifb)
        if intended != observed:
            (self.state / 'pending-ifb-mismatch.json').write_text(json.dumps({
                'checkpoint': intended, 'actual': actual, 'observed_details': observed}, indent=2))
            raise RuntimeError('Unsupported: pending IFB checkpoint mismatch; preserving all resources; inspect pending-ifb-mismatch.json')

    def service_delta(self, actual, command):
        """An observed post-edit topology is not automatically ours.

        Admit only the intended class or leaf mutation. A concurrent change
        visible on any filter hook or unrelated class must keep the previous
        checkpoint intact, including on the opposite device.
        """
        obj, op, field, dev, *args = command
        if field != 'dev' or dev not in (self.dev, self.ifb) or op not in ('add', 'del', 'change'):
            return False
        previous = self.expected
        match = lambda a, b, skip: ({k: v for k, v in a.items() if k not in skip} ==
                                    {k: v for k, v in b.items() if k not in skip})
        if dev == self.ifb:
            if not match(previous, actual, ('ifb',)):
                return False
            previous, actual = previous['ifb'], actual['ifb']
        if not match(previous, actual, ('classes', 'qdiscs')):
            return False
        old, new = ({r['handle']: r for r in state['classes']} for state in (previous, actual))
        if (len(old) != len(previous['classes']) or len(new) != len(actual['classes'])
                or any(c['class'] != 'htb' for c in new.values())):
            return False
        if obj == 'qdisc':
            # Only the target class's leaf field can also change.
            parent, handle = args[args.index('parent') + 1], args[args.index('handle') + 1]
            if parent not in old or parent not in new or not match(old.pop(parent), new.pop(parent), ('leaf',)):
                return False
            attached = lambda s: [q for q in s['qdiscs'] if q.get('parent') == parent]
            unrelated = lambda s: [q for q in s['qdiscs'] if q.get('parent') != parent]
            was, now = attached(previous), attached(actual)
            return (old == new and unrelated(previous) == unrelated(actual)
                    and len(was) == (op != 'add') and len(now) == (op != 'del')
                    and all(q.get('kind') == 'fq_codel' and q.get('handle') == handle for q in was + now))
        if obj != 'class' or previous['qdiscs'] != actual['qdiscs']:
            return False
        h = args[args.index('classid') + 1]
        before, after = old.pop(h, None), new.pop(h, None)
        if (before is None) != (op == 'add') or (after is None) != (op == 'del'):
            return False
        if after is not None:
            parent = args[args.index('parent') + 1]
            if after.get('parent') != parent and not (after.get('root') and parent == h.split(':')[0] + ':'):
                return False
        if op == 'change':
            return old == new and all(before.get(k) == after.get(k)
                                      for k in ('parent', 'root', 'leaf', 'level'))
        parent = (before or after).get('parent')
        if parent in old and parent in new and not any(r.get('parent') == parent for r in old.values()):
            # First/last child changes a parent between leaf and interior.
            if not match(old.pop(parent), new.pop(parent), ('prio', 'level')):
                return False
        return old == new

    def mutate(self, *args):
        self.refresh_during_apply()
        self.verify()
        setting_up = getattr(self, 'pending_setup', False) and not getattr(self, 'cleaning', False)
        ifb_add = setting_up and len(args) >= 4 and args[1:4] == ('add', 'dev', self.ifb)
        if setting_up:
            self.setup_tc_intent = self.prepare_ifb_intent(args) if ifb_add else None
            self.setup_step = self.setup_tc_intent['command'] if ifb_add else list(args)
            self.save()  # durable exact intent BEFORE the kernel mutation
        if self.stable_leaves and args[:2] == ('qdisc', 'del') and 'parent' in args:
            self.sample_service_delete(args)
        self.call('tc', *(self.setup_step if ifb_add else args))
        actual = self.topology()
        if (self.stable_leaves and not setting_up and not getattr(self, 'cleaning', False)
                and not self.service_delta(actual, args)):
            raise RuntimeError('Unsupported: unexpected live scheduler change; refusing adoption')
        if ifb_add:
            self.verify_ifb_intent(actual)
            self.ifb_detail_expected = self.setup_tc_intent['after']
        self.expected = actual
        if setting_up and len(args) >= 4 and args[2:4] == ('dev', self.dev):
            key = self.setup_queue_key(args)
            details = self.detailed_queues(self.dev)
            self.ul_detail_expected = dict(details, qdiscs=[q for q in details['qdiscs'] if q.get('kind') != 'clsact'])
            if key:
                self.setup_templates[key] = {'command': list(args), 'after': details}
        # Cleanup may still need the creation marker for an alias-less IFB.
        if not getattr(self, 'cleaning', False):
            self.setup_step = None
            self.setup_tc_intent = None
        self.save()

    def refresh_during_apply(self):
        # A policy edit may contain dozens of individually verified, journalled
        # mutations. Do the normal complete socket-existence pass between them
        # so the five-second kernel leases do not expire during a long edit.
        # Do not retire classes in this checkpoint: the caller is iterating and
        # updating the class tree. A failed check must fault the worker instead
        # of treating a partially applied edit as an ordinary validation error.
        if (getattr(self, 'applying', False)
                and not getattr(self, 'pending_setup', False)
                and not getattr(self, 'cleaning', False)
                and time.monotonic() - getattr(self, 'last_tick', 0) >= 1):
            try:
                self.tick(retire_idle=False)
            except Exception as exc:
                raise RuntimeError('maintenance during configuration failed: ' + str(exc)) from exc

    def inspect_owner_layout(self, record):
        # This marker can only expand read-only inspection. Existing checks
        # of generation, object IDs and complete topology still decide removal.
        if 'service_layout' not in record:
            self.service_inspection = False
        elif type(record['service_layout']) is int and record['service_layout'] == 1:
            self.service_inspection = True
        else:
            raise ValueError('unsupported scheduler inspection layout')

    def read_owner(self):
        st = self.manifest.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_size > MAX_SETUP_LOG or st.st_nlink != 1:
            raise ValueError('invalid owner journal')
        return owner_record(self.manifest.read_bytes())

    def check_resume(self, d, resume, boot):
        # Only the daemon that observed this ready generation may request
        # unattended recovery. Never take the stale/empty-journal shortcut
        # across a reboot or adapter change. Normal reconciliation still
        # checks pinned objects and topology before any cleanup.
        identity = {k: self.link.get(k) for k in
                    ('ifindex', 'address', 'parentbus', 'parentdev', 'link_type')}
        if (d.get('schema') != 1 or d.get('token') != resume or
                not re.fullmatch('[0-9a-f]{32}', resume) or
                d.get('pending_setup') is not False or not d.get('ids') or
                d.get('boot_id') != boot or d.get('netns') != self.ns or
                d.get('interface') != self.dev or d.get('ifindex') != self.index or
                d.get('link_identity') != identity):
            raise ValueError('Automatic recovery refused: verify adapter and owner journal')

    def reconcile(self):
        d = self.read_owner()
        self.inspect_owner_layout(d)
        self.class_source = d.get('class_source', 'tc')
        if self.class_source not in ('tc', 'rtnetlink'):
            raise ValueError('invalid traffic-control class journal format')
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        resume = getattr(getattr(self, 'args', None), 'resume_generation', '')
        if resume:
            self.check_resume(d, resume, boot)
        valid_pin = (isinstance(d.get('token'), str) and re.fullmatch('[0-9a-f]{32}', d['token'])
                     and d.get('pin') == '/sys/fs/bpf/fg-m1-' + d['token'])
        if not valid_pin:
            raise ValueError('invalid ownership journal token')
        self.token = d['token']
        self.ifb, self.ifb_index = d.get('ifb'), d.get('ifb_index')
        self.pending_setup = d.get('pending_setup', False)
        self.setup_step = d.get('setup_step')
        if self.ifb and self.ifb != 'fgdl' + self.token[:8]:
            raise ValueError('Unsupported: journal IFB does not match ownership token')
        ifb_absent = not self.ifb or self.ifb_link() is None
        if (d.get('schema') == 1 and valid_pin and ifb_absent
                and journal_empty(d, self.topology(), Path(d['pin']).exists(), boot, self.ns, self.index, self.dev)):
            # No owned kernel state remains. Forget only our private stale journal;
            # never recreate old bindings or mutate a replacement interface.
            self.manifest.unlink()
            (self.state / 'owner.new').unlink(missing_ok=True)
            self.partial.append('previous generation has no owned objects; stale journal cleared')
            return
        if (d.get('schema') != 1 or d['netns'] != self.ns or d['ifindex'] != self.index
                or d['interface'] != self.dev or not re.fullmatch('[0-9a-f]{32}', d['token'])
                or d['pin'] != '/sys/fs/bpf/fg-m1-' + d['token']):
            raise ValueError('Unsupported: journal belongs to another namespace/interface')
        self.token, self.major, self.pin = d['token'], d['major'], Path(d['pin'])
        self.dl_major, self.ifb, self.ifb_index = d.get('dl_major'), d.get('ifb'), d.get('ifb_index')
        if self.ifb and not re.fullmatch('fgdl[0-9a-f]{8}', self.ifb):
            raise ValueError('Unsupported: journal names a foreign IFB')
        self.expected, self.ids = d['expected'], d['ids']
        self.original = d.get('original', {'qdiscs': [{'kind': 'noqueue', 'handle': '0:', 'root': True}], 'classes': [], 'egress': [], 'ingress': [], 'root_filters': []})
        self.restore_txqlen = d.get('restore_txqlen')
        if d.get('link_identity') and d['link_identity'] != {k: self.link.get(k) for k in ('ifindex','address','parentbus','parentdev','link_type')}:
            raise ValueError('Unsupported: interface identity changed')
        self.ul_detail_expected = d.get('ul_detail_expected')
        self.reject_ambiguous_ul_step()
        self.pending_setup = d.get('pending_setup', False)
        self.setup_step = d.get('setup_step')
        self.setup_tc_intent = d.get('setup_tc_intent')
        self.ifb_detail_expected = d.get('ifb_detail_expected')
        actual = self.topology()
        if self.pending_setup:
            self.verify_ul_checkpoint(actual)
        # Remove an uncommitted temporary journal only after ownership checks.
        (self.state / 'owner.new').unlink(missing_ok=True)
        if (self.pending_setup and self.setup_step and len(self.setup_step) >= 4
                and self.setup_step[1:4] == ['add', 'dev', self.ifb]):
            self.ifb_detail_expected = self.verify_ifb_intent(actual, allow_before=True)
            self.expected = actual
            self.save()
        elif self.pending_setup and actual != self.expected:
            if not self.setup_topology_owned(actual):
                raise ValueError('Unsupported: interrupted setup includes foreign objects')
            self.expected = actual
            self.save()
        self.verify()
        self.cleanup_objects()
        # Old bindings/caps are intentionally NOT restored from stale process data.
        self.partial.append('restart reconciled; fresh bindings required')

    def setup_topology_owned(self, actual):
        # Recovery is only for the initial fixed setup, never arbitrary live edits.
        # The random root handle and pinned IDs are journalled before creation.
        if not self.ids or json.loads(self.k('ids')) != self.ids:
            return False
        if actual == self.original:
            return True
        step = self.setup_step or []
        if len(step) < 2:
            return False
        if step[:2] == ['qdisc', 'add'] and 'fq_codel' in step and 'parent' in step:
            # Attaching the default leaf qdisc only adds `leaf` to its class row.
            parent = step[step.index('parent') + 1]
            strip = lambda rows: [{k: v for k, v in o.items() if not (o.get('handle') == parent and k == 'leaf')} for o in rows]
            if strip(actual.get('classes', [])) == strip(self.expected.get('classes', [])):
                actual = dict(actual, classes=self.expected.get('classes', []))
        changed = {k for k in actual if actual[k] != self.expected.get(k)}
        allowed = {'qdisc': {'qdiscs', 'ifb'}, 'class': {'classes', 'ifb'}, 'filter': {'egress', 'ingress'}, 'link': {'ifb'}}.get(step[0], set())
        if not changed or not changed <= allowed:
            return False
        # Previously journalled objects must be byte-for-byte structurally intact.
        for key in changed:
            old = self.expected.get(key, [])
            new = actual[key]
            if key == 'ifb':
                if not self.ifb_setup_delta_owned(old, new, step):
                    return False
                continue
            if step[0] == 'qdisc' and step[1] in ('add', 'replace') and 'root' in step:
                if len(new) != 1:
                    return False
            elif step[0] == 'class' and 'parent' in step and key == 'classes':
                # Adding the default class under the budget class turns that
                # parent from a leaf into an inner class: HTB then omits its
                # prio. Only the journalled parent may change, only that way.
                parent = step[step.index('parent') + 1]
                kept = [o for o in old if o.get('handle') != parent]
                was = [o for o in old if o.get('handle') == parent]
                now = [o for o in new if o.get('handle') == parent]
                if was and (len(now) != 1 or now[0] != {k: v for k, v in was[0].items() if k != 'prio'}):
                    return False
                if not all(obj in new for obj in kept) or len(new) <= len(old):
                    return False
            elif not all(obj in new for obj in old) or len(new) <= len(old):
                return False
        roots = [q for q in actual['qdiscs'] if q.get('root')]
        if len(roots) != 1 or roots[0].get('kind') != 'htb' or roots[0].get('handle') != self.handle():
            return False
        for q in actual['qdiscs']:
            if q in roots:
                continue
            if q.get('kind') == 'clsact' and q.get('handle') == 'ffff:':
                continue
            if q.get('kind') == 'fq_codel' and q.get('handle') == 'fffe:' and q.get('parent') == self.handle(0xfffe):
                continue
            return False
        setup_classes = {self.handle(m) for m in (BUDGET_MINOR, BYPASS_MINOR, DEFAULT_MINOR)}
        for c in actual['classes']:
            if c.get('class') != 'htb' or c.get('handle') not in setup_classes:
                return False
        if actual['root_filters'] or actual.get('class_filters'):
            return False
        for direction, prog, handle in (('egress', 'program', '0x1'), ('ingress', 'ingress', '0x2')):
            for f in actual[direction]:
                # tc emits a protocol/pref header followed by the concrete filter.
                if f.get('kind') != 'bpf' or f.get('pref') != 10000:
                    return False
                opt = f.get('options')
                if opt and (opt.get('id', opt.get('prog', {}).get('id')) != self.ids.get(prog) or opt.get('handle') != handle):
                    return False
        ifb = actual.get('ifb')
        if ifb is not None:
            if any(ifb.get(k) for k in ('root_filters', 'ingress', 'egress', 'class_filters')):
                return False
            for q in ifb['qdiscs']:
                if q.get('root') and q.get('kind') == 'htb' and q.get('handle') == self.dl_handle():
                    continue
                if q.get('kind') == 'fq_codel' and q.get('handle') == 'fffe:' and q.get('parent') == self.dl_handle(0xfffe):
                    continue
                if q.get('root') and q.get('kind') == 'noqueue' and len(ifb['qdiscs']) == 1:
                    continue  # freshly created IFB
                return False
            dl_classes = {self.dl_handle(m) for m in (BUDGET_MINOR, BYPASS_MINOR, DEFAULT_MINOR)}
            for c in ifb['classes']:
                if c.get('class') != 'htb' or c.get('handle') not in dl_classes:
                    return False
        return True

    def ifb_setup_delta_owned(self, old, new, step):
        # Recovery permits only the single write-ahead operation, never a blanket
        # acceptance of any tree under our root major. Token/ifindex are checked
        # separately by ifb_link(), including the crash-after-link-add window.
        if any(new.get(k) for k in ('root_filters', 'ingress', 'egress', 'class_filters')):
            return False
        if not old:
            return (step[:3] == ['link', 'add', self.ifb]
                    and not new.get('classes') and (not new.get('qdiscs') or
                    (len(new['qdiscs']) == 1 and new['qdiscs'][0].get('kind') == 'noqueue')))
        # TC-add recovery requires the durable detailed intent, never this
        # legacy link-creation identity check.
        return False

    def require_absent(self, index, name):
        if (os.readlink('/proc/self/ns/net') != self.ns or not index or
                any(i == index or n == name for i, n in socket.if_nameindex())):
            raise RuntimeError(f'Adapter {name} or index {index} still exists or was reused. Inspect ownership journal.')

    def retire_missing_adapter(self):
        # Never touch the original interface or any replacement. A failed
        # ip command alone is not evidence that a device has gone away.
        d = self.read_owner()
        self.inspect_owner_layout(d)
        token = d.get('token')
        if (d.get('schema') != 1 or d.get('pending_setup') is not False or
                d.get('netns') != self.ns or d.get('interface') != self.dev or
                d.get('boot_id') != Path('/proc/sys/kernel/random/boot_id').read_text().strip() or
                not isinstance(token, str) or not re.fullmatch('[0-9a-f]{32}', token) or
                d.get('pin') != '/sys/fs/bpf/fg-m1-' + token or d.get('ifb') != 'fgdl' + token[:8] or
                not d.get('ifb_index') or not d.get('expected', {}).get('ifb') or
                d.get('class_source') not in ('tc', 'rtnetlink') or
                getattr(self, 'token', token) != token):
            raise RuntimeError('Adapter missing. Incomplete or foreign generation. Inspect ownership journal.')
        self.require_absent(d['ifindex'], self.dev)
        self.token, self.pin = token, Path(d['pin'])
        self.cleaning, self.pending_setup = True, False
        self.class_source = d['class_source']
        self.ifb, self.ifb_index = d['ifb'], d['ifb_index']
        names = {'program', 'ingress', 'config', 'bindings', 'counters', 'download'}

        def verify_pins():
            if (not self.pin.is_dir() or self.pin.is_symlink() or
                    set(os.listdir(self.pin)) != names or
                    json.loads(self.k('ids')) != d['ids']):
                raise RuntimeError(f'Adapter missing. Inspect BPF ownership at {self.pin}.')

        verify_pins()
        if self.ifb_link() is not None:
            if self.ifb_topology() != d['expected']['ifb']:
                raise RuntimeError(f'Adapter missing. Foreign topology on {self.ifb}. Inspect ownership journal.')
            self.require_absent(d['ifindex'], self.dev)
            if self.ifb_link() is None:
                raise RuntimeError('IFB changed during recovery')
            self.call('ip', 'link', 'del', 'dev', self.ifb)
        self.require_absent(self.ifb_index, self.ifb)
        self.require_absent(d['ifindex'], self.dev)
        verify_pins()
        for name in sorted(names):
            (self.pin / name).unlink()
        self.pin.rmdir()
        self.manifest.unlink()

    def cleanup_objects(self):
        self.cleaning = True
        self.verify()
        self.check_links(release=True)
        q = self.expected['qdiscs']
        if any(x['kind'] == 'clsact' for x in q):
            self.mutate('qdisc', 'del', 'dev', self.dev, 'clsact')
        if self.pin.exists() and (self.pin / 'download').exists():
            try:
                self.k('download', '0', '0', '0')  # withdraw redirect before the IFB goes
            except RuntimeError:
                pass
        if getattr(self, 'ifb', None) and self.ifb_link() is not None:
            self.link_mutate('del', self.ifb)
        if any(x['kind'] == 'htb' and x['handle'] == self.handle() for x in q):
            self.mutate('qdisc', 'del', 'dev', self.dev, 'root', 'handle', self.handle())
        restoration_changed = self.topology() != self.original
        if (self.original['qdiscs'] == [PFIFO_FAST_ROOT]
                and (restoration_changed or self.get_link().get('txqlen') != self.restore_txqlen
                     or DEFAULT_QDISC.read_text().strip() != 'pfifo_fast')):
            raise RuntimeError('Unsupported: pfifo_fast baseline was not restored; keeping the recovery journal')
        if self.pin.exists():
            for name in ['program', 'ingress', 'bindings', 'config', 'counters', 'download']:
                (self.pin / name).unlink(missing_ok=True)
            self.pin.rmdir()
        self.manifest.unlink(missing_ok=True)
        self.cleaning = False
        if restoration_changed:
            raise RuntimeError('Unsupported: owned objects removed but kernel default differs from original; inspect default_qdisc/MTU, no foreign restoration attempted')

    def gso(self):
        # Veth keeps the M1 sizing its evidence was recorded with; NIC topologies
        # size for the link's maximum superpacket.
        if (getattr(self, 'compatibility', None) or {}).get('topology', 'veth-noqueue') == 'veth-noqueue':
            return 0
        return max([v for v in (self.link.get('gso_max_size'), self.link.get('gso_ipv4_max_size'), self.link.get('tso_max_size')) if isinstance(v, int)] or [0])

    def class_params(self, bits):
        burst = burst_bytes(bits, self.mtu, self.gso())
        return ['htb', 'rate', str(bits) + 'bit', 'ceil', str(bits) + 'bit',
                'burst', str(burst), 'cburst', str(burst), 'quantum', str(self.mtu)]

    def tuple_params(self, t):
        # Class weights govern excess service. Floors and ceilings still
        # apply to each class as a whole, independently of socket count.
        r, c, prio = t
        burst = burst_bytes(c, self.mtu, self.gso())
        return ['htb', 'rate', f'{r}bit', 'ceil', f'{c}bit', 'burst', str(burst),
                'cburst', str(burst), 'quantum', str(self.mtu * SERVICE_QUANTA[prio]), 'prio', '1']

    def direction_device(self, d):
        return (self.dev, self.handle) if d == 'ul' else (self.ifb, self.dl_handle)

    def zone_direction(self, entry, d):
        return any(bool(z.get('rate' if d == 'ul' else 'download_rate')) or ('priority' in z and bool(self.budgets.get(d))) for z in entry.get('zones', {}).values())

    def has_class(self, entry, d):
        cap = entry.get('rate' if d == 'ul' else 'download_rate', 0)
        return bool(cap) or (entry.get('priority', 'normal') != 'normal' and bool(self.budgets.get(d))) or self.zone_direction(entry, d)

    def entry_for(self, app):
        return self.policy_apps.get(app) or self.apps.get(app) or {}

    def targets(self, d):
        """Intended tuples for one direction: {minor: (rate, ceil, prio)} for
        instantiated application classes and the aggregate default, plus the
        budget parent. Allocation uses the CONFIGURED population."""
        b = self.budgets.get(d, 0)
        capkey = 'rate' if d == 'ul' else 'download_rate'
        # Only CONFIGURED applications (set_policy/bind/cap all record them in
        # policy_apps); instantiated classes about to be retired never count.
        live = {a['minor']: (app, self.policy_apps[app]) for app, a in self.apps.items()
                if app in self.policy_apps and self.has_class(self.policy_apps[app], d)}
        population = {'default': ('normal', 0)}
        for app, e in self.policy_apps.items():
            if self.has_class(e, d):
                population[app] = (e.get('priority', 'normal'), e.get(capkey, 0))
        alloc = allocate(b, population) if b else {app: (e.get(capkey) or 100_000_000_000, e.get(capkey) or 100_000_000_000, 0) for app, e in self.policy_apps.items() if self.has_class(e, d)}
        # Validate child floors even for applications with no observed sockets.
        children = {app: zone_tuples(e, alloc[app], capkey, bool(b)) for app, e in self.policy_apps.items() if self.zone_direction(e, d)}
        out = {m: alloc[app] for m, (app, e) in live.items()}
        for m, (app, e) in live.items():
            leaves = self.apps[app].get('zone_minors', {})
            if app in children:
                for z, minor in leaves.items():
                    out[minor] = children[app][z]
            elif self.stable_leaves:
                # A single fq_codel and the full parent tuple while flat.
                # No per-scope floor, fairness share or independent ceiling.
                out[leaves['']] = alloc[app]
        if b:
            floor, ceiling, prio = alloc['default']
            # Keep the existing default guarantee and parent ceiling. A
            # second normal-priority queue is affordable only when both
            # halves can retain a supported floor. Install before marking.
            if (d == 'dl' or getattr(self, 'sparse_upload', False)) and floor >= 2 * MIN_FLOOR:
                share = min(floor // 2, 2_000_000)
                out[SPARSE_MINOR] = (share, ceiling, prio)
                floor -= share
            out[DEFAULT_MINOR] = (floor, ceiling, prio)
        return out, b or None

    def class_parent(self, minor):
        for a in self.apps.values():
            if minor in a.get('zone_minors', {}).values(): return a['minor']
        return BUDGET_MINOR

    def interior(self, minor, d):
        return any(a['minor'] == minor and (self.stable_leaves or d in a.get('zone_dirs', ()))
                   for a in self.apps.values())


    def leaf_memory(self, ceil):
        return queue_bytes(ceil, self.mtu, self.gso())

    def application_memory(self, direction, entry, ceiling):
        memory = self.leaf_memory(ceiling)
        if direction == 'ul' and entry and entry.get('download_rate'):
            # FQ-CoDel charges skb truesize, including reverse TCP ACKs.
            # Leave bounded metadata headroom on a duplex upload leaf.
            # This does not change any HTB rates, tokens or packet limits.
            memory = max(memory, min(65536, ceiling // 8 // 16))
        return memory

    def apply_direction(self, d, stage=None):
        """Ordered per-class batch for one direction: delete retired classes,
        shrink (min of old/new rate and ceil), parent budget, grow to final
        tuples (incl. prio) and create new classes, then leaf sizing. Every
        step keeps rate <= ceil per class. Mode transitions publish/withdraw
        the BPF budget flag around the TC changes."""
        if d == 'dl' and not getattr(self, 'ifb', None):
            return
        dev, root = self.direction_device(d)
        state = self.class_state[d]
        want, b = self.targets(d)
        if stage is not None:
            for app, a in self.apps.items():
                m = a['minor']
                if (m in state and self.zone_direction(self.policy_apps[app], d)
                        and d not in a['zone_dirs']
                        and limit_service_tree(want, a, state[m][1])):
                    stage[d].add(a['zone_minors'][''])
        if d == 'ul' and getattr(self, 'defer_upload', False):
            if not b and not (set(want) - {DEFAULT_MINOR}):
                return
            self.require_upload()
        b = b or 0
        was_budget = bool(self.applied_budget.get(d))
        self.applied_budget_before = self.applied_budget.get(d, 0)
        before = dict(state)
        split_changed = (SPARSE_MINOR in state) != (SPARSE_MINOR in want)
        if split_changed and was_budget and b and SPARSE_MINOR in state:
            self.mark_budget(d, '1')
        if was_budget and not b:
            self.publish_budget(d, False)  # withdraw marking before legacy tree
        for minor in sorted([m for m in state if m != DEFAULT_MINOR and m not in want], key=lambda m: self.interior(m, d)):
            if not self.interior(minor, d): self.mutate('qdisc', 'del', 'dev', dev, 'parent', root(minor), 'handle', f'{minor:x}:')
            self.mutate('class', 'del', 'dev', dev, 'classid', root(minor))
            del state[minor]
        for minor, new in want.items():
            old = state.get(minor)
            if old and old != new:
                mid = (min(old[0], new[0]), min(old[1], new[1]), old[2])
                if mid != old:
                    self.mutate('class', 'change', 'dev', dev, 'parent', root(self.class_parent(minor)), 'classid', root(minor), *self.tuple_params(mid))
                    state[minor] = mid
        if b != self.applied_budget.get(d):
            parent = ['htb', 'rate', f'{b}bit', 'ceil', f'{b}bit', 'burst', str(burst_bytes(b, self.mtu, self.gso())), 'cburst', str(burst_bytes(b, self.mtu, self.gso())), 'quantum', str(self.mtu)] if b else ['htb', 'rate', '100gbit', 'ceil', '100gbit', 'quantum', str(self.mtu)]
            if b and not was_budget:
                # Entering budget mode: the aggregate default leaves 100gbit
                # before the parent shrinks (complete tuple, rate <= ceil).
                dflt = want[DEFAULT_MINOR]
                self.mutate('class', 'change', 'dev', dev, 'parent', root(BUDGET_MINOR), 'classid', root(DEFAULT_MINOR), *self.tuple_params(dflt))
                self.mutate('qdisc', 'change', 'dev', dev, 'parent', root(DEFAULT_MINOR), 'handle', 'fffe:', 'fq_codel', 'limit', '128', 'memory_limit', str(self.leaf_memory(b)))
                state[DEFAULT_MINOR] = dflt
            self.mutate('class', 'change', 'dev', dev, 'parent', root(), 'classid', root(BUDGET_MINOR), *parent)
            if not b and was_budget:
                # Back to the setup recipe for the aggregate default.
                self.mutate('class', 'change', 'dev', dev, 'parent', root(BUDGET_MINOR), 'classid', root(DEFAULT_MINOR), 'htb', 'rate', '100gbit', 'ceil', '100gbit', 'quantum', str(self.mtu), 'prio', '0')
                opts = self.default_leaf_options.get(d) or ['limit', '10240', 'memory_limit', '33554432']
                self.mutate('qdisc', 'change', 'dev', dev, 'parent', root(DEFAULT_MINOR), 'handle', 'fffe:', 'fq_codel', *[o for i, o in enumerate(opts) if opts[i - (i % 2)] in ('limit', 'memory_limit')])
                state.pop(DEFAULT_MINOR, None)
            self.applied_budget[d] = b
        for minor, new in want.items():
            old = state.get(minor)
            app = next((a for a in self.apps.values()
                        if (a['zone_minors'][''] if self.stable_leaves else a['minor']) == minor), None)
            memory = self.application_memory(d, app, new[1])
            resize = self.stable_leaves and minor in self.service_resized[d]
            if app and not self.interior(minor, d) and (d == 'ul' or not app.get('rate')):
                resize = resize or app.get('leaf_memory_limit', memory) != memory
                app['leaf_memory_limit'] = memory
            if old is None and minor != DEFAULT_MINOR:
                self.mutate('class', 'add', 'dev', dev, 'parent', root(self.class_parent(minor)), 'classid', root(minor), *self.tuple_params(new))
                if not self.interior(minor, d): self.mutate('qdisc', 'add', 'dev', dev, 'parent', root(minor), 'handle', f'{minor:x}:', 'fq_codel', 'limit', '128', 'memory_limit', str(memory), 'flows', '128', 'target', '5ms', 'interval', '100ms')
                state[minor] = new
                continue
            if old != new:
                self.mutate('class', 'change', 'dev', dev, 'parent', root(self.class_parent(minor)), 'classid', root(minor), *self.tuple_params(new))
            # Leaf sizing follows the ceiling as it was BEFORE this batch, so a
            # pure decrease (already final after the shrink step) is resized too.
            if minor != DEFAULT_MINOR and not self.interior(minor, d) and (resize or before.get(minor) is None or before[minor][1] != new[1]):
                self.mutate('qdisc', 'change', 'dev', dev, 'parent', root(minor), 'handle', f'{minor:x}:', 'fq_codel', 'limit', '128', 'memory_limit', str(memory), 'target', '5ms', 'interval', '100ms')
            elif minor == DEFAULT_MINOR and b and was_budget and self.applied_budget_before != b:
                self.mutate('qdisc', 'change', 'dev', dev, 'parent', root(minor), 'handle', 'fffe:', 'fq_codel', 'limit', '128', 'memory_limit', str(self.leaf_memory(b)))
            state[minor] = new
        if b and (not was_budget or split_changed):
            self.publish_budget(d, True)  # marking only after the tree is ready

    def sample_service_delete(self, args):
        # Only after a timed-out drain. Re-read after the final verification,
        # immediately before deletion. This is a queue sample, not loss proof.
        dev = args[3]
        parent = args[args.index('parent') + 1]
        timed_out = getattr(self, 'service_busy', {}).pop((dev, parent), None)
        if timed_out is None:
            return
        rows = json.loads(self.call('tc', '-s', '-j', 'qdisc', 'show', 'dev', dev))
        found = [q for q in rows if q.get('parent') == parent]
        if (len(found) != 1 or found[0].get('kind') != 'fq_codel'
                or found[0].get('handle') != args[args.index('handle') + 1]
                or any(type(found[0].get(k)) is not int or found[0][k] < 0 for k in ('qlen', 'backlog'))):
            raise RuntimeError('missing final service queue counters')
        latest = getattr(self, 'service_drain_samples', [])
        seq = latest[-1]['sequence'] + 1 if latest else 1
        self.service_drain_samples = latest[-31:] + [dict(
            sequence=seq, timeout=timed_out, t_ns=time.monotonic_ns(), device=dev,
            classid=parent, qlen=found[0]['qlen'], backlog_bytes=found[0]['backlog'])]

    def drain_service_leaves(self, direction, retired, deleting=True):
        # The old leaf still shares the same cap during drainage. Never
        # leave a disabled selector pointing at a deleted service queue.
        dev, root = self.direction_device(direction)
        parents = {root(m) for m in retired}
        deadline = time.monotonic() + .250
        while True:
            self.refresh_during_apply()
            rows = json.loads(self.call('tc', '-s', '-j', 'qdisc', 'show', 'dev', dev))
            selected = [q for q in rows if q.get('parent') in parents and q.get('kind') == 'fq_codel']
            if (len(selected) != len(parents)
                    or {q['parent'] for q in selected} != parents
                    or any(type(q.get('qlen')) is not int or q['qlen'] < 0 for q in selected)):
                raise RuntimeError('missing service queue counters')
            if not any(q['qlen'] for q in selected):
                return
            if time.monotonic() >= deadline:
                self.service_drain_timeouts += 1
                if deleting:
                    for parent in parents:
                        self.service_busy[dev, parent] = self.service_drain_timeouts
                return
            time.sleep(.005)

    def service_minors(self, count):
        # Leaf qdiscs are named "<minor>:" on either device. Each root
        # already occupies one such handle. Reserve both before allocation.
        assigned = []
        cursor = self.next_minor
        while len(assigned) < count:
            if cursor > MAX_APP_MINOR:
                raise ValueError('class_generation_exhausted')
            if cursor not in (self.major, self.dl_major):
                assigned.append(cursor)
            cursor += 1
        return assigned

    def prepare_service_leaves(self):
        self.service_busy = {}
        self.service_resized = {'ul': set(), 'dl': set()}
        # On collapse the previous default leaf can have the higher scoped
        # parent ceiling. Shrink the old children and parent before moving a
        # single selector there. Maintenance still sees the previous leaves.
        for d, state in self.class_state.items():
            want, _ = self.targets(d)
            pending = dict(state)
            dev, root = self.direction_device(d)
            for app, a in self.apps.items():
                m = a['minor']
                if (m in state and m in want and d in a.get('zone_dirs', ())
                        and not self.zone_direction(self.policy_apps[app], d)
                        and limit_service_tree(pending, a, want[m][1])):
                    for k in [*a['zone_minors'].values(), m]:
                        if state[k] == pending[k]:
                            continue
                        self.mutate('class', 'change', 'dev', dev, 'parent', root(self.class_parent(k)),
                                    'classid', root(k), *self.tuple_params(pending[k]))
                        state[k] = pending[k]
                    self.service_resized[d].add(a['zone_minors'][''])
        retiring = {'ul': set(), 'dl': set()}
        for app, a in self.apps.items():
            entry = self.policy_apps[app]
            leaves = a['zone_minors']
            if entry.get('zones') and 'local' not in leaves:
                local, internet = self.service_minors(2)
                leaves.update(local=local, internet=internet)
                self.next_minor = internet + 1
            active = {d for d in ('ul', 'dl') if self.has_class(entry, d)}
            scoped = {d for d in active if self.zone_direction(entry, d)}
            previous = set(a.get('zone_dirs', ()))
            # The maintenance pass must select only installed, retained
            # leaves until all the new qdiscs exist in both directions.
            a['zone_dirs'] = sorted(previous & scoped)
            a['transition_dirs'] = []
            for d, state in self.class_state.items():
                if d not in active or leaves[''] not in state:
                    a['transition_dirs'].append(d)
                for zone, m in leaves.items():
                    if m in state and (d not in active or (zone and d not in scoped)):
                        retiring[d].add(m)
        if any(retiring.values()):
            self.verify()
            self.update_class_ids()  # exact existing deadlines, including Wine
            for d, ids in retiring.items():
                if ids:
                    self.drain_service_leaves(d, ids)

    def prepare_zone_directions(self):
        """Convert only the affected direction. Withdraw its map selection before
        removing a leaf/children; retain the opposite direction's class and queue.
        Topology changes have a bounded unshaped interval, reported Applying.
        """
        if self.stable_leaves:
            return self.prepare_service_leaves()
        for app, a in self.apps.items():
            e = self.policy_apps[app]
            desired = {d for d in ('ul', 'dl') if self.zone_direction(e, d)}
            previous = set(a.get('zone_dirs', ()))
            if desired and not a.get('zone_minors'):
                if self.next_minor + 2 > MAX_APP_MINOR: raise ValueError('class_generation_exhausted')
                a['zone_minors'] = dict(zip(('', 'local', 'internet'), range(self.next_minor, self.next_minor + 3)))
                self.next_minor += 3
            a['transition_dirs'] = sorted(desired ^ previous)
            for d in desired ^ previous:
                for cookie, b in list(self.bindings.items()):
                    if b['app'] != app: continue
                    ids = list(self.class_ids(app, b.get('zone', '')))
                    ids[0 if d == 'ul' else 1] = '0'
                    if getattr(self, 'retarget', False):
                        self.k('retarget', cookie, *ids)
                    else:
                        self.publish_binding(cookie, b, ids)
                dev, root = self.direction_device(d)
                state = self.class_state[d]
                if d in previous:
                    for minor in a['zone_minors'].values():
                        if minor in state:
                            self.mutate('qdisc', 'del', 'dev', dev, 'parent', root(minor), 'handle', f'{minor:x}:')
                            self.mutate('class', 'del', 'dev', dev, 'classid', root(minor))
                            del state[minor]
                    if a['minor'] in state:
                        # Remove parent too; apply_direction recreates its fq_codel leaf.
                        self.mutate('class', 'del', 'dev', dev, 'classid', root(a['minor']))
                        del state[a['minor']]
                elif a['minor'] in state:
                    self.mutate('qdisc', 'del', 'dev', dev, 'parent', root(a['minor']), 'handle', f"{a['minor']:x}:")
            a['zone_dirs'] = sorted(desired)

    def mark_budget(self, d, flags):
        if d == 'ul':
            self.k('ulbudget', flags)
        else:
            self.k('download', str(self.dl_major), str(self.ifb_index), flags)
    def publish_budget(self, d, on):
        flags = '3' if SPARSE_MINOR in self.class_state[d] else '1'
        self.mark_budget(d, flags if on else '0')
    def apply_policy(self):
        self.applying = True
        try:
            # Validate both directions completely before the first mutation.
            for d in ('ul', 'dl'):
                self.targets(d)
            stage = {'ul': set(), 'dl': set()} if self.stable_leaves else None
            for d in ('ul', 'dl'):
                self.apply_direction(d, stage)
            for app in self.apps:
                self.apps[app].pop('transition_dirs', None)
                if self.stable_leaves:
                    self.apps[app]['zone_dirs'] = [d for d in ('ul', 'dl')
                        if self.zone_direction(self.policy_apps[app], d)]
            self.update_class_ids()
            # On expansion, lift the temporary aggregate ceiling only after
            # all scoped selectors have moved and the old queue has drained.
            if stage:
                for d, leaves in stage.items():
                    if leaves:
                        self.drain_service_leaves(d, leaves, deleting=False)
                        self.apply_direction(d)
            # Publish effective tuples only after releasing any staging cap.
            for app in self.apps:
                self.apps[app]['ul'] = self.class_state['ul'].get(self.apps[app]['minor'])
                self.apps[app]['dl'] = self.class_state['dl'].get(self.apps[app]['minor'])
        finally:
            self.applying = False

    def update_class_ids(self):
        if not getattr(self, 'retarget', False):
            for c, bnd in list(self.bindings.items()):
                self.refresh_during_apply()
                if c in self.bindings:
                    self.publish_binding(c, bnd, self.class_ids(bnd['app'], bnd.get('zone', '')))
            return

        # Do not cache previous targets. A maintenance pass during a zone
        # conversion can temporarily publish zero in one direction. Resolve
        # membership after each refresh and compare against the real map.
        cookies = list(self.bindings)
        for offset in range(0, len(cookies), 64):
            self.refresh_during_apply()
            changes = []
            for cookie in cookies[offset:offset+64]:
                b = self.bindings.get(cookie)
                if b is not None:
                    ids = self.class_ids(b['app'], b.get('zone', ''))
                    changes.append(('retarget', self.pin, cookie, *ids))
            if changes and self.kernel_worker.exchange(changes) != [''] * len(changes):
                raise RuntimeError('incomplete class change group')

    def quiesce(self):
        # The shared heartbeat gates both directions, including budgets.
        # Withdraw in one map update before touching any individual leaf.
        self.verify()
        self.paused = True
        self.k('pause')
        deadline = time.monotonic() + .080
        while time.monotonic() < deadline:
            queued = False
            for dev in (self.dev, self.ifb):
                rows = json.loads(self.call('tc', '-s', '-j', 'qdisc', 'show', 'dev', dev))
                queued |= any(row.get('qlen', 0) for row in rows if row.get('kind') == 'fq_codel')
            if not queued:
                break
            time.sleep(.005)
        self.set_policy({})
        if self.bindings or self.apps or any(self.applied_budget.values()):
            raise RuntimeError('incomplete shaping withdrawal')
        # No prior binding may reappear, even during a slow policy removal.
        self.paused = False
        self.tick()

    def set_policy(self, req):
        budgets = {'ul': budget(req.get('upload_budget')), 'dl': budget(req.get('download_budget'))}
        apps = req.get('apps') or {}
        if not isinstance(apps, dict) or len(apps) > MAX_APPS:
            raise ValueError('at most 16 configured applications')
        policy = {}
        for app, e in apps.items():
            if not isinstance(app, str) or not re.fullmatch(r'[0-9]+:.{1,512}', app, re.S) or '\n' in app:
                raise ValueError('invalid application key')
            zones = zone_entry(e)
            up, down, prio = rates(e) if not zones else (rate(e['rate']) if e.get('rate') else 0, rate(e['download_rate']) if e.get('download_rate') else 0, priority(e.get('priority')))
            policy[app] = {'rate': up, 'download_rate': down, 'priority': prio}
            if zones: policy[app]['zones'] = zones
        if sum(4 if e.get('zones') else 1 for e in policy.values()) > MAX_APPS:
            raise ValueError('class_capacity: at most 16 class nodes')
        needed = sum(4 if e.get('zones') else 1 for app,e in policy.items() if app not in self.apps or bool(e.get('zones')) and not bool(self.apps[app].get('zone_minors')))
        if self.stable_leaves:
            needed = sum((4 if e.get('zones') else 2) if app not in self.apps
                         else (2 if e.get('zones') and 'local' not in self.apps[app]['zone_minors'] else 0)
                         for app, e in policy.items())
            self.service_minors(needed)
        elif self.next_minor + needed - 1 > MAX_APP_MINOR:
            raise ValueError('class_generation_exhausted')
        old = (self.budgets, self.policy_apps)
        self.budgets, self.policy_apps = budgets, policy
        try:
            for d in ('ul', 'dl'):
                self.targets(d)
        except ValueError:
            self.budgets, self.policy_apps = old
            raise
        self.applying = True
        try:
            for app in [a for a in self.apps if a not in policy]:
                self.remove(app)
            for app, e in policy.items():
                if app in self.apps:
                    self.apps[app].update(e)
                    if 'zones' not in e: self.apps[app].pop('zones', None)
            self.prepare_zone_directions()
            self.apply_policy()
        except Exception as exc:
            raise RuntimeError('policy application failed after validation: ' + str(exc)) from exc
        finally:
            self.applying = False

    def set_cap(self, app, bits, download_bits=0, prio=None):
        bits = rate(bits) if bits else 0
        download_bits = rate(download_bits) if download_bits else 0
        prio = priority(prio if prio is not None else self.entry_for(app).get('priority'))
        if not bits and not download_bits and prio == 'normal' and not self.policy_apps.get(app, {}).get('zones'):
            raise ValueError('upload/download rate or non-Normal traffic priority required')
        entry = dict(self.policy_apps.get(app, {}), rate=bits, download_rate=download_bits, priority=prio)
        if app not in self.apps:
            count = 4 if entry.get('zones') else 1
            if sum(4 if a.get('zones') else 1 for a in self.apps.values()) + count > MAX_APPS:
                raise ValueError('concurrent class capacity reached')
            if self.stable_leaves:
                ids = self.service_minors(max(2, count))
            else:
                if self.next_minor + count - 1 > MAX_APP_MINOR:
                    raise ValueError('class_generation_exhausted')
                ids = list(range(self.next_minor, self.next_minor + count))
            self.next_minor = ids[-1] + 1
            self.apps[app] = {'minor': ids[0], 'idle_since': time.monotonic(), 'ul': None, 'dl': None}
            if len(ids) > 1:
                self.apps[app]['zone_minors'] = dict(zip(('', 'local', 'internet'), ids[1:]))
        previous = self.policy_apps.get(app)
        self.policy_apps[app] = entry
        self.apps[app].update(entry)
        try:
            self.prepare_zone_directions()
            self.apply_policy()
        except ValueError:
            if previous is None:
                self.policy_apps.pop(app, None)
            else:
                self.policy_apps[app] = previous
            raise
        a = self.apps[app]
        a['burst_bytes'] = burst_bytes(bits or download_bits or MIN_RATE, self.mtu, self.gso())

    def class_ids(self, app, zone=''):
        a = self.apps[app]
        def selected(d):
            if d in a.get('transition_dirs', ()): return '0'
            if self.stable_leaves:
                minor = a['zone_minors'][zone if d in a.get('zone_dirs', ()) else '']
            else:
                minor = a.get('zone_minors', {}).get(zone, a['minor']) if d in a.get('zone_dirs', ()) else a['minor']
            return str(minor if minor in self.class_state[d] else 0)
        return selected('ul'), selected('dl')

    def publish_binding(self, cookie, binding, ids):
        if binding.get('wine'):
            self.k('bind-until', cookie, *ids, str(binding['wine_until_ns']))
        else:
            self.k('bind', cookie, *ids)

    @staticmethod
    def descriptor(s):
        result = {key: s[key] for key in ('family', 'protocol', 'local', 'remote', 'inode', 'cookie', 'uid', 'netns')}
        result['interface_index'] = s.get('interface_index', 0)
        return result

    @staticmethod
    def wine_proof(proof):
        # Supplied only over the privileged daemon/controller pipe. The deadline
        # is anchored before the daemon's fresh ownership census.
        if not isinstance(proof, dict):
            return False
        until = proof.get('until_ns')
        fingerprint = proof.get('fingerprint')
        now = time.monotonic_ns()
        return (type(until) is int and now < until <= now + 5_000_000_000 and
                isinstance(fingerprint, str) and re.fullmatch('[0-9a-f]{64}', fingerprint) and
                isinstance(proof.get('socket'), dict))

    def renew_wine_group(self, rows):
        if (not isinstance(rows, list) or not 1 <= len(rows) <= WINE_GROUP or
                len({row['cookie'] for row in rows}) != len(rows)):
            raise ValueError('invalid Wine renewal group')
        # Preserve existence-before-topology ordering for every member.
        checked = [self.check_wine(row) for row in rows]
        if any(checked):
            self.verify()
        return [self.finish_wine(row, b) for row, b in zip(rows, checked)]

    def renew_wine(self, req):
        return self.renew_wine_group([req])[0]

    def check_wine(self, req):
        cookie = req['cookie']
        binding = self.bindings.get(cookie)
        if binding is None or not binding.get('wine'):
            return None
        proof = req.get('proof')
        now = time.monotonic_ns()
        if (now >= binding['wine_until_ns'] or not self.wine_proof(proof)
                or proof['app'] != binding['app']
                or proof['fingerprint'] != binding['wine_fingerprint']
                or self.descriptor(proof['socket']) != binding['descriptor']
                or not self.exists(binding['descriptor'])):
            self.k('del', cookie)
            del self.bindings[cookie]
            return None
        return binding

    def finish_wine(self, req, binding):
        if binding is None:
            return {'renewed': False}
        cookie, proof = req['cookie'], req['proof']
        # A slow topology read cannot resurrect a binding past its old deadline.
        if time.monotonic_ns() >= min(binding['wine_until_ns'], proof['until_ns']):
            self.k('del', cookie)
            del self.bindings[cookie]
            return {'renewed': False}
        binding['wine_until_ns'] = proof['until_ns']
        self.publish_binding(cookie, binding, self.class_ids(binding['app'], binding.get('zone', '')))
        return {'renewed': True}

    def rezone(self, req):
        self.applying = True
        try: return self.rezone_bindings(req)
        finally: self.applying = False

    def rezone_bindings(self, req):
        changes = req.get('bindings')
        if not isinstance(changes, dict) or len(changes) > MAX_BINDINGS or any(z not in ('', 'local', 'internet') for z in changes.values()): raise ValueError('invalid reclassification')
        self.verify()
        for cookie, zone in changes.items():
            b = self.bindings.get(cookie)
            if b is None: continue
            if self.stable_leaves and not self.apps[b['app']].get('zone_dirs'):
                # Both selectors are independent of scope. Nothing is
                # published or renewed until the normal policy transaction.
                if self.exists(b['descriptor']):
                    b['zone'] = zone
                else:
                    self.k('del', cookie)
                    del self.bindings[cookie]
                self.refresh_during_apply()
                continue
            # Withdraw first, so a failed reclassification never renews the old zone.
            self.k('del', cookie)
            del self.bindings[cookie]
            self.refresh_during_apply()
            if not self.exists(b['descriptor']): continue
            b['zone'] = zone
            self.publish_binding(cookie, b, self.class_ids(b['app'], zone))
            self.bindings[cookie] = b
        return {'reclassified': True}


    def start_proof_worker(self, iterator=False):
        probe = str(self.base / 'probe')
        self.proof_source = 'proc'
        if iterator:
            # An optional loader may take longer than a proof. Send no
            # nominations during negotiation. Never retry a failed proof
            # with a different provider.
            candidate = self.new_reader([probe, 'serve-proof-iterator'], timeout=.25, private_session=True)
            try:
                if candidate.call('start', 1) != 'ready\n':
                    raise RuntimeError('invalid proof worker readiness')
            except (OSError, RuntimeError, UnicodeError) as exc:
                candidate.close()
                self.proof_source = 'proc_after_timeout' if 'timed out' in str(exc) else 'proc_after_startup_failure'
            else:
                self.proof_source = 'iterator_with_proc_fallback'
                candidate.timeout = 3
                return candidate
        return self.new_reader([probe, 'serve-proof'])

    def native_proofs(self, rows):
        # Each route gets its own lookup, including duplicate address pairs.
        # Canonical numeric addresses only, no command text from the request.
        queries = []
        commands = []
        pairs = []
        for r in rows:
            q = {key: r[key] for key in ('protocol', 'local', 'remote')}
            local, remote = [ipaddress.ip_address(q[k].rsplit(':', 1)[0].strip('[]'))
                             for k in ('local', 'remote')]
            if '%' in str(local) + str(remote):
                raise ValueError('unsupported scoped address')
            pairs.append((local, remote))
            commands.append(f'route get {remote} from {local}\n')
            queries.append(q)
        self.check_reader('proof_worker')
        if getattr(self, 'proof_worker', None) is None:
            self.proof_worker = self.start_proof_worker()
        if getattr(self, 'route_worker', None) is None:
            self.route_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix='shaping-route')
        # Overlap two independent read-only operations within this request.
        # Never park an ownership result behind a slow route lookup.
        route = self.route_worker.submit(route_batch, pairs, commands)
        data = json.dumps(queries, separators=(',', ':')).encode().hex()
        def prove():
            answers = json.loads(self.proof_worker.call('prove', data))
            if getattr(self, 'proof_source', '') == 'iterator_with_proc_fallback':
                keys = ('iterator', 'fallback', 'proc')
                if (not isinstance(answers, dict) or
                        not all(type(answers.get(k)) is int and 0 <= answers[k] < 2**64 for k in keys)):
                    raise RuntimeError('invalid proof worker counters')
                self.proof_tables = {k: answers[k] for k in keys}
                answers = answers.get('rows')
            if not isinstance(answers, list) or len(answers) != len(rows):
                raise RuntimeError('invalid native proof count')
            for q, result in zip(queries, answers):
                if not isinstance(result, dict):
                    raise RuntimeError('invalid proof response')
                if 'error' not in result and any(result['socket'][k] != v for k, v in q.items()):
                    raise RuntimeError('native proof endpoint mismatch')
            return answers

        answers = prove()
        repeat = not route.done()
        proc = route.result()
        if isinstance(proc, list):
            if len(proc) != len(rows) or socket.if_nametoindex(self.dev) != self.index:
                raise RuntimeError('incomplete routes or adapter changed')
            matches = [index == self.index for index in proc]
        else:
            if proc.returncode:
                return None  # isolate failed route via ordinary per-row path
            routes = decode_tc_batch(proc.stdout, len(rows))
            matches = [len(r) == 1 and r[0].get('dev') == self.dev for r in routes]
        if repeat:
            for result, fresh in zip(answers, prove()):
                if 'error' not in result and fresh != result:
                    result['error'] = 'binding proof changed during route lookup'
        for match, result in zip(matches, answers):
            if not match:
                result['error'] = 'Unsupported: flow does not use selected interface'
        return answers

    def admit_wine(self, app):
        # A smaller, independent proof-work budget inside native fairness.
        counts = Counter(b['app'] for b in self.bindings.values() if b.get('wine'))
        if counts[app] >= WINE_PER_APP or sum(counts.values()) >= WINE_TOTAL:
            raise ValueError('Wine binding capacity reached. Waiting for verified sockets to retire.')

    def admit(self, app, counts):
        # Reserve a slice even for applications configured later. Never evict
        # a live binding. Retired sockets free both shared and reserved slots.
        if len(self.bindings) >= MAX_BINDINGS or counts.get(app, 0) >= PER_APP:
            raise ValueError('binding capacity reached')
        shared = sum(max(0, n - RESERVED) for n in counts.values())
        if counts.get(app, 0) >= RESERVED and shared >= MAX_BINDINGS - MAX_APPS * RESERVED:
            raise ValueError('binding capacity reserved for other applications')

    def bind(self, req, *, verified=False, proof=None, counts=None):
        zone = req.get('zone', '')
        if zone not in ('', 'local', 'internet'): raise ValueError('invalid zone')
        entry = self.policy_apps.get(req.get('expected_app'), {})
        bits, download_bits, prio = rates(req) if not entry.get('zones') else (entry['rate'], entry['download_rate'], entry['priority'])
        if not verified: self.verify()
        proto, local, remote = req['protocol'], req['local'], req['remote']
        if proto not in ('tcp', 'udp') or len(local) > 80 or len(remote) > 80:
            raise ValueError('unsupported flow')
        # Route is a bind-time coverage check, not routing/permission authority.
        remote_ip = remote.rsplit(':', 1)[0].strip('[]')
        local_ip = local.rsplit(':', 1)[0].strip('[]')
        ipaddress.ip_address(remote_ip); ipaddress.ip_address(local_ip)
        if proof is None:
            routes = json.loads(self.call('ip', '-j', 'route', 'get', remote_ip, 'from', local_ip))
            if len(routes) != 1 or routes[0].get('dev') != self.dev:
                raise ValueError('Unsupported: flow does not use selected interface')
        wine = req.get('wine_proof')
        if wine is not None:
            if (proto != 'tcp' or not entry or not self.wine_proof(wine) or wine['app'] != req['expected_app'] or
                    (wine['socket']['protocol'], wine['socket']['local'], wine['socket']['remote']) != (proto, local, remote)):
                raise ValueError('fresh Wine TCP proof required')
            s, app = wine['socket'], req['expected_app']
            if not app.startswith(str(s['uid']) + ':'):
                raise ValueError('Wine socket user differs from configured application')
        elif proof is not None:
            if 'error' in proof:
                raise ValueError('binding refused: ' + proof['error'])
            s, app = proof['socket'], proof['app']
        else:
            try:
                attribution = json.loads(self.call(self.base / 'probe', 'bind', proto, local, remote))
            except RuntimeError as e:
                raise ValueError('binding refused: ' + str(e)) from e
            s = attribution['sockets'][0]
            app = str(attribution['owners'][0]['uid']) + ':' + attribution['application']['key']
        cookie = s['cookie']
        if not re.fullmatch('[0-9a-f]{16}', cookie) or cookie in ('0000000000000000', 'ffffffffffffffff') or s['netns'] != self.ns:
            raise ValueError('missing socket generation')
        if req.get('expected_app', app) != app:
            raise ValueError('fresh application differs from configured cap')
        if req.get('expected_cookie', cookie) != cookie:
            raise ValueError('socket generation changed before binding')
        if cookie not in self.bindings:
            self.admit(app, counts if counts is not None else Counter(b['app'] for b in self.bindings.values()))
        descriptor = self.descriptor(s)
        if not self.exists(descriptor):
            raise ValueError('socket generation absent before binding')
        # Explicit rebind only; background lease maintenance never changes owner.
        if cookie in self.bindings and not req.get('rebind', False):
            if self.bindings[cookie]['app'] != app or bool(self.bindings[cookie].get('wine')) != bool(wine):
                raise ValueError('existing binding ownership differs; explicit rebind required')
        if wine and cookie not in self.bindings:
            self.admit_wine(app)
        a = self.apps.get(app)
        if a is None or (a.get('rate'), a.get('download_rate', 0), a.get('priority', 'normal')) != (bits, download_bits, prio):
            self.set_cap(app, bits, download_bits, prio)
        binding = {'app': app, 'zone': zone, 'inode': s['inode'], 'protocol': s['protocol'],
                   'cookie': cookie, 'netns': s['netns'], 'bound_at': time.time(), 'descriptor': descriptor}
        if wine:
            if not self.wine_proof(wine):
                raise ValueError('Wine ownership expired before publication')
            binding.update(wine=True, wine_until_ns=wine['until_ns'], wine_fingerprint=wine['fingerprint'])
        self.publish_binding(cookie, binding, self.class_ids(app, zone))
        if cookie not in self.bindings:
            self.new_bindings = getattr(self, 'new_bindings', 0) + 1
        if counts is not None and cookie not in self.bindings:
            counts[app] += 1
        self.bindings[cookie] = binding
        self.apps[app]['idle_since'] = time.monotonic()
        return {'app': app, 'cookie': cookie, 'scope': 'socket-binding', 'status': 'Active'}

    def bind_many(self, req):
        rows = req.get('bindings')
        bulk = req.get('op') == 'bind_group'
        if not isinstance(rows, list) or not 1 <= len(rows) <= (128 if bulk else 8):
            raise ValueError('invalid binding batch size')
        if any(not isinstance(r, dict) or not r.get('expected_cookie') or not r.get('expected_app') for r in rows):
            raise ValueError('binding batch requires exact expected identities')
        if len({r['expected_cookie'] for r in rows}) != len(rows):
            raise ValueError('duplicate binding cookie')
        # One fresh topology bracket for this serial, bounded command. The
        # ordinary proof and mutation guards remain intact for every member.
        self.verify()
        results = []; published = []
        try:
            counts = Counter(b['app'] for b in self.bindings.values())
            proofs = {}
            refused = {}
            if bulk:
                # At a full application or global limit, distinguish closed
                # generations from live reservations before refusing new ones.
                # Throttle forced passes, never evict a valid idle socket.
                if (self.bindings and time.monotonic() - self.last_tick >= .25 and
                        (len(self.bindings) >= MAX_BINDINGS or
                         any(counts[r['expected_app']] >= PER_APP for r in rows))):
                    self.tick(retire_idle=False)
                    counts = Counter(b['app'] for b in self.bindings.values())
                # A full pool can reject a request before the second proof.
                # This fast rejection can never admit a socket. Recheck
                # capacity in bind after the full proof for every admission.
                native = {}
                for i, row in enumerate(rows):
                    if row['expected_cookie'] not in self.bindings:
                        try:
                            self.admit(row['expected_app'], counts)
                        except ValueError as exc:
                            refused[i] = str(exc)
                            continue
                    if row.get('wine_proof') is None:
                        native[i] = row
                if native:
                    answers = self.native_proofs(list(native.values()))
                    if answers is not None:
                        # Keep exact correspondence on Python 3.9 as well.
                        if len(answers) != len(native):
                            raise RuntimeError('invalid native proof count')
                        proofs = dict(zip(native, answers))
            for index, row in enumerate(rows):
                if time.monotonic() - self.last_tick >= 1:
                    self.tick(retire_idle=False)
                    counts = Counter(b['app'] for b in self.bindings.values())
                try:
                    if index in refused:
                        raise ValueError(refused[index])
                    result = self.bind(row, verified=True, proof=proofs.get(index), counts=counts)
                    published.append(row['expected_cookie'])
                except (ValueError, KeyError) as exc:
                    result = {'cookie': row['expected_cookie'], 'error': str(exc)}
                results.append(result)
            self.verify()
        except Exception as exc:
            # No coverage may survive a failed closing topology bookend.
            # Attempt every withdrawal even if one map operation fails, then
            # enter the existing fatal fallback rather than ACK a partial batch.
            failures = []
            for cookie in published:
                try:
                    self.k('del', cookie)
                    self.bindings.pop(cookie, None)
                except Exception as withdrawal:
                    failures.append(str(withdrawal))
            raise RuntimeError('binding batch topology failed: ' + str(exc) +
                               ('; withdrawal failed: ' + '; '.join(failures) if failures else '')) from exc
        return {'status': 'Partial', 'bindings': results}

    def remove(self, app):
        if app not in self.apps:
            raise ValueError('unknown application cap')
        for c, b in list(self.bindings.items()):
            if b['app'] == app:
                self.k('del', c); del self.bindings[c]
        a = self.apps[app]
        # Leaves first, then parent. No socket can target the interior class.
        for minor in [*a.get('zone_minors', {}).values(), a['minor']]:
            for d in ('ul', 'dl'):
                if minor in self.class_state[d]:
                    dev, root = self.direction_device(d)
                    if not self.interior(minor, d): self.mutate('qdisc', 'del', 'dev', dev, 'parent', root(minor), 'handle', f'{minor:x}:')
                    self.mutate('class', 'del', 'dev', dev, 'classid', root(minor))
                    del self.class_state[d][minor]

        del self.apps[app]

    def tick(self, retire_idle=True):
        tick_start = time.monotonic()
        self.verify()
        if self.compatibility['topology'] != 'veth-noqueue':
            current = parse_features(self.call('ethtool', '-k', self.dev))
            if current.get('hw-tc-offload') != 'off':
                raise RuntimeError('Unsupported: offload setting changed or unreadable: hw-tc-offload')
            watched = ('tcp-segmentation-offload', 'generic-segmentation-offload', 'tx-udp-segmentation')
            seen = {k: current.get(k) for k in watched}
            if seen != {k: (self.compatibility.get('offloads') or {}).get(k) for k in watched}:
                # Sizing derives from gso_max_size, not these flags: a change is
                # reported as a limitation, never silently absorbed or reverted.
                note = 'segmentation offload flags changed: ' + json.dumps(seen, sort_keys=True)
                if note not in self.partial:
                    self.partial.append(note)
        start = time.monotonic()
        live = {}
        # Complete all reads before renewing anything: a failed pass must not
        # silently extend only a prefix of the bindings.
        items = list(self.bindings.items())
        for i in range(0, len(items), 64):
            group = items[i:i+64]
            if len(group) < 8:
                for c, b in group:
                    live[c] = (not b.get('wine') or time.monotonic_ns() < b['wine_until_ns']) and self.exists(b['descriptor'])
            else:
                if getattr(self, 'socket_worker', None) is None:
                    self.socket_worker = self.new_reader([str(self.base / 'probe'), 'serve-sockets'])
                self.check_reader('socket_worker')
                replies = self.socket_worker.exchange([
                    ('exists', json.dumps(b['descriptor'], separators=(',', ':')).encode().hex())
                    for _, b in group])
                if len(replies) != len(group) or any(v not in ('true\n', 'false\n') for v in replies):
                    raise RuntimeError('incomplete socket verification group')
                for (c, b), v in zip(group, replies):
                    live[c] = v == 'true\n' and (not b.get('wine') or time.monotonic_ns() < b['wine_until_ns'])
            if time.monotonic() - start > 2:
                raise RuntimeError('socket existence pass time budget exceeded')
        self.existence_pass_ms = int((time.monotonic() - start) * 1000)
        self.existence_queries = len(live)
        renewal_start = time.monotonic()
        for i in range(0, len(items), 64):
            updates = []
            for c, b in items[i:i+64]:
                if not live[c]:
                    self.k('del', c)
                    del self.bindings[c]
                else:
                    if not b.get('wine'):
                        ids = self.class_ids(b['app'], b.get('zone', ''))
                        if len(items) < 8:
                            self.publish_binding(c, b, ids)
                        else:
                            updates.append(('bind', self.pin, c, *ids))
                    self.apps[b['app']]['idle_since'] = time.monotonic()
            if updates:
                if getattr(self, 'kernel_worker', None) is None:
                    self.kernel_worker = KernelWorker([str(self.base / 'kernel'), 'serve'])
                if self.kernel_worker.exchange(updates) != [''] * len(updates):
                    raise RuntimeError('incomplete binding renewal group')
        if retire_idle:
            for app, a in list(self.apps.items()):
                if time.monotonic() - a['idle_since'] > 10:
                    self.remove(app)
        if not getattr(self, 'paused', False):
            self.k('beat')
        completed = time.monotonic()
        previous = getattr(self, 'maintenance_completed', None)
        self.maintenance_completed = completed
        self.maintenance_cycles = getattr(self, 'maintenance_cycles', 0) + 1
        self.max_completion_gap_ms = max(getattr(self, 'max_completion_gap_ms', 0), int((completed - previous) * 1000) + 1 if previous is not None else 0)
        self.max_renewal_span_ms = max(getattr(self, 'max_renewal_span_ms', 0), int((completed - renewal_start) * 1000) + 1)
        self.last_tick = completed
        self.maintenance_pass_ms = int((self.last_tick - tick_start) * 1000) + 1
        self.max_maintenance_pass_ms = max(getattr(self, "max_maintenance_pass_ms", 0), self.maintenance_pass_ms)

    def verification_observation(self):
        # Age of the last successful verification measured from its START (conservative).
        if getattr(self, 'verified_at', None) is None:
            return None, 'unknown'
        age = time.monotonic() - self.verified_at
        return int(age * 1000), 'fresh' if age <= 1 else ('stale' if age <= 2 else 'unknown')

    def status(self):
        # Observation only: fresh kernel health/counters, plus the latest successful verification
        # with its age. No verification, no renewal, no beat, no mutation happens here.
        self.status_reports = getattr(self, 'status_reports', 0) + 1
        self.check_links()
        counters = json.loads(self.k('stats'))
        health = json.loads(self.k('health'))
        now = time.monotonic_ns()
        # Sampled AFTER the worker RPCs (each bounded by its own deadline), so a slow health read
        # cannot make the reported verification age younger than it is at report time.
        verified_age_ms, verification = self.verification_observation()
        live = {b['cookie']: b for b in health['bindings'] if b['until'] > now}
        # Derive the expected scheduler tuple once per scope *in this
        # observation*. Every cookie still needs its own fresh kernel row.
        targets = {key: self.class_ids(*key) for key in
                   {(b['app'], b.get('zone', '')) for b in self.bindings.values()}}
        covered_cookies = {c for c, b in self.bindings.items() if c in live and
                           (str(live[c]['minor']), str(live[c].get('download', 0))) ==
                           targets[b['app'], b.get('zone', '')]}
        covered = len(covered_cookies)
        valid_until = min([health['config_until']] + [b['until'] for b in live.values()])
        if health['config_until'] <= now:
            covered = 0
        if self.fault:
            state = 'Unsupported'
            covered = 0
        elif verified_age_ms is not None and verified_age_ms > 5000:
            # No sufficiently recent successful verification (older than the lease): not proof the loop
            # stopped, but nothing current to report. This is not a latched controller fault.
            state = 'Partial'
            covered = 0
        elif self.applying:
            state = 'Applying'
        elif covered != len(self.bindings) or not self.bindings or self.partial or counters[0]['packets'] or counters[17]['packets'] or verification != 'fresh':
            state = 'Partial'
        else:
            state = 'Active'
        return {'status': state, 'coverage': 'observed socket bindings on selected interface only',
                'verified_age_ms': verified_age_ms, 'verification': verification,
                'verifications': self.verifications, 'status_reports': self.status_reports, 'tcx': getattr(self, 'tcx', False), 'upload_deferred': getattr(self, 'defer_upload', False), 'direct_link_queries': getattr(self, 'direct_links', False),
                'retarget': getattr(self, 'retarget', False),
                'recover_readers': getattr(self, 'recover_readers', False),
                'reader_restarts': getattr(self, 'reader_restarts', 0),
                'last_reader': getattr(self, 'last_reader', ''),
                'stable_leaves': self.stable_leaves,
                'service_drain_timeouts': self.service_drain_timeouts,
                'service_drain_samples': getattr(self, 'service_drain_samples', []),
                'native_proof_source': getattr(self, 'proof_source', ''),
                'expired_bindings': sum(b['until'] <= now for b in health['bindings']),
                'new_bindings': getattr(self, 'new_bindings', 0),
                'native_proof_tables': getattr(self, 'proof_tables', None),
                'existence_pass_ms': getattr(self, 'existence_pass_ms', None),
                'maintenance_pass_ms': getattr(self, 'maintenance_pass_ms', None),
                'maintenance_cycles': getattr(self, 'maintenance_cycles', 0),
                'max_maintenance_pass_ms': getattr(self, 'max_maintenance_pass_ms', 0),
                'max_completion_gap_ms': getattr(self, 'max_completion_gap_ms', 0),
                'max_renewal_span_ms': getattr(self, 'max_renewal_span_ms', 0),
                'existence_queries': getattr(self, 'existence_queries', 0),
                'compatibility': getattr(self, 'compatibility', None),
                'application_wide_guarantee': False, 'covered_bindings': covered, 'interface': self.dev, 'lease_seconds': 5,
                'valid_for_ms': max(0, (valid_until - now) // 1000000),
                'fault': self.fault, 'limitations': (self.partial + (['verification watchdog: last successful verification start exceeds 5s'] if verified_age_ms is not None and verified_age_ms > 5000 else []))[-8:], 'apps': self.apps,
                'segmentation': {'superpackets_classified': counters[2], 'superpackets_unbound': counters[3],
                                 'segments_classified': counters[4]['packets'], 'segments_unbound': counters[4]['bytes'],
                                 'superpacket_bytes': self.gso() or None,
                                 'per_app_burst_bytes': {a: v.get('burst_bytes') for a, v in self.apps.items()},
                                 'per_app_leaf_memory_limit': {a: v.get('leaf_memory_limit') for a, v in self.apps.items()}},
                # Per-binding coverage is an observation from the SAME health read,
                # never an authority token or an application-wide guarantee.
                'ceilings': {app: {scope: [self.class_state[d].get(
                    a.get('zone_minors', {}).get(scope, a['minor']) if d in a.get('zone_dirs', ()) else a['minor'],
                    (0, 0))[1] for d in ('ul', 'dl')] for scope in ('', 'local', 'internet')}
                    for app, a in self.apps.items()},
                'binding_capacity': MAX_BINDINGS, 'per_app_capacity': PER_APP,
                'reserved_per_app': RESERVED, 'quiesce': True, 'proof_batch': 128, 'wine_group': WINE_GROUP,
                'bindings': [dict({k: v for k, v in b.items() if k not in ('wine_fingerprint', 'wine_until_ns')},
                                  covered=bool(covered and c in covered_cookies),
                                  download=bool(b.get('protocol') == 'tcp' and int(targets[b['app'], b.get('zone', '')][1])),
                                  upload_class=self.apps[b['app']]['minor'] in self.class_state['ul'],
                                  download_class=bool(b.get('protocol') == 'tcp' and self.apps[b['app']]['minor'] in self.class_state['dl']))
                             for c, b in self.bindings.items()], 'next_minor': self.next_minor, 'counters': counters,
                # Traffic priority: configured budgets and the applied tuples. A
                # budget only governs connected host-local sockets; excluded
                # counters are measured evidence gaps, not proof of foreign traffic.
                'traffic_priority': {
                    'budgets': {'upload': self.budgets['ul'], 'download': self.budgets['dl']},
                    'applied_budgets': {'upload': self.applied_budget['ul'], 'download': self.applied_budget['dl']},
                    'service_quanta_mtu': dict(zip(('high', 'normal', 'low'), SERVICE_QUANTA)),
                    'sparse_upload_class': self.class_state['ul'].get(SPARSE_MINOR),
                    'sparse_download_class': self.class_state['dl'].get(SPARSE_MINOR),
                    'default_class': {'upload': self.class_state['ul'].get(DEFAULT_MINOR), 'download': self.class_state['dl'].get(DEFAULT_MINOR)},
                    'apps': {a: {'priority': v.get('priority', 'normal'), 'upload': self.class_state['ul'].get(v['minor']), 'download': self.class_state['dl'].get(v['minor'])} for a, v in self.apps.items()},
                    'counters': {'upload_default_marked': counters[14], 'upload_excluded_no_exact_socket': counters[13],
                                 'upload_excluded_unsupported_format': counters[10], 'upload_lease_expired_bypass': counters[11],
                                 'download_default_redirected': counters[8], 'download_excluded_no_exact_socket': counters[12],
                                 'download_excluded_unsupported_format': counters[9]},
                    'activity': self.budget_activity(),
                    'scope': 'best-effort connected host-local socket priority on the selected interface; no delivery minimum, bounded progress or latency guarantee'},
                # Ingress adapter telemetry: local delivery of bound established TCP
                # only; it cannot reclaim bandwidth already consumed on the link.
                'download': {'interface': getattr(self, 'ifb', None), 'redirected': counters[5], 'unbound_tcp': counters[6], 'bound_without_class': counters[7], 'scope': 'verified established TCP sockets on the selected interface, including leased Wine owners. UDP, listeners, fragments and IPv6 extension headers are uncovered'}}

    def budget_activity(self):
        # Measured parent-class counters (local shaping activity), NOT proof
        # that the budget is the end-to-end bottleneck or that priority worked.
        if not any(self.applied_budget.values()):
            return None
        try:
            cmds = [('-s', 'class', 'show', 'dev', self.dev, 'classid', self.handle(BUDGET_MINOR))]
            if getattr(self, 'ifb', None):
                cmds.append(('-s', 'class', 'show', 'dev', self.ifb, 'classid', self.dl_handle(BUDGET_MINOR)))
            out = {}
            for name, c in zip(('upload', 'download'), cmds):
                r = json.loads(self.call('tc', '-s', '-j', *c[1:]))
                st = (r[0].get('stats') if r else None) or {}
                out[name] = {k: st.get(k) for k in ('bytes', 'packets', 'drops', 'overlimits', 'backlog', 'qlen')}
            return out
        except (RuntimeError, ValueError, IndexError):
            return None

    def withdraw_download(self):
        # Best effort on fault: stop redirecting so a vanished/foreign IFB cannot
        # drop bound traffic while leases run out. Never touches firewall state.
        try:
            if (getattr(self, 'pin', None) and (self.pin / 'download').exists() and
                    self.ids and json.loads(self.k('ids')) == self.ids):
                self.k('download', '0', '0', '0')
        except Exception:
            pass

    def close(self):
        if not self.closed:
            try:
                try:
                    self.cleanup_objects()
                except AdapterUnavailable:
                    self.retire_missing_adapter()
                self.closed = True
            finally:
                if getattr(self, 'kernel_worker', None):
                    self.kernel_worker.close()
                if getattr(self, 'route_worker', None):
                    self.route_worker.shutdown(wait=True)
                if getattr(self, 'proof_worker', None):
                    self.proof_worker.close()
                if getattr(self, 'socket_worker', None):
                    self.socket_worker.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--preflight', action='store_true')
    p.add_argument('--cleanup-only', action='store_true')
    p.add_argument('--resume-generation', default='')
    p.add_argument('--interface', required=True)
    p.add_argument('--state', required=True)
    p.add_argument('--helpers', required=True)
    p.add_argument('--lab-parent-netns', default='')
    p.add_argument('--host-trial', action='store_true', help='explicit startup-only experimental host trial; no hardware certification')
    args = p.parse_args()
    if args.preflight:
        c = object.__new__(Controller); c.dev = args.interface
        result = c.preflight()
        result['deployment_mode'] = 'host-trial' if args.host_trial else 'structural-preflight-only'
        result['activation_authorized'] = False
        if args.host_trial and (args.lab_parent_netns or result['topology'] not in NIC_TOPOLOGIES):
            result['supported'] = False
            result['reasons'].append('host trial requires no lab parent flag and a direct single-queue NIC with a restorable default root')
        print(json.dumps(result), flush=True)
        return
    c = None
    def stop(*unused):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        c = Controller(args)
        if args.cleanup_only:
            print(json.dumps({'stopped': True}), flush=True)
            return
        print(json.dumps({'status': 'Applying', 'ready': True, 'generation': c.token, 'scope': 'experimental host-trial' if args.host_trial else 'isolated M1'}), flush=True)
        poll = selectors.DefaultSelector(); poll.register(sys.stdin.buffer, selectors.EVENT_READ)
        buf = b''
        while True:
            if time.monotonic() - c.last_tick >= 1:
                try:
                    c.tick()
                except Exception as e:
                    c.fault = str(e); c.withdraw_download(); print(json.dumps({'status': 'Unsupported', 'error': str(e), 'leases': 'expire within5s'}), flush=True); break
            for key, _ in poll.select(maintenance_wait(c.last_tick, time.monotonic())):
                chunk = os.read(key.fileobj.fileno(), 4096)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 256 * 1024:  # bounded rezone for the whole map
                    raise ValueError('bounded command buffer exceeded')
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    try:
                        req = json.loads(line); op = req['op']
                        if op == 'bind':
                            result = c.bind(req)
                        elif op in ('bind_many', 'bind_group'):
                            result = c.bind_many(req)
                        elif op == 'renew_wine_group':
                            result = {'results': c.renew_wine_group(req['rows'])}
                        elif op == 'renew_wine':
                            result = c.renew_wine(req)
                        elif op == 'rezone':
                            result = c.rezone(req)
                        elif op == 'cap':
                            if req['app'] not in c.apps: raise ValueError('unknown application')
                            c.set_cap(req['app'], req.get('rate') or 0, req.get('download_rate') or 0, req.get('priority')); result = c.status()
                        elif op == 'quiesce':
                            c.quiesce()
                            result = {'quiesced': True}
                        elif op == 'policy':
                            c.set_policy(req); result = c.status()
                        elif op == 'remove':
                            c.remove(req['app']); result = c.status()
                        elif op == 'observe':
                            if c.verified_at is None or time.monotonic() - c.verified_at >= .35:
                                c.verify()
                            result = c.status()
                        elif op == 'status':
                            result = c.status()
                        elif op == 'stop':
                            c.close(); print(json.dumps({'stopped': True}), flush=True); return
                        else:
                            raise ValueError('unknown operation')
                        print(json.dumps(result), flush=True)
                    except (ValueError, KeyError) as e:
                        c.partial.append(str(e)); c.partial = c.partial[-8:]
                        print(json.dumps({'status': 'Partial', 'error': str(e)}), flush=True)
                    except Exception as e:
                        c.fault = str(e); print(json.dumps({'status': 'Unsupported', 'error': str(e)}), flush=True); return
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(json.dumps({'status': 'Unsupported', 'error': str(e)}), flush=True)
        sys.exit(1)
    finally:
        if c and not c.closed:
            try:
                c.close()
            except Exception as e:
                print(json.dumps({'status': 'Unsupported', 'cleanup_refused': str(e), 'leases': 'expire within5s'}), flush=True)


if __name__ == '__main__':
    main()
