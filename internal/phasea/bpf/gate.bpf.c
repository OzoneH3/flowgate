// Verify the verdict after NFQUEUE and the socket selected by UDP.
// IPv4, no fragments, headers and userspace ABI in native byte order.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

typedef __u16 u16;
typedef __u32 u32;
typedef __u64 u64;

struct flow {
    u32 local, peer, iface;
    u16 sport, dport;
};
struct lease {
    u64 epoch, end, idle;
    u32 iface, peer;
    u16 lo, hi;
    u32 broad, wire, slot, zone, strict;
};
struct binding {
    struct flow flow;
    u64 epoch;
    u32 wire, slot;
};
struct receipt_key {
    u64 us;
    u32 mark, pad;
};
struct ticket {
    struct binding key;
    u64 cutoff, session, version;
    u32 priority, zone;
    u64 recipient, label, arrival, original_stamp;
    u64 trace; /* opaque diagnostic correlation only */
};
struct health {
    u64 generation, until, attachment;
};
struct pin {
    u64 version, cookie, end;
};
struct conversation {
    struct binding key;
    u64 version;
};
struct reverse {
    u64 end, cookie, start;
};
struct event {
    u64 when, cookie, epoch, limit;
    struct flow flow;
    u32 result, dir;
    u64 version;
    u32 restored, ticket;
    u64 trace;
};
struct hdr {
    __u8 ver, tos;
    __be16 len, id, frag;
    __u8 ttl, proto;
    __be16 sum;
    __be32 src, dst;
    __be16 sp, dp, ulen, check;
};
#define MAP(name, type_, k, v, count)                                                              \
    struct {                                                                                       \
        __uint(type, BPF_MAP_TYPE_##type_);                                                        \
        __uint(max_entries, count);                                                                \
        __type(key, k);                                                                            \
        __type(value, v);                                                                          \
    } name SEC(".maps")
MAP(wires, HASH, u32, u32, 8);
MAP(active, HASH, u32, struct lease, 8);
MAP(pending, HASH, struct receipt_key, struct ticket, 16384);
MAP(bindings, HASH, struct binding, struct pin, 8192);
MAP(returns, HASH, struct conversation, struct reverse, 8192);
MAP(liveness, HASH, u32, struct health, 1);
MAP(denied, HASH, struct binding, u64, 8192);
MAP(audit, LRU_HASH, u32, struct event, 8192);

enum {
    PASS_SEND = 1,
    PASS_BOUND = 2,
    PASS_BROAD = 3,
    BAD_HEADER = 10,
    BAD_TICKET,
    BAD_FLOW,
    STALE,
    EXPIRED,
    OFF_SCOPE,
    NO_COOKIE,
    BAD_PIN,
    NO_ORIGINAL,
    IDLE,
    CHANGED_SOCKET,
    STATE_ERROR,
    NO_LINK,
    RESTRICTED,
    REPLACED,
    UNHEALTHY,
    NO_LISTENER,
    NO_ARRIVAL,
    BAD_RECEIVER,
    CLOSED_RECEIVER,
    NO_SEND,
    OLD_ARRIVAL
};

static __always_inline int record(struct __sk_buff *skb, u32 mark, struct event *e, u32 result) {
    e->result = result;
    e->restored = skb->mark;
    e->ticket = mark;
    bpf_map_update_elem(&audit, &mark, e, BPF_ANY);
    return result <= PASS_BROAD;
}

#include "receiver.h"

// Bit 62 scopes a policy stop to the response direction. The low bits
// contain a boot-clock expiry used by the daemon collector.
static __always_inline int restricted(struct binding *key, u32 dir) {
    u64 *value = bpf_map_lookup_elem(&denied, key);
    return value && (dir == 2 || !(*value & (1ULL << 62)));
}
static __always_inline int gate(struct __sk_buff *skb, u32 dir) {
    u32 mark = skb->priority, index = dir == 1 ? skb->ifindex : skb->ingress_ifindex;
    u32 zero = 0;
    if (skb->protocol != bpf_htons(0x0800))
        return 1;
    if (dir == 1 && (mark & 0xfff80000) != 0xf6a00000)
        return ordinary_send(skb,index);
    if (dir == 2 && (mark & ~RX_ID) != RX_ORDINARY && (mark & ~RX_ID) != RX_BOUND) {
        struct hdr raw={};
        if(!bpf_map_lookup_elem(&wires,&index) || !bpf_map_lookup_elem(&liveness,&zero)) return 1;
        if(bpf_skb_load_bytes(skb,0,&raw,sizeof(raw)) || !udp_target(&raw))return 1;
        struct event absent={.dir=2,.when=bpf_ktime_get_boot_ns()};
        receive_flow(&absent.flow,&raw,index);
        return record(skb,mark,&absent,BAD_TICKET);
    }
    u32 *wp = bpf_map_lookup_elem(&wires, &index);
    // Outside the enrolled pair no marked ticket can be spent. Foreign
    // unqueued traffic on the management device remains independent.
    struct receipt_key receipt = {.mark = mark};
    if (dir == 1 && !wp && !bpf_map_lookup_elem(&pending, &receipt))
        return 1;
    u32 wire = wp ? *wp : 0;
    __u8 protocol = 0;
    if (bpf_skb_load_bytes(skb, 9, &protocol, 1))
        return 0;
    if (protocol != 17)
        return 1;
    struct hdr h = {};
    if (bpf_skb_load_bytes(skb, 0, &h, sizeof(h)))
        return 0;
    struct event e = {.dir = dir};
    e.when = bpf_ktime_get_boot_ns();
    e.cookie = bpf_get_socket_cookie(skb);
    if (!wire)
        return record(skb, mark, &e, NO_LINK);
    if (h.ver != 0x45 || (bpf_ntohs(h.frag) & 0x3fff) || bpf_ntohs(h.ulen) < 8 ||
        bpf_ntohs(h.ulen) + 20 != bpf_ntohs(h.len) || bpf_ntohs(h.len) != skb->len)
        return record(skb, mark, &e, BAD_HEADER);
    struct flow f = {.local = bpf_ntohl(dir == 1 ? h.src : h.dst),
                     .peer = bpf_ntohl(dir == 1 ? h.dst : h.src),
                     .iface = index,
                     .sport = bpf_ntohs(dir == 1 ? h.sp : h.dp),
                     .dport = bpf_ntohs(dir == 1 ? h.dp : h.sp)};
    e.flow = f;
    if (!e.cookie)
        return record(skb, mark, &e, NO_COOKIE);
    // 0xf6a0xxxx is the unissued queue sentinel. The sequence space is separate
    // in the two directions. A missing verdict attribute cannot mint permission.
    if (dir == 1 && (mark & 0xffff0000) != 0xf6a40000)
        return record(skb, mark, &e, BAD_TICKET);
    if (dir == 2)
        receipt.us = skb->tstamp / 1000;
    struct ticket *tp = bpf_map_lookup_elem(&pending, &receipt);
    if (!tp)
        return record(skb, mark, &e, BAD_TICKET);
    struct ticket t = *tp;
    // Do not consume the newer ticket on a stale handoff. A failed
    // comparison is terminal, even for an otherwise identical UDP flow.
    if (dir == 2 && (!t.arrival || skb->tstamp != t.arrival))
        return record(skb, mark, &e, OLD_ARRIVAL);
    if (bpf_map_delete_elem(&pending, &receipt))
        return record(skb, mark, &e, BAD_TICKET);
    struct binding key = t.key;
    e.epoch = key.epoch;
    e.trace = t.trace;
    e.version = t.version;
    if (key.flow.iface != f.iface || key.flow.local != f.local || key.flow.peer != f.peer ||
        key.flow.sport != f.sport || key.flow.dport != f.dport)
        return record(skb, mark, &e, BAD_FLOW);
    if (dir == 2 && (mark & ~RX_ID) == RX_ORDINARY) {
        // A cookie is supplied by the actual daemon, independently of TCX.
        // An established ordinary return also needs its own prior send.
        e.limit=t.cutoff;
        if (key.epoch || t.recipient!=e.cookie || key.wire!=wire)
            return record(skb,mark,&e,BAD_RECEIVER);
        struct health *live = bpf_map_lookup_elem(&liveness,&zero);
        if(t.version && (!live || !ordinary_reply(&f,e.cookie,wire,live->attachment,t.arrival,bpf_ktime_get_boot_ns())))
            return record(skb,mark,&e,NO_SEND);
        int rx=receiver_ok(skb,t.label);
        if(rx) return record(skb,mark,&e,rx);
        struct health *hp=bpf_map_lookup_elem(&liveness,&zero);
        wp=bpf_map_lookup_elem(&wires,&index);
        e.when=bpf_ktime_get_boot_ns();
        if(!hp || hp->generation!=t.session || e.when>=hp->until || !wp || *wp!=wire)
            return record(skb,mark,&e,UNHEALTHY);
        if(e.when>=t.cutoff)return record(skb,mark,&e,EXPIRED);
        skb->tstamp=t.original_stamp;
        skb->priority=t.priority;
        return record(skb,mark,&e,PASS_BOUND);
    }
    struct lease *lp = bpf_map_lookup_elem(&active, &key.slot);
    if (!lp || !key.epoch || key.epoch != lp->epoch)
        return record(skb, mark, &e, STALE);
    struct lease l = *lp;
    if (l.broad || l.strict>1 || !l.wire || !l.iface || !l.lo || l.lo!=l.hi || (t.zone != 1 && t.zone != 2) || t.zone != l.zone || wire != key.wire || (l.wire && l.wire != wire) || (l.iface && l.iface != index) ||
        (l.peer && l.peer != f.peer) || f.dport < l.lo || f.dport > l.hi)
        return record(skb, mark, &e, OFF_SCOPE);
    if (restricted(&key,dir))
        return record(skb, mark, &e, RESTRICTED);
    e.limit = t.cutoff < l.end ? t.cutoff : l.end;
    struct conversation conversation = {.key = key, .version = t.version};
    u32 success = PASS_SEND;
    if (dir == 2) {
        struct reverse *rp = bpf_map_lookup_elem(&returns, &conversation);
        if (!rp)
            return record(skb, mark, &e, NO_ORIGINAL);
        struct reverse r = *rp;
        if (!r.start || t.arrival < r.start)
            return record(skb,mark,&e,NO_ORIGINAL);
        if (r.end < e.limit)
            e.limit = r.end;
        if (r.cookie != e.cookie)
            return record(skb, mark, &e, CHANGED_SOCKET);
        success = PASS_BOUND;
    }
    {
        // This pin lasts through idle reverse expiry. A second socket needs a
        // new reviewed generation, even when it uses unchanged endpoints.
        if (dir == 1 && t.version == 0 && !bpf_map_lookup_elem(&bindings, &key)) {
            struct pin initial = {.cookie = e.cookie, .end = l.end};
            bpf_map_update_elem(&bindings, &key, &initial, BPF_NOEXIST);
        }
        struct pin *pin = bpf_map_lookup_elem(&bindings, &key);
        if (!pin || pin->version != t.version)
            return record(skb, mark, &e, BAD_PIN);
        if (pin->cookie != e.cookie)
            return record(skb, mark, &e, REPLACED);
    }
    struct health *hp = bpf_map_lookup_elem(&liveness, &zero);
    if (!hp || hp->generation != t.session)
        return record(skb, mark, &e, UNHEALTHY);
    u64 health_end = hp->until;
    // Final checks at the gate. A packet already past this point is in flight.
    // No earlier decision can authorize a different generation's reverse path.
    wp = bpf_map_lookup_elem(&wires, &index);
    if (!wp || *wp != wire)
        return record(skb, mark, &e, NO_LINK);
    lp = bpf_map_lookup_elem(&active, &key.slot);
    if (!lp || lp->epoch != key.epoch)
        return record(skb, mark, &e, STALE);
    if (restricted(&key,dir))
        return record(skb, mark, &e, RESTRICTED);
    if (dir==2) {
        int rx=receiver_ok(skb,t.label);
        if(rx) return record(skb,mark,&e,rx);
    }
    e.when = bpf_ktime_get_boot_ns();
    hp = bpf_map_lookup_elem(&liveness, &zero);
    if (!hp || hp->generation != t.session || e.when >= health_end)
        return record(skb, mark, &e, UNHEALTHY);
    if (e.when >= e.limit)
        return record(skb, mark, &e,
                      dir == 2 && e.when < l.end && e.when < t.cutoff ? IDLE : EXPIRED);
    if (dir == 1) {
        struct reverse r = {.cookie=e.cookie,.end=e.when+l.idle,.start=e.when};
        struct reverse *prior = bpf_map_lookup_elem(&returns,&conversation);
        if (prior && prior->cookie==e.cookie && e.when<prior->end)
            r.start=prior->start;
        if (l.end < r.end)
            r.end = l.end;
        if (bpf_map_update_elem(&returns, &conversation, &r, BPF_ANY))
            return record(skb, mark, &e, STATE_ERROR);
    }
    if (dir == 2)
        skb->tstamp = t.original_stamp;
    skb->priority = t.priority;
    return record(skb, mark, &e, success);
}
SEC("cgroup_skb/egress") int send_gate(struct __sk_buff *skb) { return gate(skb, 1); }
SEC("cgroup_skb/ingress") int reply_gate(struct __sk_buff *skb) { return gate(skb, 2); }
char LICENSE[] SEC("license") = "GPL";
