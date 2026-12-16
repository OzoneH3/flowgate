// One low identifier and a boot-microsecond witness cross both handoffs.
// The UDP arrival gate owns the receive timestamp until selected delivery.
// Never use the identifier alone to consume or release an incoming item.
#define RX_ID 0x0fffffffU
#define RX_ARRIVAL 0x80000000U
#define RX_RESPONSE 0x90000000U
#define RX_TEMP 0xa0000000U
#define RX_ORDINARY 0xb0000000U
#define RX_BOUND 0xc0000000U
#define RX_LIFE 61000000000ULL
#define SK_LIFE 180000000000ULL
#define NEXT (-1)
#define SHOT 2

struct object {
    u64 label, closed;
};
struct arrival {
    struct flow flow;
    u64 label, start, session, original_stamp;
    u32 priority, wire;
};
struct sent {
    u64 cookie, end, attachment, start;
    u32 wire, continued;
};
MAP(arrivals, HASH, struct receipt_key, struct arrival, 8192);
// A fresh map starts strictly after installation. Within a map, serialize
// only number allocation. At each rollover every stamp in the next cycle
// must be greater than every stamp in every earlier cycle. A delayed CPU
// can lose its own item, never a new packet with the same low number.
struct sequence {
    u64 count, high, floor_us, wraps, deferred, no_listener, occupied, closed, unsupported;
    u32 cursor;
    struct bpf_spin_lock lock;
};
MAP(serial, ARRAY, u32, struct sequence, 1);
#define RX_SLOTS RX_ID
static __always_inline u32 allocate(struct sequence *s, u64 us, u64 *label) {
    u32 id = 0;
    bpf_spin_lock(&s->lock);
    if (us <= s->floor_us || (s->cursor == RX_SLOTS && us <= s->high) || s->count == ~0ULL) {
        s->deferred++;
    } else {
        if (s->cursor == RX_SLOTS) {
            s->floor_us = s->high;
            s->cursor = 0;
            s->wraps++;
        }
        if (us > s->high)
            s->high = us;
        *label = ++s->count;
        id = ++s->cursor;
    }
    bpf_spin_unlock(&s->lock);
    return id;
}
MAP(ordinary, HASH, struct flow, struct sent, 8192);
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct object);
} recipients SEC(".maps");

// A tombstone also covers a listener that was already open when activated.
// A close and a first lookup use the same per-socket storage. Never re-enrol
// a closed listener, even when a connected skb still references it.
SEC("cgroup/sock_release")
int release_gate(struct bpf_sock *sk) {
    if (sk->protocol != 17 || (sk->family != 2 && sk->family != 10))
        return 1;
    struct object retired = {.closed = 1};
    struct object *v = bpf_sk_storage_get(&recipients, sk, &retired, BPF_SK_STORAGE_GET_F_CREATE);
    if (v)
        v->closed = 1;
    return 1;
}
static __always_inline int udp_target(struct hdr *h) {
    u32 dst = bpf_ntohl(h->dst);
    if (h->proto != 17 || !dst || dst == 0xffffffff || (dst >> 28) == 14)
        return 0;
    return !(h->sp == bpf_htons(67) && h->dp == bpf_htons(68));
}
static __always_inline int standard_header(struct hdr *h) {
    return h->ver == 0x45 && !(h->frag & bpf_htons(0x3fff)) && h->sp && h->dp &&
           bpf_ntohs(h->ulen) >= 8 && bpf_ntohs(h->ulen) + 20 == bpf_ntohs(h->len);
}
static __always_inline void receive_flow(struct flow *f, struct hdr *h, u32 index) {
    f->local = bpf_ntohl(h->dst);
    f->peer = bpf_ntohl(h->src);
    f->iface = index;
    f->sport = bpf_ntohs(h->dp);
    f->dport = bpf_ntohs(h->sp);
}
static __always_inline int before_queue(struct __sk_buff *skb) {
    u32 zero = 0, index = skb->ifindex;
    if (skb->protocol != bpf_htons(0x0800) || skb->pkt_type != 0)
        return NEXT;
    struct hdr h = {};
    if (bpf_skb_load_bytes_relative(skb, 0, &h, sizeof(h), BPF_HDR_START_NET) || !udp_target(&h))
        return NEXT;
    struct health *hp = bpf_map_lookup_elem(&liveness, &zero);
    // During startup and shutdown the independent nft boundary owns the gap.
    if (!hp)
        return NEXT;
    struct health health = *hp;
    u32 *wp = bpf_map_lookup_elem(&wires, &index);
    if (!wp || !*wp || !standard_header(&h))
        return SHOT;
    struct arrival t = {.priority = skb->priority, .session = health.generation, .wire = *wp};
    receive_flow(&t.flow, &h, index);
    t.start = bpf_ktime_get_boot_ns();
    if (!t.session || t.start >= health.until)
        return SHOT;
    struct sequence *seq = bpf_map_lookup_elem(&serial, &zero);
    if (!seq)
        return SHOT;
    u64 next = 0;
    u32 id = allocate(seq, t.start / 1000, &next);
    if (!id)
        return SHOT;
    // A scheduled-delivery clock is not receive metadata. Never convert it
    // or hand the skb to a different scheduling domain on this path.
    if (skb->tstamp_type != 0) {
        __sync_fetch_and_add(&seq->unsupported, 1);
        return SHOT;
    }
    t.original_stamp = skb->tstamp;
    struct bpf_sock_tuple q = {};
    q.ipv4.saddr = h.src;
    q.ipv4.daddr = h.dst;
    q.ipv4.sport = h.sp;
    q.ipv4.dport = h.dp;
    struct bpf_sock *sk = bpf_sk_lookup_udp(skb, &q, sizeof(q.ipv4), BPF_F_CURRENT_NETNS, 0);
    if (!sk) {
        __sync_fetch_and_add(&seq->no_listener, 1);
        struct event e = {.dir = 2, .when = t.start, .flow = t.flow};
        record(skb, RX_ARRIVAL | id, &e, NO_LISTENER);
        return SHOT;
    }
    struct object init = {.label = next};
    struct object *v = bpf_sk_storage_get(&recipients, sk, &init, BPF_SK_STORAGE_GET_F_CREATE);
    if (v && !v->closed)
        t.label = v->label;
    bpf_sk_release(sk);
    struct receipt_key receipt = {.us = t.start / 1000, .mark = id};
    if (!t.label || bpf_map_update_elem(&arrivals, &receipt, &t, BPF_NOEXIST)) {
        struct event e = {.dir = 2, .when = t.start, .flow = t.flow};
        if (t.label)
            __sync_fetch_and_add(&seq->occupied, 1);
        else
            __sync_fetch_and_add(&seq->closed, 1);
        record(skb, RX_ARRIVAL | id, &e, NO_ARRIVAL);
        return SHOT;
    }
    skb->tstamp = t.start;
    skb->priority = RX_ARRIVAL | id;
    return NEXT;
}
SEC("tcx/ingress") int wire_first(struct __sk_buff *skb) { return before_queue(skb); }
SEC("tcx/ingress") int wire_second(struct __sk_buff *skb) { return before_queue(skb); }

// Independent evidence of an ordinary send reaching egress, including an
// accelerated one. This can only narrow an otherwise eligible reverse flow.
// The daemon separately verifies the socket, application and current policy.
static __always_inline int ordinary_send(struct __sk_buff *skb, u32 index) {
    u32 zero = 0;
    u32 *wp = bpf_map_lookup_elem(&wires, &index);
    if (!wp || !*wp)
        return 1;
    struct sent s = {.wire = *wp};
    struct health *hp = bpf_map_lookup_elem(&liveness, &zero);
    u64 n = bpf_ktime_get_boot_ns();
    if (!hp || !hp->generation || n >= hp->until)
        return 1;
    // Policy edits invalidate permits, but the fact of a past send
    // remains true within this activation and wire generation.
    s.attachment = hp->attachment;
    struct hdr h = {};
    if (bpf_skb_load_bytes(skb, 0, &h, sizeof(h)) || !udp_target(&h) || !standard_header(&h))
        return 1;
    struct flow f = {.local = bpf_ntohl(h.src),
                     .peer = bpf_ntohl(h.dst),
                     .iface = index,
                     .sport = bpf_ntohs(h.sp),
                     .dport = bpf_ntohs(h.dp)};
    s.cookie = bpf_get_socket_cookie(skb);
    s.start = n;
    struct sent *prior = bpf_map_lookup_elem(&ordinary, &f);
    if (prior && !prior->continued && prior->wire == s.wire && prior->attachment == s.attachment &&
        prior->cookie == s.cookie && n < prior->end)
        s.start = prior->start;
    s.end = n + SK_LIFE;
    if (!s.cookie || bpf_map_update_elem(&ordinary, &f, &s, BPF_ANY))
        bpf_map_delete_elem(&ordinary, &f);
    return 1;
}
static __always_inline int receiver_ok(struct __sk_buff *skb, u64 label) {
    struct bpf_sock *sk = skb->sk;
    if (!sk || !label)
        return BAD_RECEIVER;
    struct object *v = bpf_sk_storage_get(&recipients, sk, 0, 0);
    if (!v || v->label != label)
        return BAD_RECEIVER;
    if (v->closed)
        return CLOSED_RECEIVER;
    return 0;
}
static __always_inline int ordinary_reply(struct flow *f, u64 cookie, u32 wire, u64 attachment,
                                          u64 arrived, u64 stamp) {
    struct sent *s = bpf_map_lookup_elem(&ordinary, f);
    return s && s->wire == wire && s->cookie == cookie && s->attachment == attachment && attachment && s->start &&
           s->start <= arrived && stamp < s->end;
}
