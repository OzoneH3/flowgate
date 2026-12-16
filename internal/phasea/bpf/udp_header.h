#include <linux/if_ether.h>

struct hdr {
    __u8 ver, tos;
    __be16 len, id, frag;
    __u8 ttl, proto;
    __be16 sum;
    __be32 src, dst;
    __be16 sp, dp, ulen, check;
};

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

static __always_inline int load_arrival_header(struct __sk_buff *skb, struct hdr *h) {
    if (!bpf_skb_load_bytes_relative(skb, 0, h, sizeof(*h), BPF_HDR_START_NET))
        return 0;

    // Some RX drivers leave only the IP header in the linear head. Avoid
    // touching unrelated traffic when the protocol byte is already visible.
    __u8 proto;
    if (!bpf_skb_load_bytes_relative(skb, __builtin_offsetof(struct hdr, proto), &proto,
                                     sizeof(proto), BPF_HDR_START_NET) && proto != 17)
        return -1;

    // Pull at most one Ethernet + fixed IPv4/UDP header. ETH_HLEN bounds
    // the work, never the offset. Only a successful network-relative reread
    // can supply the tuple, even if a driver exposes a different layout.
    u32 need = ETH_HLEN + sizeof(*h);
    if (skb->len < need)
        need = skb->len;
    if (need < sizeof(*h) || bpf_skb_pull_data(skb, need))
        return -1;
    return bpf_skb_load_bytes_relative(skb, 0, h, sizeof(*h), BPF_HDR_START_NET);
}
