// Model a network-relative helper that can only see the linear head.
#include <arpa/inet.h>
#include <assert.h>
#include <linux/bpf.h>
#include <string.h>

typedef __u32 u32;
#define bpf_ntohs ntohs
#define bpf_htons htons
#define bpf_ntohl ntohl
static unsigned char frame[1600];
static unsigned net, linear, pulls, reject, invisible;

static int bpf_skb_load_bytes_relative(struct __sk_buff *skb, u32 offset, void *out, u32 len, u32 start) {
    assert(start == BPF_HDR_START_NET);
    if (net + offset + len > linear || net + offset + len > skb->len)
        return -1;
    memcpy(out, frame + net + offset, len);
    return 0;
}
int bpf_skb_pull_data(struct __sk_buff *skb, u32 len) {
    assert(++pulls == 1 && len && len <= 42 && len <= skb->len);
    if (reject)
        return -1;
    if (!invisible)
        linear = len;
    return 0;
}

#include "../bpf/udp_header.h"

static int read_frame(struct hdr h, unsigned offset, unsigned head, unsigned size, unsigned want_pulls) {
    struct __sk_buff skb = {.len = size};
    struct hdr read = {};
    pulls = 0;
    net = offset;
    linear = head;
    memcpy(frame + net, &h, sizeof(h));
    int err = load_arrival_header(&skb, &read);
    assert(pulls == want_pulls);
    if (err)
        return 0;
    assert(!memcmp(&read, &h, sizeof(h)));
    return udp_target(&read) && standard_header(&read);
}

int main(void) {
    struct hdr h = {.ver = 0x45, .proto = 17, .src = htonl(0xc0000201), .dst = htonl(0xc0000202),
                    .sp = htons(8123), .dp = htons(4321), .len = htons(1228), .ulen = htons(1208)};
    assert(sizeof(h) == 28);
    assert(read_frame(h, 14, 42, 1242, 0));
    assert(!read_frame(h, 0, 0, 0, 0));
    assert(!read_frame(h, 0, 20, 27, 0));
    assert(read_frame(h, 14, 0, 1242, 1));
    struct hdr empty = h;
    empty.len = htons(28);
    empty.ulen = htons(8);
    assert(read_frame(empty, 0, 20, 28, 1));
    assert(read_frame(empty, 14, 34, 42, 1));
    assert(read_frame(h, 14, 34, 1242, 1));
    assert(read_frame(h, 14, 41, 1242, 1));
    assert(read_frame(h, 0, 20, 1228, 1));
    reject = 1;
    assert(!read_frame(h, 14, 34, 1242, 1));
    reject = 0;
    invisible = 1;
    assert(!read_frame(h, 14, 34, 1242, 1));
    invisible = 0;
    assert(!read_frame(h, 14, 34, 41, 1));
    // Never invent an offset or decode a transport tuple from the wrong bytes.
    assert(!read_frame(h, 18, 38, 1246, 1));
    h.proto = 6;
    assert(!read_frame(h, 14, 34, 1242, 0));
    h.proto = 17;
    h.ver = 0x46;
    assert(!read_frame(h, 14, 34, 1242, 1));
    h.ver = 0x45;
    h.frag = htons(0x2000);
    assert(!read_frame(h, 14, 34, 1242, 1));
    h.frag = 0;
    h.ulen = htons(7);
    assert(!read_frame(h, 14, 34, 1242, 1));
    h.ulen = htons(1207);
    assert(!read_frame(h, 14, 34, 1242, 1));
    h.ulen = htons(1208);
    h.dst = htonl(0xe0000001);
    assert(!read_frame(h, 14, 34, 1242, 1));
    h.dst = htonl(0xc0000202);
    h.sp = htons(67);
    h.dp = htons(68);
    assert(!read_frame(h, 14, 34, 1242, 1));
    return 0;
}
