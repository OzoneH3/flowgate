"""Exercise the actual classifier decision with deterministic map helpers."""
import pathlib
import subprocess
import tempfile
import unittest


class SparseTests(unittest.TestCase):
    def test_many_flows_share_one_clock_per_direction(self):
        src = pathlib.Path(__file__).with_name('shaping.bpf.h').read_text()
        decision = src[src.index('static __always_inline int sparse_room'):src.rindex('#endif')]
        harness = r"""
#include <assert.h>
#include <stdint.h>
typedef uint32_t __u32;
typedef uint64_t __u64;
#define FG_SPARSE 2
#define FG_DEFAULT_MINOR 0xfffe
#define FG_SPARSE_MINOR 0xfff2
#define BPF_ANY 0
struct fg_pkt { unsigned egress; };
struct activity { __u64 last, ready, debt; } rows[200];
struct sparse_clock { int lock; __u64 finish; } clocks[2];
int flow_spacing, sparse_clocks;
#define bpf_spin_lock(p) assert(++*(p)==1)
#define bpf_spin_unlock(p) assert(--*(p)==0)
static void *bpf_map_lookup_elem(int *map, const void *key) {
    return map == &sparse_clocks ? (void *)&clocks[*(unsigned *)key] :
                                 (void *)&rows[*(unsigned *)key];
}
static int bpf_map_update_elem(int *map, const struct fg_pkt *key,
                               const struct activity *a, int flag) {
    rows[key->egress] = *a;
    return 0;
}
"""
        # Model independent previously qualified tuples at one instant.
        harness += decision + r"""
int main(void) {
    __u64 t = 1000000000;
    struct fg_pkt p = {};
    // Learning during TCX setup must neither admit nor charge a packet.
    assert(observe_spacing(&p,t-150000000,128,0)==FG_DEFAULT_MINOR);
    assert(observe_spacing(&p,t-10000000,128,0)==FG_DEFAULT_MINOR);
    assert(clocks[0].finish==0);
    assert(default_queue(2,&p,t,128)==FG_SPARSE_MINOR);
    assert(clocks[0].finish==t+128*4000);
    clocks[0].finish=0;
    rows[0]=(struct activity){0};
    assert(observe_spacing(&p,t-150000000,128,0)==FG_DEFAULT_MINOR);
    assert(observe_spacing(&p,t-10000000,5000,0)==FG_DEFAULT_MINOR);
    assert(default_queue(2,&p,t,128)==FG_DEFAULT_MINOR);
    assert(clocks[0].finish==0);
    rows[0]=(struct activity){0};
    assert(default_queue(2, &p, t, 128) == FG_DEFAULT_MINOR);
    for (int i=0; i<128; ++i) {
        rows[0] = (struct activity){.last=t-1, .ready=t};
        assert(default_queue(2,&p,t,128) == (i<64 ? FG_SPARSE_MINOR : FG_DEFAULT_MINOR));
    }
    assert(sparse_room(1,t,128));
    assert(!sparse_room(0,t,1));
    assert(sparse_room(0,t+4000,1));
    assert(!sparse_room(0,t+4000,1));
    assert(default_queue(0,&p,t+500000000,64)==FG_DEFAULT_MINOR);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as d:
            exe = pathlib.Path(d) / 'clock'
            subprocess.run(['cc', '-O2', '-x', 'c', '-', '-o', exe],
                           input=harness, text=True, check=True)
            subprocess.run([exe], check=True)
