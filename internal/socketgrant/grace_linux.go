//go:build socketprototype

package socketgrant

/*
#include <errno.h>
#include <unistd.h>
#include <bpf/bpf.h>

// On audited kernels a successful BPF_MAP_UPDATE_ELEM on an ARRAY_OF_MAPS
// calls maybe_wait_bpf_programs -> synchronize_rcu. No attachment, packet
// data or privilege is shared with the fence. Both FDs are local to the
// worker, including across simultaneous route and gate destruction.
static int fg_network_grace(void) {
 int inner=bpf_map_create(BPF_MAP_TYPE_ARRAY,NULL,4,4,1,NULL);
 if(inner<0)return -errno;
 LIBBPF_OPTS(bpf_map_create_opts,opts,.inner_map_fd=inner);
 int outer=bpf_map_create(BPF_MAP_TYPE_ARRAY_OF_MAPS,NULL,4,4,1,&opts);
 int err=-errno;
 if(outer>=0) {
  unsigned int zero=0;
  err=bpf_map_update_elem(outer,&zero,&inner,BPF_ANY)?-errno:0;
  close(outer);
 }
 close(inner);
 return err;
}
*/
import "C"

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
)

// The wait through NFQUEUE enqueue is a kernel implementation property,
// not a promise of the BPF syscall ABI. Accept only the reviewed kernel
// build exercised by the pre-ID guest test. A version prefix or a timing
// probe cannot qualify a different build.
func reviewedGraceKernel() bool {
	f, err := os.Open("/sys/kernel/notes")
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 65537))
	return err == nil && n <= 65536 && fmt.Sprintf("%x", h.Sum(nil)) == "f6e2fddfc16eb576acc7bc8650cb4f811fecd2209b5df64badecd152042c4b0e"
}

func networkGrace() error { return code(C.fg_network_grace()) }
