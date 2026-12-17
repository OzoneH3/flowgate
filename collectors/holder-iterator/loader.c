// SPDX-License-Identifier: MIT
// Hand off unattached programs. There are no persistent maps, hooks, pins or
// background helper processes. SCM_RIGHTS gives the daemon its own references.
#include "fds.skel.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
const char flowgate_fd_iterator_protocol[] __attribute__((used)) = "FLOWGATE_FD_ITERATOR=4";

static int send_programs(struct fds_bpf *s, int count) {
  int fds[3] = {bpf_program__fd(s->progs.fds), -1, -1};
  if (count >= 2) fds[1] = bpf_program__fd(s->progs.leader_files);
  if (count == 3) fds[2] = bpf_program__fd(s->progs.task_roster);
  const char *names[] = {"fds", "leader_files", "task_roster"};
  unsigned char payload[5 + 3 * 8] = "FGFI4";
  if (count == 3) payload[4] = '5';
  for (int i = 0; i < count; ++i) {
    struct bpf_prog_info info = {0};
    unsigned len = sizeof(info);
    if (bpf_obj_get_info_by_fd(fds[i], &info, &len) ||
        info.type != BPF_PROG_TYPE_TRACING || strcmp(info.name, names[i]))
      return 1;
    memcpy(payload + 5 + i * 8, info.tag, 8);
  }
  size_t bytes = count * sizeof(int);
  struct iovec io = {.iov_base = payload, .iov_len = 5 + count * 8};
  char control[CMSG_SPACE(sizeof(fds))] = {0};
  struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = control,
                       .msg_controllen = CMSG_SPACE(bytes)};
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  c->cmsg_len = CMSG_LEN(bytes);
  memcpy(CMSG_DATA(c), fds, bytes);
  return sendmsg(3, &msg, MSG_NOSIGNAL) == (ssize_t)io.iov_len ? 0 : 1;
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  int bulk = !strcmp(argv[1], "--send-roster-fds");
  if (!bulk && strcmp(argv[1], "--send-program-fd")) return 2;
  struct fds_bpf *s = fds_bpf__open();
  if (!s) return 1;
  if ((!bulk && bpf_program__set_autoload(s->progs.task_roster, false)) ||
      fds_bpf__load(s)) {
    fds_bpf__destroy(s);
    s = NULL;
  }
  int count = bulk ? 3 : 2;
  if (!s) {
    if (bulk) return 1;
    // Lack of the optional task query must not disable task_file enumeration.
    count = 1;
    s = fds_bpf__open();
    if (!s) return 1;
    if (bpf_program__set_autoload(s->progs.task_roster, false) ||
        bpf_program__set_autoload(s->progs.leader_files, false) || fds_bpf__load(s)) {
      fds_bpf__destroy(s);
      return 1;
    }
  }
  int result = send_programs(s, count);
  fds_bpf__destroy(s);
  return result;
}
