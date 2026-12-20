// SPDX-License-Identifier: GPL-2.0-only
// Fresh per-TID file enumeration. No hooks, pins, policy or cached ownership.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
struct row { __u64 inode; __u32 fd; __u32 end; };
SEC("iter/task_file")
int fds(struct bpf_iter__task_file *ctx) {
  struct row r = {};
  struct file *file = ctx->file;
  if (!file) {
    r.end = 1;
    bpf_seq_write(ctx->meta->seq, &r, sizeof(r));
    return 0;
  }
  r.fd = ctx->fd;
  // The iterator holds a live file reference. Direct CO-RE loads on
  // referenced objects may return zero on fault. Explicitly re-read zero
  // fields with an error-reporting helper (anonymous files can have no type).
  struct inode *i = file->f_inode;
  struct super_block *sb = i ? i->i_sb : 0;
  if (!i || !sb) r.end = 2;
  else {
    unsigned short mode = i->i_mode;
    unsigned long magic = sb->s_magic;
    if ((!mode && bpf_core_read(&mode, sizeof(mode), &i->i_mode)) ||
        (!magic && bpf_core_read(&magic, sizeof(magic), &sb->s_magic))) r.end = 2;
    if (!r.end && (mode & 0170000) == 0140000 && magic == 0x534f434b) {
      r.inode = i->i_ino;
      if (!r.inode) r.end = 2;
    }
  }
  // PID-selected iteration may visit several distinct tables with overlapping
  // FD numbers. Tag valid rows with the task that supplied the table.
  if (!r.end) {
    struct task_struct *task = ctx->task;
    int tid = task ? task->pid : 0;
    if (tid <= 0 ||
        (__u32)tid > 0x3fffffff) r.end = 2;
    else r.end = (__u32)tid << 2;
  }
  // seq_file manages buffer overflow/retry. The iterator callback must return
  // a verifier-bounded value, not the helper's arbitrary signed result.
  // Userspace requires a complete record stream and the final trailer.
  bpf_seq_write(ctx->meta->seq, &r, sizeof(r));
  return 0;
}

// TID-selected, one observation followed by a trailer. Only the relationship
// leaves the kernel. A null/unreadable table is never evidence of sharing.
// The task is held by the iterator and its group leader survives the task.
SEC("iter/task")
int leader_files(struct bpf_iter__task *ctx) {
  struct task_struct *task = ctx->task, *leader = 0;
  struct files_struct *files = 0, *other = 0;
  __u8 result = 0; // trailer
  if (task) {
    result = 3; // unavailable
    if (!bpf_core_read(&leader, sizeof(leader), &task->group_leader) && leader &&
        !bpf_core_read(&files, sizeof(files), &task->files) && files &&
        !bpf_core_read(&other, sizeof(other), &leader->files) && other)
      result = files == other ? 1 : 2;
  }
  bpf_seq_write(ctx->meta->seq, &result, sizeof(result));
  return 0;
}
// Optional, freshly selected all-task inventory. Never export kernel pointers.
// Userspace may only use matching singleton records for negative filtering.
struct task_record {
  __u64 born;
  __u32 tid, group, threads, state;
};
SEC("iter/task")
int task_roster(struct bpf_iter__task *ctx) {
  struct task_record r = {};
  struct task_struct *task = ctx->task;
  if (task) {
    struct signal_struct *sig = 0;
    if (bpf_core_read(&r.tid, sizeof(r.tid), &task->pid) ||
        bpf_core_read(&r.group, sizeof(r.group), &task->tgid) ||
        bpf_core_read(&r.born, sizeof(r.born), &task->start_boottime) ||
        bpf_core_read(&sig, sizeof(sig), &task->signal) || !sig ||
        bpf_core_read(&r.threads, sizeof(r.threads), &sig->nr_threads) ||
        bpf_core_read(&r.state, sizeof(r.state), &task->exit_state) ||
        !r.tid || !r.group)
      r.state = ~0U;
  }
  bpf_seq_write(ctx->meta->seq, &r, sizeof(r));
  return 0;
}
char LICENSE[] SEC("license") = "GPL";
