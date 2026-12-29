/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Source-level fixture. The Wine object graph and event loop are stand-ins.
 * SO_COOKIE, inode, procfd census, Unix packets, poll and close are real. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
struct fd
{
    int n;
};
struct fd_ops
{
    void (*poll_event)(struct fd *, int);
};
struct object
{
    const void *ops;
    unsigned int handle_count;
};
struct handle_entry
{
    struct object *ptr;
};
struct handle_table
{
    int last;
    struct handle_entry *entries;
};
struct process
{
    struct handle_table *handles;
    struct fd *msg_fd;
    int id, unix_pid, is_terminating, is_system, startup_state, running_threads, end_time, user_threads;
    long long start_time;
};
struct sock
{
    struct object obj;
    struct fd *fd;
};
static int sock_ops;
static struct handle_table *global_table;
static struct process owners[2];
static unsigned repetitions = 1;
static void enum_processes(int (*cb)(struct process *, void *), void *data)
{
    unsigned int i;
    if (cb(&owners[0], data))
        return;
    for (i = 0; i < repetitions; i++)
        if (cb(&owners[1], data))
            return;
}
static int get_unix_fd(struct fd *fd)
{
    return fd->n;
}
static struct
{
    struct object obj;
} master;
static typeof(master) *master_socket = &master;
struct timeout_user
{
    int active;
};
static struct timeout_user t;
static unsigned global_error;
static struct fd *create_anonymous_fd(const struct fd_ops *ops, int fd, struct object *obj, int opt)
{
    struct fd *f = malloc(sizeof(*f));
    assert(f);
    f->n = fd;
    return f;
}
static struct timeout_user *add_timeout_user(int when, void (*fn)(void *), void *peer)
{
    t.active = 1;
    return &t;
}
static void remove_timeout_user(struct timeout_user *p)
{
    assert(p && p->active);
    p->active = 0;
}
static void release_object(struct fd *f)
{
    assert(!close(f->n));
    free(f);
}
static void set_fd_events(struct fd *fd, int events)
{
    assert(events == POLLIN);
}
#define TICKS_PER_SEC 10000000
#define STARTUP_DONE 1
#include "sock.inc"
#include "handle.inc"
#include "query.inc"

static int trials;
static int pairfd(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    return fd;
}
static int checked(uint64_t *request, size_t n, int expect)
{
    int peer[2];
    struct fg_peer *p = &fg_peers[0];
    struct stat st;
    uint64_t r[8];
    assert(!p->fd && !p->watch);
    assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, peer));
    p->fd = create_anonymous_fd(NULL, peer[0], NULL, 0);
    p->timeout = add_timeout_user(1, NULL, NULL);
    assert(send(peer[1], request, n, 0) == (ssize_t)n);
    fg_poll(p->fd, POLLIN);
    if (!expect)
    {
        assert(recv(peer[1], r, sizeof r, MSG_DONTWAIT) == 0);
    }
    else
    {
        assert(recv(peer[1], r, sizeof r, MSG_DONTWAIT) == sizeof r);
        assert(!memcmp(r, request, 4 * sizeof(*r)));
        assert(!fstat(owners[0].msg_fd->n, &st));
        assert(r[4] == 42 && r[5] == 123456789012345678LL && r[6] == 101 && r[7] == st.st_ino);
    }
    ++trials;
    if (expect == 2)
    {
        assert(p->fd && p->watch == &owners[0] && !p->timeout);
        return peer[1];
    }
    assert(!p->fd && !p->watch && !p->timeout && !t.active);
    close(peer[1]);
    return -1;
}

static int connect_peer(void)
{
    struct sockaddr_un addr;
    socklen_t len = sizeof addr;
    int c = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    assert(c >= 0 && !getsockname(fg_listener->n, (struct sockaddr *)&addr, &len));
    assert(!connect(c, (struct sockaddr *)&addr, len));
    fg_poll(fg_listener, POLLIN);
    return c;
}

/* Uses real SO_PEERCRED inside a disposable user and network namespace.
 * No daemon is present. The protocol deliberately trusts any local root. */
static void peer_capacity(uint64_t *watch)
{
    int clients[FG_SLOTS], c;
    unsigned int i;
    uint64_t reply[8];
    assert(watch[1] == 2);
    if (geteuid() != 0)
    {
        c = connect_peer();
        assert(!fg_peers[0].fd && recv(c, reply, sizeof reply, MSG_DONTWAIT) == 0);
        close(c);
        puts("Non-root client refused");
        return;
    }
    for (i = 0; i < FG_SLOTS; i++)
    {
        clients[i] = connect_peer();
        assert(fg_peers[i].fd && !fg_peers[i].watch);
        assert(send(clients[i], watch, 32, 0) == 32);
        fg_poll(fg_peers[i].fd, POLLIN);
        assert(recv(clients[i], reply, sizeof reply, MSG_DONTWAIT) == sizeof reply);
        assert(fg_peers[i].watch == &owners[0] && !fg_peers[i].timeout);
    }
    c = connect_peer();
    assert(recv(c, reply, sizeof reply, MSG_DONTWAIT) == 0);
    close(c);
    fg_end_process(&owners[0]);
    for (i = 0; i < FG_SLOTS; i++)
    {
        assert(!fg_peers[i].fd && !fg_peers[i].watch);
        assert(recv(clients[i], reply, sizeof reply, MSG_DONTWAIT) == 0);
        close(clients[i]);
    }
    c = connect_peer();
    assert(fg_peers[0].fd && !fg_peers[0].watch);
    close(c);
    fg_poll(fg_peers[0].fd, POLLHUP);
    assert(!fg_peers[0].fd);
    printf("Accepted %u root watches, rejected overflow, read EOF on each and recovered\n", FG_SLOTS);
}

int main(void)
{
    int pair[2][2], i, fd, extra;
    struct stat st;
    struct fd msg[2], target = {pairfd()}, other = {pairfd()};
    struct sock a = {{&sock_ops, 1}, &target}, b = {{&sock_ops, 1}, &other};
    struct handle_entry primary[2] = {{&a.obj}, {&b.obj}}, secondary[1] = {{0}},
                        extra_slot[1] = {{&a.obj}};
    struct handle_table local = {1, primary}, second = {0, secondary}, global = {0, extra_slot};
    uint64_t req[] = {FG_MAGIC, 1, 0, 0, 0};
    socklen_t size = 8;
    assert(!getsockopt(target.n, SOL_SOCKET, SO_COOKIE, &req[2], &size));
    assert(!fstat(target.n, &st));
    req[3] = st.st_ino;
    for (i = 0; i < 2; ++i)
    {
        assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair[i]));
        msg[i].n = pair[i][0];
        owners[i] = (struct process){i ? &second : &local,    &msg[i], 42 + i, 101 + i, 0, 0, 1, 1, 0, 1,
                                     123456789012345678LL + i};
    }
    checked(req, 32, 1);
    checked(req, 24, 0);
    checked(req, 40, 0);
    req[0]++;
    checked(req, 32, 0);
    req[0]--;
    req[1] = 3;
    checked(req, 32, 0);
    req[1] = 1;
    req[2]++;
    checked(req, 32, 0);
    req[2]--;
    req[3]++;
    checked(req, 32, 0);
    req[3]--;
    global_table = &global;
    checked(req, 32, 0);
    global_table = NULL;
    primary[0].ptr = NULL;
    global_table = &global;
    checked(req, 32, 0);
    global_table = NULL;
    primary[0].ptr = &a.obj;
    b.fd = NULL;
    checked(req, 32, 0);
    b.fd = &other;
    {
        int old = other.n;
        other.n = -1;
        checked(req, 32, 1);
        other.n = old;
    }
    {
        int old = target.n;
        target.n = -1;
        checked(req, 32, 0);
        target.n = old;
    }
    printf("Missing object fd rejected, unrelated pseudo fd skipped, target pseudo fd refused\n");
    primary[1].ptr = &a.obj;
    checked(req, 32, 0);
    primary[1].ptr = &b.obj;
    secondary[0].ptr = &a.obj;
    checked(req, 32, 0);
    secondary[0].ptr = NULL;
    a.obj.handle_count = 2;
    checked(req, 32, 0);
    a.obj.handle_count = 1;
    close(other.n);
    other.n = dup(target.n);
    checked(req, 32, 0);
    close(other.n);
    other.n = pairfd();
    {
        struct fg_census q = {req[2], req[3], NULL, 3, 262144, 1, 0};
        assert(fg_visit(&owners[0], &q) && q.incomplete);
    }
    extra = dup(target.n);
    checked(req, 32, 0);
    close(extra);
    local.last = 262144;
    checked(req, 32, 0);
    local.last = 1;
    assert(send(pair[0][1], "x", 1, 0) == 1);
    checked(req, 32, 0);
    assert(recv(pair[0][0], &i, 1, 0) == 1);
    assert(send(pair[1][1], "", 0, 0) == 0);
    checked(req, 32, 0);
    assert(recv(pair[1][0], &i, 1, 0) == 0);
    {
        int old = msg[1].n;
        msg[1].n = -1;
        checked(req, 32, 0);
        msg[1].n = old;
    }
    owners[1].msg_fd = NULL;
    checked(req, 32, 0);
    owners[1].msg_fd = &msg[1];
    /* Repeated empty rows and descriptors stress the bounds without
     * emulating thousands of live processes or their resource footprint. */
    repetitions = 4095;
    assert(fg_quiet(&owners[0]));
    checked(req, 32, 1);
    repetitions = 4096;
    assert(!fg_quiet(&owners[0]));
    checked(req, 32, 0);
    repetitions = 1;
    assert(fg_quiet(&owners[0]));
    checked(req, 32, 1);
    puts("Queued target data and unrelated empty packet refused, channel count 4096 accepted, 4097 "
         "rejected, recovered");
#define REJECT(member, value)                                                                            \
    do                                                                                                   \
    {                                                                                                    \
        typeof(owners[0].member) old = owners[0].member;                                                 \
        owners[0].member = value;                                                                        \
        checked(req, 32, 0);                                                                             \
        owners[0].member = old;                                                                          \
    } while (0)
    REJECT(start_time, 0);
    REJECT(is_terminating, 1);
    REJECT(running_threads, 0);
    REJECT(startup_state, 0);
    REJECT(is_system, 1);
    REJECT(end_time, 1);
    REJECT(id, 0);
    REJECT(msg_fd, NULL);
    REJECT(unix_pid, 0);
#ifdef FG_USER_THREADS
    REJECT(user_threads, 0);
    puts("Zero user threads rejected with one running thread");
#endif
    {
        int f[2];
        assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, f));
        fg_peers[0].fd = create_anonymous_fd(NULL, f[0], NULL, 0);
        fg_peers[0].timeout = add_timeout_user(1, NULL, NULL);
        fg_expire(&fg_peers[0]);
        assert(!fg_peers[0].fd && !fg_peers[0].timeout);
        assert(recv(f[1], &i, 1, 0) == 0);
        close(f[1]);
    }
    {
        int f[2];
        uint8_t ctl[CMSG_SPACE(sizeof(int))] = {0};
        struct iovec vec = {req, 32};
        struct msghdr m = {
            .msg_iov = &vec, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof ctl};
        struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &target.n, sizeof(int));
        assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, f));
        fg_peers[0].fd = create_anonymous_fd(NULL, f[0], NULL, 0);
        fg_peers[0].timeout = add_timeout_user(1, NULL, NULL);
        assert(sendmsg(f[1], &m, MSG_DONTWAIT) == 32);
        fg_poll(fg_peers[0].fd, POLLIN);
        assert(recv(f[1], &i, 1, 0) == 0);
        close(f[1]);
        assert(fg_one_fd(req[2], req[3]));
    }
    req[1] = 2;
    fd = checked(req, 32, 2);
    fg_end_process(&owners[1]);
    assert(fg_peers[0].fd);
    fg_end_process(&owners[0]);
    assert(recv(fd, &i, 1, 0) == 0);
    close(fd);
    fd = checked(req, 32, 2);
    close(fd);
    fg_poll(fg_peers[0].fd, POLLHUP);
    assert(!fg_peers[0].fd);
    fd = checked(req, 32, 2);
    fg_poll(fg_peers[0].fd, POLLIN);
    assert(recv(fd, &i, 1, 0) == 0);
    close(fd);
    fg_start();
    assert(fg_listener);
    peer_capacity(req);
    fd = checked(req, 32, 2);
    fg_stop();
    assert(recv(fd, &i, 1, 0) == 0 && !fg_listener);
    close(fd);
    for (i = 0; i < 2; ++i)
    {
        close(pair[i][0]);
        close(pair[i][1]);
    }
    close(other.n);
    close(target.n);
    printf("%d synthetic observer query cases passed, uid %d\n", trials, geteuid());
}
