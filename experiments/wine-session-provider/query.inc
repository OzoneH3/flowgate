/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Optional Linux observer, v1. A failure only closes the observer connection.
 * The daemon is responsible for validating the server executable, both Linux
 * generations, message-channel peer, public Windows rows and kernel holders. */
#include <dirent.h>
#include <sys/ioctl.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#if !defined(__linux__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "This observer requires little-endian Linux"
#endif

extern struct process *fg_socket_owner( uint64_t cookie, uint64_t inode );
void fg_end_process( const struct process *p );

#define FG_MAGIC 0x31475746u
#define FG_SLOTS 576
#define FG_MAX_FDS 16384

struct fg_peer
{
    struct fd *fd;
    struct timeout_user *timeout;
    const struct process *watch; /* identity only, no ref, cleared before destruction */
};

static struct fd *fg_listener;
static struct fg_peer fg_peers[FG_SLOTS];

/* The server owns some descriptors outside Windows handle tables, e.g.
 * thread_add_inflight_fd. Count *all* installed socket FDs in this process
 * during the same serialized observation. No read failures may be skipped. */
static int fg_one_fd( uint64_t cookie, uint64_t inode )
{
    DIR *dir = opendir( "/proc/self/fd" );
    struct dirent *entry;
    unsigned int examined = 0, matches = 0;
    int ok = 0;

    if (!dir) return 0;
    for (;;)
    {
        long fd;
        char *end;
        struct stat st;
        uint64_t actual = 0;
        socklen_t len = sizeof(actual);

        errno = 0;
        entry = readdir( dir );
        if (!entry)
        {
            ok = !errno && matches == 1;
            break;
        }
        if (!strcmp( entry->d_name, "." ) || !strcmp( entry->d_name, ".." )) continue;
        if (++examined > FG_MAX_FDS || entry->d_name[0] < '0' || entry->d_name[0] > '9') break;
        fd = strtol( entry->d_name, &end, 10 );
        if (*end || errno || fd < 0 || fd > INT_MAX || fstat( fd, &st )) break;
        if (!S_ISSOCK( st.st_mode ) || st.st_ino != inode) continue;
        if (++matches != 1 || getsockopt( fd, SOL_SOCKET, SO_COOKIE, &actual, &len ) ||
            len != sizeof(actual) || actual != cookie) break;
    }
    return !closedir( dir ) && ok;
}

static void fg_drop( struct fg_peer *peer )
{
    if (peer->timeout) remove_timeout_user( peer->timeout );
    if (peer->fd) release_object( peer->fd );
    memset( peer, 0, sizeof(*peer) );
}

static void fg_expire( void *data )
{
    struct fg_peer *peer = data;
    peer->timeout = NULL;
    fg_drop( peer );
}

void fg_end_process( const struct process *p )
{
    unsigned int i;
    for (i = 0; i < FG_SLOTS; ++i)
        if (fg_peers[i].watch == p) fg_drop( &fg_peers[i] );
}

static void fg_stop(void)
{
    unsigned int i;
    if (!fg_listener) return;
    release_object( fg_listener );
    fg_listener = NULL;
    for (i = 0; i < FG_SLOTS; ++i) fg_drop( &fg_peers[i] );
}

/* Refuse any queued process-to-server descriptors. A zero-byte packet
 * is not a valid proof of an empty queue, so also poll every message FD. */
struct fg_channels
{
    struct pollfd fds[4096];
    unsigned int count;
    int incomplete;
};

static int fg_channel( struct process *p, void *data )
{
    struct fg_channels *q = data;
    int fd;
    if (q->count == 4096 || !p->msg_fd || (fd = get_unix_fd( p->msg_fd )) < 0)
    {
        q->incomplete = 1;
        return 1;
    }
    q->fds[q->count++] = (struct pollfd){fd, POLLIN, 0};
    return 0;
}

static int fg_quiet( const struct process *p )
{
    /* Serialized event loop. Never retain a process or trust old poll state. */
    static struct fg_channels q;
    int bytes = -1;
    q.count = 0;
    q.incomplete = 0;
    enum_processes( fg_channel, &q );
    return !q.incomplete && q.count &&
           !ioctl( get_unix_fd( p->msg_fd ), FIONREAD, &bytes ) && !bytes &&
           !poll( q.fds, q.count, 0 );
}

static int fg_query( struct fg_peer *peer )
{
    uint64_t data[8] = {0};
    struct iovec vec = { data, 4 * sizeof(*data) };
    struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1 };
    const struct process *p;
    struct stat st;
    int fd = get_unix_fd( peer->fd );

    if (!peer->timeout || recvmsg( fd, &msg, MSG_DONTWAIT ) != (ssize_t)vec.iov_len ||
        (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || data[0] != FG_MAGIC ||
        (data[1] != 1 && data[1] != 2) || !data[2] || data[2] == UINT64_MAX || !data[3]) return 0;
    p = fg_socket_owner( data[2], data[3] );
    if (!p || !p->id || p->start_time <= 0 || p->unix_pid <= 0 || !p->msg_fd ||
        p->is_terminating || p->is_system || p->startup_state != STARTUP_DONE ||
        !p->running_threads || p->end_time ||
#ifdef FG_USER_THREADS
        !p->user_threads ||
#endif
        fstat( get_unix_fd( p->msg_fd ), &st ) || !S_ISSOCK( st.st_mode ) || !st.st_ino ||
        !fg_one_fd( data[2], data[3] ) || !fg_quiet( p )) return 0;
    data[4] = p->id;
    data[5] = p->start_time;
    data[6] = p->unix_pid;
    data[7] = st.st_ino;
    if (send( fd, data, sizeof(data), MSG_NOSIGNAL | MSG_DONTWAIT ) != sizeof(data) ||
        data[1] != 2) return 0;
    /* Serialized with process teardown, before the next request can run. */
    peer->watch = p;
    if (peer->timeout) remove_timeout_user( peer->timeout );
    peer->timeout = NULL;
    return 1;
}

static void fg_poll( struct fd *fd, int event );
static const struct fd_ops fg_ops = { .poll_event = fg_poll };

static void fg_accept(void)
{
    struct ucred u;
    socklen_t len = sizeof(u);
    struct fg_peer *peer;
    unsigned int i;
    int fd = accept4( get_unix_fd( fg_listener ), NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC );

    if (fd < 0) return;
    if (getsockopt( fd, SOL_SOCKET, SO_PEERCRED, &u, &len ) ||
        len != sizeof(u) || u.uid != 0 || u.pid <= 0) goto reject;
    for (i = 0; i < FG_SLOTS; ++i)
    {
        peer = &fg_peers[i];
        if (peer->fd) continue;
        peer->fd = create_anonymous_fd( &fg_ops, fd, &master_socket->obj, 0 );
        if (!peer->fd) return; /* Wine has closed fd. */
        peer->timeout = add_timeout_user( -TICKS_PER_SEC / 4, fg_expire, peer );
        if (!peer->timeout) fg_drop( peer );
        else set_fd_events( peer->fd, POLLIN );
        return;
    }
reject:
    close( fd );
}

static void fg_poll( struct fd *fd, int event )
{
    unsigned int i, saved = global_error;
    int saved_errno = errno;

    if (fd == fg_listener)
    {
        if (event != POLLIN || !master_socket) fg_stop();
        else fg_accept();
    }
    else for (i = 0; i < FG_SLOTS; ++i)
    {
        struct fg_peer *peer = &fg_peers[i];
        if (fd != peer->fd) continue;
        /* Any further data or hangup invalidates an established watch. */
        if (event != POLLIN || peer->watch || !fg_query( peer )) fg_drop( peer );
        break;
    }
    global_error = saved;
    errno = saved_errno;
}

static void fg_start(void)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    unsigned int saved = global_error;
    int n, fd, saved_errno = errno;

    n = snprintf( addr.sun_path + 1, sizeof(addr.sun_path) - 1, "flowgate.wine.v1.%ld", (long)getpid() );
    if (n <= 0 || n >= (int)sizeof(addr.sun_path) - 1) goto done;
    fd = socket( AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0 );
    if (fd < 0) goto done;
    if (bind( fd, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + n + 1 ) ||
        listen( fd, 32 ))
    {
        close( fd );
        goto done;
    }
    fg_listener = create_anonymous_fd( &fg_ops, fd, &master_socket->obj, 0 );
    if (fg_listener) set_fd_events( fg_listener, POLLIN );
done:
    global_error = saved;
    errno = saved_errno;
}
