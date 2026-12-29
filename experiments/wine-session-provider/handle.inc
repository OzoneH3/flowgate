/* SPDX-License-Identifier: LGPL-2.1-or-later
 * FlowGate observer v1. Called solely from the server event loop. There is no
 * second observer thread and we never open, lend or duplicate a Wine handle. */
#include <stdint.h>
#include <sys/socket.h>
#include <sys/stat.h>

extern int fg_socket_fd( const struct object *obj );
struct process *fg_socket_owner( uint64_t cookie, uint64_t inode );

struct fg_census
{
    uint64_t cookie, inode;
    struct process *owner;
    unsigned int processes_left, entries_left, sockets_left;
    int incomplete;
};

static int fg_visit( struct process *p, void *data )
{
    struct fg_census *q = data;
    const struct handle_table *table = p ? p->handles : global_table;
    int i;

    if (!q->processes_left--) goto fail;
    if (!table) return 0;
    if (table->last < -1 || table->last >= (int)q->entries_left) goto fail;
    q->entries_left -= table->last + 1;
    for (i = 0; i <= table->last; ++i)
    {
        const struct object *obj = table->entries[i].ptr;
        uint64_t cookie = 0;
        socklen_t len = sizeof(cookie);
        struct stat st;
        int fd;
        if (!obj || (fd = fg_socket_fd( obj )) == -1) continue;
        if (fd < 0 || !q->sockets_left-- ||
            getsockopt( fd, SOL_SOCKET, SO_COOKIE, &cookie, &len ) ||
            len != sizeof(cookie) || !cookie || fstat( fd, &st ) || !S_ISSOCK( st.st_mode )) goto fail;
        if (cookie != q->cookie && st.st_ino != q->inode) continue;
        /* Even a partial identifier collision must fail. A global handle or
         * a second handle in the same process also defeats exclusivity. */
        if (cookie != q->cookie || st.st_ino != q->inode || !p || q->owner || obj->handle_count != 1)
            goto fail;
        q->owner = p;
    }
    return 0;
fail:
    q->incomplete = 1;
    return 1;
}

/* Return a borrowed reference only for this callback. No pointer is retained. */
struct process *fg_socket_owner( uint64_t cookie, uint64_t inode )
{
    struct fg_census q = {cookie, inode, NULL, 4097, 262144, 4096, 0};

    enum_processes( fg_visit, &q );
    if (q.incomplete || fg_visit( NULL, &q )) return NULL;
    return q.owner;
}
