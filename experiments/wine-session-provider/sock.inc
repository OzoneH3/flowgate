/* SPDX-License-Identifier: LGPL-2.1-or-later */
int fg_socket_fd( const struct object *obj );
int fg_socket_fd( const struct object *obj )
{
    const struct sock *sock;
    if (obj->ops != &sock_ops) return -1;
    sock = (const struct sock *)obj;
    /* A missing Wine fd on a visible socket object is inconsistent and
     * fails the entire observation. The valid pseudo-fd case is distinct. */
    if (!sock->fd) return -2;
    /* AFD pseudo handles with no Unix descriptor cannot hold this socket.
     * The caller restores the server error state on return from this poll. */
    return get_unix_fd( sock->fd );
}
