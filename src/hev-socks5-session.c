/*
 ============================================================================
 Name        : hev-socks5-session.c
 Author      : Heiher <r@hev.cc>
 Copyright   : Copyright (c) 2017 - 2021 hev
 Description : Socks5 Session
 ============================================================================
 */

#include <errno.h>
#include <string.h>
#include <sys/socket.h>

#include <hev-task.h>

#include "hev-utils.h"
#include "hev-logger.h"
#include "hev-config.h"
#include "hev-config-const.h"
#include "hev-socks5-client.h"

#include "hev-socks5-session.h"

static void
hev_socks5_session_run (HevTProxySession *base)
{
    HevSocks5SessionIface *iface;
    HevConfigServer *srv;
    int res;

    LOG_D ("%p socks5 session run", base);

    if (!hev_socks5_get_timeout (HEV_SOCKS5 (base)))
        return;

    srv = hev_config_get_socks5_server ();

    hev_socks5_set_addr_family (HEV_SOCKS5 (base), srv->addr_family);
    res = hev_socks5_client_connect (HEV_SOCKS5_CLIENT (base), srv->addr,
                                     srv->port);
    if (res < 0) {
        LOG_I ("%p socks5 session connect", base);
        return;
    }

    if (srv->user && srv->pass) {
        hev_socks5_client_set_auth (HEV_SOCKS5_CLIENT (base), srv->user,
                                    srv->pass);
        LOG_D ("%p socks5 client auth %s:%s", base, srv->user, srv->pass);
    }

    res = hev_socks5_client_handshake (HEV_SOCKS5_CLIENT (base), srv->pipeline);
    if (res < 0) {
        LOG_I ("%p socks5 session handshake", base);
        return;
    }

    iface = HEV_OBJECT_GET_IFACE (base, HEV_SOCKS5_SESSION_TYPE);
    iface->splicer (HEV_SOCKS5_SESSION (base));
}

int
hev_socks5_session_bind (HevSocks5 *self, int fd, const struct sockaddr *dest)
{
    HevConfigServer *srv;
    unsigned int mark;

    LOG_D ("%p socks5 session bind", self);

    srv = hev_config_get_socks5_server ();
    mark = srv->mark;

    if (mark) {
        int res;

        res = set_sock_mark (fd, mark);
        if (res < 0)
            return -1;
    }

    set_sock_tcp_fastopen (fd, srv->fastopen);

    return 0;
}

int
hev_socks5_session_idle_wait (HevSocks5Session *self, int released)
{
    HevSocks5 *s5 = HEV_SOCKS5 (self);
    int timeout = s5->timeout;
    int remain;

    if (!released && (timeout < 0 || timeout > SESSION_IDLE_RELEASE_TIME)) {
        remain = hev_task_sleep (SESSION_IDLE_RELEASE_TIME);
        if (remain > 0)
            return 0;

        hev_task_trim_stack ();
        return 1;
    }

    /* Idle for long, hold no stack page while waiting. */
    if (released && timeout != 0)
        hev_task_swap_out_stack ();

    if (timeout < 0) {
        hev_task_yield (HEV_TASK_WAITIO);
        return 0;
    }

    if (released && timeout > SESSION_IDLE_RELEASE_TIME)
        timeout -= SESSION_IDLE_RELEASE_TIME;

    remain = hev_task_sleep (timeout);
    if (remain <= 0) {
        LOG_I ("%p io timeout", self);
        return -1;
    }

    return 0;
}

int
hev_socks5_session_readable (int fd)
{
    ssize_t res;
    char buf;

    res = recv (fd, &buf, sizeof (buf), MSG_PEEK | MSG_DONTWAIT);
    return (res >= 0) || (errno != EAGAIN);
}

void *
hev_socks5_session_iface (void)
{
    static HevSocks5SessionIface type = {
        {
            .runner = hev_socks5_session_run,
        },
    };

    return &type;
}
