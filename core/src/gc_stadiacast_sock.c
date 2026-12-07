/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "gc_stadiacast_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* getifaddrs is POSIX/BSD only: probe it, else fall back to the route probe. */
#if defined(__has_include)
#  if __has_include(<ifaddrs.h>)
#    include <ifaddrs.h>
#    define GCS_SC_HAVE_IFADDRS 1
#  endif
#endif

/* socketpair lives in <sys/socket.h> everywhere but Windows; use pipes there. */
#if defined(_WIN32)
#  define GCS_SC_WAKE_USE_PIPE 1
#else
#  define GCS_SC_WAKE_USE_SOCKPAIR 1
#endif

/* Bind one IPv4 socket to INADDR_ANY:port, non-blocking.
 * Mirrors core/src/gc_ipc.c:642-669, including sin_len under Prospero. */
static int sc_bind_any(uint16_t bind_port, int sock_type, const char *label,
                       char *err_out, size_t errsz)
{
    struct sockaddr_in addr;
    int sock_fd;
    int one = 1;
    int saved;

    sock_fd = socket(AF_INET, sock_type, 0);
    if (sock_fd < 0) goto failed;

    if (setsockopt(sock_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0)
        goto failed_close;

    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bind_port);
#ifdef __PROSPERO__
    addr.sin_len = sizeof(addr);           /* REQUIRED on Prospero */
#endif
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sock_fd, (struct sockaddr *)&addr, sizeof addr) != 0)
        goto failed_close;
    if (sock_type == SOCK_STREAM && listen(sock_fd, 8) != 0)
        goto failed_close;
    if (gcs_sc_sock_nonblock(sock_fd) != 0)
        goto failed_close;
    return sock_fd;

failed_close:
    saved = errno;
    close(sock_fd);
    errno = saved;
failed:
    saved = errno;
    if (err_out && errsz)
        snprintf(err_out, errsz, "bind %s port %u failed: %s",
                 label, (unsigned)bind_port, strerror(saved));
    return -1;
}

int gcs_sc_sock_bind_tcp(uint16_t port, char *err, size_t errsz)
{
    return sc_bind_any(port, SOCK_STREAM, "tcp", err, errsz);
}

int gcs_sc_sock_bind_udp(uint16_t port, char *err, size_t errsz)
{
    return sc_bind_any(port, SOCK_DGRAM, "udp", err, errsz);
}

int gcs_sc_sock_nonblock(int fd)
{
    if (fd < 0) return -1;
#ifdef __PROSPERO__
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, 0x1200, &one, sizeof one) != 0) return -1;
#else
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) return -1;
#endif
    return 0;
}

void gcs_sc_sock_close(int *fd)
{
    if (!fd || *fd < 0) return;
    close(*fd);
    *fd = -1;
}

int gcs_sc_wake_create(int *rd, int *wr)
{
    if (!rd || !wr) return -1;
    *rd = -1;
    *wr = -1;

#if defined(GCS_SC_WAKE_USE_SOCKPAIR)
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    if (gcs_sc_sock_nonblock(sv[0]) != 0 || gcs_sc_sock_nonblock(sv[1]) != 0) {
        close(sv[0]); close(sv[1]); return -1;
    }
    *rd = sv[0];
    *wr = sv[1];
#else
    int pv[2];
    if (pipe(pv) != 0) return -1;
    if (gcs_sc_sock_nonblock(pv[0]) != 0 || gcs_sc_sock_nonblock(pv[1]) != 0) {
        close(pv[0]); close(pv[1]); return -1;
    }
    *rd = pv[0];
    *wr = pv[1];
#endif
    return 0;
}

void gcs_sc_wake_signal(void)
{
    GcsScRuntime *rt = gcs_sc_rt();
    char b = 'x';
    if (!rt || rt->wake_wr < 0) return;
    (void)write(rt->wake_wr, &b, 1);   /* EAGAIN: already pending, that is fine */
}

void gcs_sc_wake_drain(void)
{
    GcsScRuntime *rt = gcs_sc_rt();
    char buf[64];
    if (!rt || rt->wake_rd < 0) return;
    for (;;) {
        ssize_t got = read(rt->wake_rd, buf, sizeof buf);
        if (got > 0) continue;
        if (got < 0 && errno == EINTR) continue;
        break;
    }
}

int gcs_sc_lan_ip(char *out, size_t cap)
{
    int found = 0;
    if (!out || cap == 0) return -1;
    out[0] = '\0';

#if defined(GCS_SC_HAVE_IFADDRS)
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) == 0) {
        struct ifaddrs *it;
        for (it = list; it && !found; it = it->ifa_next) {
            const struct sockaddr_in *sin;
            if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
            sin = (const struct sockaddr_in *)it->ifa_addr;
            if (sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) continue;
            if (inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap) != NULL)
                found = 1;
        }
        freeifaddrs(list);
    }
#endif

    if (!found) {
        /* No interface table: ask the route table for the source address of
         * 8.8.8.8. connect() on UDP sends nothing. */
        int sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock_fd >= 0) {
            struct sockaddr_in probe;
            memset(&probe, 0, sizeof probe);
            probe.sin_family = AF_INET;
            probe.sin_port = htons(53);
            probe.sin_addr.s_addr = htonl(0x08080808u);  /* 8.8.8.8 */
#ifdef __PROSPERO__
            probe.sin_len = sizeof(probe);
#endif
            if (connect(sock_fd, (struct sockaddr *)&probe, sizeof probe) == 0) {
                struct sockaddr_in local;
                socklen_t len = sizeof local;
                if (getsockname(sock_fd, (struct sockaddr *)&local, &len) == 0 &&
                    inet_ntop(AF_INET, &local.sin_addr, out, (socklen_t)cap) != NULL)
                    found = 1;
            }
            close(sock_fd);
        }
    }

    if (!found) snprintf(out, cap, "0.0.0.0");
    return found ? 0 : -1;
}
