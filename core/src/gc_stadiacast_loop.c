/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Stadiacast event loop: owner of every fd and of the feature's single poll().
 * Lifecycle: a registered slot's UDP pair comes up at the top of every
 * iteration (state >= REGISTERED && < CLOSING), so the first controller
 * datagram is receivable. Peer learning: on_datagram() takes no source
 * address, so the loop publishes the recvfrom() peer via
 * gcs_sc_link_open_slot() BEFORE feeding it. No vpad_*, no malloc, no sleep:
 * poll is the only wait and never exceeds 100 ms, so stop() joins promptly. */
#include "gc_stadiacast_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SC_TAB_MAX     32          /* wake + 3 listeners + 2*4 udp + 8 conns */
#define SC_RX_MAX      2048        /* one datagram, bounded */
#define SC_NTP_LEN     48          /* SNTP packet, fixed size */
#define SC_NTP_EPOCH   2208988800u /* seconds from 1900 to 1970 */
#define SC_POLL_CAP_MS 100
#define SC_POLL_MIN_MS 5

/* Watch kinds; only the tag matters to the dispatcher. */
enum { SC_K_WAKE = 1, SC_K_HTTP, SC_K_HTTPS, SC_K_NTP,
       SC_K_DISP, SC_K_GAME, SC_K_CONN };

typedef struct { int kind; int idx; } ScEntry;
static pthread_t s_thread;
static int       s_ntp_logged;   /* sendto failure logged at most once */

/* Fixed watch order; a closed fd is skipped, the rest keeps its order. */
static void s_push(struct pollfd *pfd, ScEntry *ent, int *n,
                   int fd, short events, int kind, int idx)
{
    if (fd < 0) return;
    pfd[*n] = (struct pollfd){ fd, events, 0 };
    ent[*n] = (ScEntry){ kind, idx };
    *n += 1;
}

static int s_build(GcsScRuntime *rt, struct pollfd *pfd, ScEntry *ent)
{
    int n = 0, i, c;

    s_push(pfd, ent, &n, rt->wake_rd,  POLLIN, SC_K_WAKE,  -1);
    s_push(pfd, ent, &n, rt->http_fd,  POLLIN, SC_K_HTTP,  -1);
    s_push(pfd, ent, &n, rt->https_fd, POLLIN, SC_K_HTTPS, -1);
    s_push(pfd, ent, &n, rt->ntp_fd,   POLLIN, SC_K_NTP,   -1);
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        s_push(pfd, ent, &n, rt->udp_disp[i], POLLIN, SC_K_DISP, i);
        s_push(pfd, ent, &n, rt->udp_game[i], POLLIN, SC_K_GAME, i);
    }
    for (c = 0; c < GCS_SC_HTTP_MAX_CONNS; ++c) {
        /* http.c keeps a conn alive by state, never by in_use. */
        if (rt->conns[c].state == GCS_SC_HCL_FREE) continue;
        s_push(pfd, ent, &n, rt->conns[c].fd, gcs_sc_http_poll_events(c), SC_K_CONN, c);
    }
    return n;
}

/* Nearest DTLS timer deadline, clamped to [5, 100] ms. */
static int s_timeout_cap(const GcsScRuntime *rt)
{
    int cap = SC_POLL_CAP_MS, i, k;

    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i)
        for (k = 0; k < 2; ++k) {
            int idx = k ? rt->slots[i].game_link : rt->slots[i].disp_link;
            long ms = 0;
            if (idx < 0 || gcs_tl_next_timeout_ms(idx, &ms) != 1) continue;
            if (ms < 0) ms = 0;
            if (ms < (long)cap) cap = (int)ms;
        }
    if (cap > SC_POLL_CAP_MS) cap = SC_POLL_CAP_MS;
    if (cap < SC_POLL_MIN_MS) cap = SC_POLL_MIN_MS;
    return cap;
}

/* Bring up a registered slot's UDP pair before the peer is known.
 * gcs_sc_link_open_slot() is idempotent. */
static void s_auto_open(GcsScRuntime *rt)
{
    int i;
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i)
        if (rt->slots[i].state >= GCS_SC_REGISTERED &&
            rt->slots[i].state < GCS_SC_CLOSING && rt->udp_disp[i] < 0)
            (void)gcs_sc_link_open_slot(i, 0u, 0u);
}
static void s_log_first_dgram(int slot, const char *what, uint32_t ip_be, unsigned port)
{
    const uint8_t *b = (const uint8_t *)&ip_be;   /* network order in memory */
    gcs_sc_log("stadiacast: slot %d: first %s datagram from %u.%u.%u.%u:%u",
               slot, what, (unsigned)b[0], (unsigned)b[1], (unsigned)b[2],
               (unsigned)b[3], port);
}

/* recvfrom, publish the peer if unknown, then feed the link layer. */
static void s_udp_read(GcsScRuntime *rt, int slot, int is_game)
{
    struct sockaddr_in src;
    socklen_t slen = (socklen_t)sizeof src;
    uint8_t buf[SC_RX_MAX];
    int fd = is_game ? rt->udp_game[slot] : rt->udp_disp[slot];
    ssize_t got;
    uint64_t now;

    if (fd < 0) return;
    memset(&src, 0, sizeof src);
    do
        got = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&src, &slen);
    while (got < 0 && errno == EINTR);
    if (got <= 0) return;                    /* EAGAIN/EWOULDBLOCK: normal */
    now = gcs_sc_now_ms();
    if (is_game) {
        /* The game session's flow: learned from its first datagram, kept
         * apart from the display link's address. */
        GcsScSlot *sl = &rt->slots[slot];
        if (sl->game_offer.present && sl->game_peer_ip_be == 0u) {
            sl->game_peer_ip_be = src.sin_addr.s_addr;
            sl->game_peer_port = ntohs(src.sin_port);
            s_log_first_dgram(slot, "game", src.sin_addr.s_addr, ntohs(src.sin_port));
        }
    } else if (rt->slots[slot].peer_ip_be == 0u) {
        s_log_first_dgram(slot, "display", src.sin_addr.s_addr, ntohs(src.sin_port));
        (void)gcs_sc_link_open_slot(slot, src.sin_addr.s_addr,
                                    ntohs(src.sin_port));
    }
    (void)gcs_sc_link_on_datagram(slot, is_game, buf, (size_t)got, now);
}

/* One SNTP request in, one 48-byte reply out, never blocks. */
static void s_ntp_reply(void)
{
    GcsScRuntime *rt = gcs_sc_rt();
    uint8_t req[SC_NTP_LEN], rep[SC_NTP_LEN];
    struct sockaddr_in from;
    socklen_t flen = (socklen_t)sizeof from;
    ssize_t got, sent;
    time_t secs;
    uint32_t stamp, ref, vn;

    if (rt == NULL || rt->ntp_fd < 0) return;
    memset(&from, 0, sizeof from);
    do
        got = recvfrom(rt->ntp_fd, req, sizeof req, 0,
                       (struct sockaddr *)&from, &flen);
    while (got < 0 && errno == EINTR);
    if (got < (ssize_t)SC_NTP_LEN) return;   /* short: discard */
    if ((req[0] & 7u) != 3u) return;          /* only mode 3 (client) is answered */
    vn = (req[0] >> 3) & 7u;
    if (vn == 0u) vn = 4u;
    secs = time(NULL);
    stamp = (secs > (time_t)0) ? (uint32_t)secs + SC_NTP_EPOCH : 0u;
    memset(rep, 0, sizeof rep);
    rep[0] = (uint8_t)((vn << 3) | 4u);       /* LI=0, VN echoed, Mode=4 server */
    rep[1] = 1;                               /* stratum */
    rep[2] = req[2];                          /* poll echoed */
    rep[3] = 0xEC;                            /* precision -20 */
    memcpy(rep + 12, "LOCL", 4);              /* reference id */
    ref = stamp - 1u;                         /* reference timestamp = now - 1 s */
    rep[16] = (uint8_t)(ref >> 24); rep[17] = (uint8_t)(ref >> 16);
    rep[18] = (uint8_t)(ref >> 8);  rep[19] = (uint8_t)ref;
    memcpy(rep + 24, req + 40, 8);            /* originate := client transmit */
    rep[32] = (uint8_t)(stamp >> 24); rep[33] = (uint8_t)(stamp >> 16);
    rep[34] = (uint8_t)(stamp >> 8);  rep[35] = (uint8_t)stamp;
    memcpy(rep + 40, rep + 32, 4);            /* transmit := now, fraction 0 */
    do
        sent = sendto(rt->ntp_fd, rep, sizeof rep, 0,
                      (struct sockaddr *)&from, flen);
    while (sent < 0 && errno == EINTR);
    if (sent < 0 && !s_ntp_logged) {
        s_ntp_logged = 1;
        gcs_sc_log("stadiacast: ntp sendto failed: errno=%d (%s)",
                   errno, strerror(errno));
    }
    if (sent >= 0 && from.sin_family == AF_INET) {
        /* Log the first request of each new source IP, then every 20th. */
        static uint32_t seen_ip[8];
        static unsigned seen_n, answered;
        unsigned k;
        int is_new = 1;
        answered++;
        for (k = 0; k < seen_n; k++)
            if (seen_ip[k] == from.sin_addr.s_addr) { is_new = 0; break; }
        if (is_new && seen_n < 8u) seen_ip[seen_n++] = from.sin_addr.s_addr;
        if (is_new || (answered % 20u) == 0u) {
            char ipbuf[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &from.sin_addr, ipbuf, sizeof ipbuf) == NULL)
                ipbuf[0] = '\0';
            gcs_sc_log("stadiacast: sntp request from %s (vn=%u), %u answered",
                       ipbuf, (unsigned)vn, answered);
        }
    }
}

static void s_dispatch(GcsScRuntime *rt, const ScEntry *ent, short rev)
{
    switch (ent->kind) {
    case SC_K_WAKE:  if (rev & POLLIN) gcs_sc_wake_drain(); break;
    case SC_K_HTTP:  if (rev & POLLIN) (void)gcs_sc_http_accept(0); break;
    case SC_K_HTTPS: if (rev & POLLIN) (void)gcs_sc_http_accept(1); break;
    case SC_K_NTP:   if (rev & POLLIN) s_ntp_reply(); break;
    case SC_K_DISP:  if (rev & POLLIN) s_udp_read(rt, ent->idx, 0); break;
    case SC_K_GAME:  if (rev & POLLIN) s_udp_read(rt, ent->idx, 1); break;
    case SC_K_CONN:  /* POLLERR/POLLHUP/POLLNVAL also land here: it closes */
        if (rev & (POLLIN | POLLOUT | POLLERR | POLLHUP | POLLNVAL))
            gcs_sc_http_on_event(ent->idx);
        break;
    default: break;
    }
}

/* The loop thread owns poll(); nothing else in the feature waits. */
static void *sc_thread_main(void *arg)
{
    GcsScRuntime *rt = gcs_sc_rt();
    (void)arg;
    if (rt == NULL) return NULL;
    while (!rt->stopping) {
        struct pollfd pfd[SC_TAB_MAX];
        ScEntry ent[SC_TAB_MAX];
        uint64_t now;
        int count, ready, i, cap;

        s_auto_open(rt);                 /* sockets exist before the peer */
        count = s_build(rt, pfd, ent);
        cap = s_timeout_cap(rt);
        now = gcs_sc_now_ms();           /* one value for poll + timers */
        ready = poll(pfd, (nfds_t)count, cap);
        if (ready > 0)
            for (i = 0; i < count; ++i)
                if (pfd[i].revents != 0)
                    s_dispatch(rt, &ent[i], pfd[i].revents);
        /* Poll error (EINTR included) just falls into the timer pass. */
        gcs_sc_slot_tick(now);
        gcs_sc_link_tick(now);
        gcs_sc_rpc_tick(now);
        gcs_sc_pad_tick(now);            /* pad.c is the only vpad owner */
        gcs_sc_rumble_tick(now);
        gcs_sc_http_tick(now);
    }
    return NULL;
}

/* Close the fds this file owns, then drop the TLS context. */
static void s_start_abort(GcsScRuntime *rt)
{
    gcs_sc_sock_close(&rt->http_fd); gcs_sc_sock_close(&rt->https_fd);
    gcs_sc_sock_close(&rt->ntp_fd); gcs_sc_sock_close(&rt->wake_rd);
    gcs_sc_sock_close(&rt->wake_wr);
    gcs_sc_http_shutdown();
    gcs_tl_shutdown();
}

int gcs_sc_loop_start(void)
{
    GcsScRuntime *rt = gcs_sc_rt();
    char err[128];
    int i;

    if (rt == NULL) return 0;
    if (rt->running) return 1;               /* idempotent */
    rt->stopping = 0;
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i)
        rt->udp_disp[i] = rt->udp_game[i] = -1;
    rt->http_fd = rt->https_fd = rt->ntp_fd = -1;
    rt->wake_rd = rt->wake_wr = -1;
    if (gcs_sc_wake_create(&rt->wake_rd, &rt->wake_wr) != 0) {
        gcs_sc_log("stadiacast: cannot create wake channel: errno=%d (%s)",
                   errno, strerror(errno));
        return 0;
    }
    err[0] = '\0';
    rt->http_fd = gcs_sc_sock_bind_tcp(rt->cfg.http_port, err, sizeof err);
    if (rt->http_fd < 0) goto bind_failed;
    rt->https_fd = gcs_sc_sock_bind_tcp(rt->cfg.https_port, err, sizeof err);
    if (rt->https_fd < 0) goto bind_failed;
    rt->ntp_fd = gcs_sc_sock_bind_udp(rt->cfg.ntp_port, err, sizeof err);
    if (rt->ntp_fd < 0) goto bind_failed;

    rt->bind_errno = 0;
    rt->bind_errstr[0] = '\0';
    if (gcs_sc_lan_ip(rt->lan_ip, sizeof rt->lan_ip) < 0 ||
        rt->lan_ip[0] == '\0')
        (void)snprintf(rt->lan_ip, sizeof rt->lan_ip, "0.0.0.0");
    if (!gcs_sc_http_init()) {
        gcs_sc_log("stadiacast: http init failed");
        s_start_abort(rt);
        return 0;
    }
    /* The DTLS server context: without it gcs_tl_open() refuses every link. */
    if (gcs_tl_init() != 0) {
        gcs_sc_log("stadiacast: dtls init failed");
        s_start_abort(rt);
        return 0;
    }
    if (pthread_create(&s_thread, NULL, sc_thread_main, NULL) != 0) {
        gcs_sc_log("stadiacast: cannot start loop thread: errno=%d (%s)",
                   errno, strerror(errno));
        s_start_abort(rt);
        return 0;
    }
    rt->running = 1;                          /* only once the thread exists */
    gcs_sc_log("stadiacast: listening http=%u https=%u ntp=%u udp_base=%u lan=%s",
               (unsigned)rt->cfg.http_port, (unsigned)rt->cfg.https_port,
               (unsigned)rt->cfg.ntp_port, (unsigned)rt->cfg.udp_base_port,
               rt->lan_ip);
    return 1;

bind_failed:
    rt->bind_errno = errno;
    (void)snprintf(rt->bind_errstr, sizeof rt->bind_errstr, "%s", err);
    gcs_sc_log("stadiacast: %s", rt->bind_errstr);
    s_start_abort(rt);
    return 0;
}

void gcs_sc_loop_stop(void)
{
    GcsScRuntime *rt = gcs_sc_rt();

    if (rt == NULL || !rt->running) return;
    rt->stopping = 1;
    gcs_sc_wake_signal();
    if (!pthread_equal(pthread_self(), s_thread))
        (void)pthread_join(s_thread, NULL);
    gcs_sc_http_close_all();
    gcs_sc_http_shutdown();
    gcs_sc_sock_close(&rt->http_fd); gcs_sc_sock_close(&rt->https_fd);
    gcs_sc_sock_close(&rt->ntp_fd);
    gcs_sc_sock_close(&rt->wake_rd); gcs_sc_sock_close(&rt->wake_wr);
    gcs_sc_link_close_all();        /* the slot UDP pair belongs to the loop */
    gcs_tl_shutdown();              /* after every link is closed */
    rt->running = 0;
}
