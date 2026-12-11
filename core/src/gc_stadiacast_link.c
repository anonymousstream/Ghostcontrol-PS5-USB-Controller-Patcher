/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Stadiacast link layer: per-slot UDP sockets (display + game), STUN answers,
 * server-side DTLS links opened on first contact, plus timers/pump/watchdog.
 * display = cfg.udp_base_port + 2*slot, game = +1, so base 40000 gives slot 3
 * the pair 40006/40007.
 *
 * PEER LEARNING: on_datagram() takes no source address by design. The loop owns
 * recvfrom() and republishes the learned address through
 * gcs_sc_link_open_slot(slot, ip, port) before each feed; that call records the
 * peer even once the sockets exist, so it is safe per datagram. */
#include "gc_stadiacast_internal.h"
#include "gc_stadiacast_stun.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/rand.h>

#define SC_STUN_BUF GCS_STUN_AUTH_MAX_LEN  /* signed check: USERNAME + PRIORITY + ...  */
#define SC_SLOT_OK(rt, slot) ((rt) != NULL && (slot) >= 0 && (slot) < GCS_SC_MAX_SLOTS)

static uint64_t s_stun_ms[GCS_SC_MAX_SLOTS];  /* last proactive request */
static uint32_t s_stun_counter;               /* request txid seed */
static uint64_t s_tl_due[GCS_TL_MAX_LINKS];
static int      s_tl_armed[GCS_TL_MAX_LINKS];

typedef struct { int fd; uint32_t ip_be; uint16_t port; } GcsScUdpCtx;

/* Each link has its own flow: the game session's controller socket is not the
 * display link's, so its address is learned and kept apart. */
static void sc_peer(const GcsScSlot *sl, int is_game, uint32_t *ip_be, uint16_t *port)
{
    *ip_be = is_game ? sl->game_peer_ip_be : sl->peer_ip_be;
    *port  = is_game ? sl->game_peer_port  : sl->peer_port;
}
static uint16_t sc_port(const GcsScRuntime *rt, int slot, int is_game)
{ return (uint16_t)((unsigned)rt->cfg.udp_base_port + 2u * (unsigned)slot
                    + (is_game ? 1u : 0u)); }

/* One datagram out, best effort. EAGAIN means a full tx queue: dropping is
 * normal for UDP and never fatal. Returns 0 only for a bad socket/argument. */
static int sc_send_to(int fd, uint32_t ip_be, uint16_t port,
                      const uint8_t *data, size_t len)
{
    struct sockaddr_in to;
    ssize_t sent;
    if (fd < 0 || data == NULL || len == 0u) return 0;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = ip_be;
#ifdef __PROSPERO__
    to.sin_len = sizeof to;
#endif
    do {
        sent = sendto(fd, data, len, 0, (struct sockaddr *)&to, (socklen_t)sizeof to);
    } while (sent < 0 && errno == EINTR);
    if (sent >= 0) return 1;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 1;
    gcs_sc_log("stadiacast: udp sendto failed: errno=%d (%s)", errno, strerror(errno));
    return 0;
}

/* gcs_tl_pump() emitter: always continues so one dropped datagram cannot abort
 * the rest of the batch. */
static int sc_udp_emit(void *ctx, const uint8_t *dgram, size_t len)
{
    const GcsScUdpCtx *u = (const GcsScUdpCtx *)ctx;
    if (u != NULL && u->fd >= 0 && u->ip_be != 0u)
        (void)sc_send_to(u->fd, u->ip_be, u->port, dgram, len);
    return 1;
}
/* Flush one link's queued records out of socket fd; -1 when DTLS is fatal. */
static int sc_pump(int fd, int link, uint32_t ip_be, uint16_t port, uint64_t now)
{
    GcsScUdpCtx ctx;
    int rc;
    if (link < 0) return 0;
    ctx.fd = fd; ctx.ip_be = ip_be; ctx.port = port;
    rc = gcs_tl_pump(link, GCS_TL_MTU_DEFAULT, sc_udp_emit, &ctx, now);
    return (rc < 0) ? -1 : rc;
}

/* Close one link (and clear its timer slot); optionally fail the whole slot.
 * The game link never fails the slot: the display link and its input stay. */
static void sc_drop(GcsScSlot *sl, int is_game, int failed)
{
    int *lp = is_game ? &sl->game_link : &sl->disp_link;
    int had = (*lp >= 0);
    if (*lp >= 0) {
        gcs_tl_close(*lp);
        if (*lp < GCS_TL_MAX_LINKS) s_tl_armed[*lp] = 0;
        *lp = -1;
    }
    if (is_game) {
        if (had && failed)
            gcs_sc_log("stadiacast slot %d: game DTLS link failed, display link kept", sl->slot);
        if (had) gcs_sc_rpc_game_ended(sl->slot, gcs_sc_now_ms());
        return;
    }
    if (!failed) return;
    sl->state = GCS_SC_FAILED;
    gcs_sc_log("stadiacast slot %d: %s DTLS link failed", sl->slot,
               is_game ? "game" : "display");
}

/* Arm, then fire, the DTLS retransmission timer of one pool index.
 * Returns -1 when the timer reports the handshake dead. */
static int sc_timer(int link, uint64_t now)
{
    long ms = 0;
    if (link < 0 || link >= GCS_TL_MAX_LINKS) return 0;
    if (!s_tl_armed[link] && gcs_tl_next_timeout_ms(link, &ms) == 1) {
        s_tl_due[link] = now + (ms > 0 ? (uint64_t)ms : 0u);
        s_tl_armed[link] = 1;
    }
    if (!s_tl_armed[link] || now < s_tl_due[link]) return 0;
    s_tl_armed[link] = 0;
    return (gcs_tl_handle_timeout(link) < 0) ? -1 : 0;
}

/* Proactive STUN cadence: fast until the display link is up, then relax. */
static void sc_stun_tick(GcsScRuntime *rt, int slot, uint64_t now)
{
    GcsScSlot *sl = &rt->slots[slot];
    uint8_t req[SC_STUN_BUF];
    size_t req_len = 0;
    uint64_t interval;
    uint32_t dip = sl->peer_ip_be;
    uint16_t dport = sl->peer_port;
    if (dip == 0u) {            /* peer not seen yet: check the offered candidate */
        dip = sl->cand_ip_be;
        dport = sl->cand_port;
        if (dip == 0u || dport == 0u) return;
    }
    interval = gcs_sc_link_connected(slot) ? (uint64_t)GCS_SC_STUN_SLOW_MS
                                           : (uint64_t)GCS_SC_STUN_FAST_MS;
    if (s_stun_ms[slot] != 0u && now < s_stun_ms[slot] + interval) return;
    /* The game flow gets its own signed checks once the controller has used it;
     * they keep the pair alive like the display link's do. */
    if (sl->game_offer.present && sl->game_ice_ufrag[0] != '\0' &&
        sl->game_peer_ip_be != 0u && rt->udp_game[slot] >= 0 &&
        gcs_stun_build_check(s_stun_counter++, sl->game_offer.ice_ufrag, sl->game_ice_ufrag,
                             sl->game_offer.ice_password, sl->ice_tiebreaker,
                             req, sizeof req, &req_len))
        (void)sc_send_to(rt->udp_game[slot], sl->game_peer_ip_be, sl->game_peer_port,
                         req, req_len);
    if (sl->offer.present && sl->ice_ufrag[0] != '\0') {
        /* ICE: the controller drops any check it cannot verify with its own password. */
        if (gcs_stun_build_check(s_stun_counter++, sl->offer.ice_ufrag, sl->ice_ufrag,
                                 sl->offer.ice_password, sl->ice_tiebreaker,
                                 req, sizeof req, &req_len))
            (void)sc_send_to(rt->udp_disp[slot], dip, dport, req, req_len);
    } else if (gcs_stun_build_binding_request(s_stun_counter++, req, sizeof req, &req_len)) {
        (void)sc_send_to(rt->udp_disp[slot], dip, dport, req, req_len);
    }
    s_stun_ms[slot] = now;
}

/* Bind one slot socket, reporting failures through rt and gcs_sc_log. */
static int sc_bind(GcsScRuntime *rt, int slot, uint16_t port, const char *label)
{
    int fd = gcs_sc_sock_bind_udp(port, rt->bind_errstr, sizeof rt->bind_errstr);
    if (fd >= 0) return fd;
    rt->bind_errno = errno;
    gcs_sc_log("stadiacast slot %d: bind udp %s port %u failed: %s",
               slot, label, (unsigned)port, rt->bind_errstr);
    return -1;
}

int gcs_sc_link_open_slot(int slot, uint32_t peer_ip_be, uint16_t peer_port)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsScSlot *sl;
    int disp_fd, game_fd;
    if (!SC_SLOT_OK(rt, slot)) return 0;
    sl = &rt->slots[slot];
    /* Learn/refresh the peer: this call is also the loop's src-address channel. */
    if (peer_ip_be != 0u) { sl->peer_ip_be = peer_ip_be; sl->peer_port = peer_port; }
    if (rt->udp_disp[slot] >= 0) return 1;      /* already open: idempotent */
    disp_fd = sc_bind(rt, slot, sc_port(rt, slot, 0), "display");
    if (disp_fd < 0) return 0;
    game_fd = sc_bind(rt, slot, sc_port(rt, slot, 1), "game");
    if (game_fd < 0) { close(disp_fd); return 0; }
    rt->udp_disp[slot] = disp_fd;
    rt->udp_game[slot] = game_fd;
    /* DTLS stays closed until the first datagram proves the peer: we are the
     * server, never the initiator. Seed the watchdog clock exactly once. */
    sl->slot = slot;
    sl->disp_link = -1;
    sl->game_link = -1;
    if (sl->last_rx_ms == 0u) sl->last_rx_ms = gcs_sc_now_ms();
    return 1;
}

void gcs_sc_link_close_slot(int slot)
{
    GcsScRuntime *rt = gcs_sc_rt();
    if (!SC_SLOT_OK(rt, slot)) return;
    sc_drop(&rt->slots[slot], 0, 0);
    sc_drop(&rt->slots[slot], 1, 0);
    gcs_sc_sock_close(&rt->udp_disp[slot]);
    gcs_sc_sock_close(&rt->udp_game[slot]);
    s_stun_ms[slot] = 0;
}

void gcs_sc_link_close_all(void)
{
    int i;
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) gcs_sc_link_close_slot(i);
}

int gcs_sc_link_on_datagram(int slot, int is_game, const uint8_t *dgram,
                            size_t len, uint64_t now)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsScSlot *sl;
    uint8_t app[GCS_SC_APP_BUF_MAX];
    uint8_t resp[SC_STUN_BUF];
    size_t app_len = 0, resp_len = 0;
    int fd, link;
    int *linkp;
    uint32_t pip;
    uint16_t pport;
    const char *ufrag, *pwd;
    int *verified;
    if (!SC_SLOT_OK(rt, slot) || dgram == NULL || len == 0u) return 0;
    sl = &rt->slots[slot];
    sl->last_rx_ms = now;
    fd = is_game ? rt->udp_game[slot] : rt->udp_disp[slot];
    sc_peer(sl, is_game, &pip, &pport);
    ufrag = is_game ? sl->game_ice_ufrag : sl->ice_ufrag;
    pwd = is_game ? sl->game_ice_pwd : sl->ice_pwd;
    verified = is_game ? &sl->game_ice_verified : &sl->ice_verified;
    /* Nothing but a game session we answered may use the game socket. */
    if (is_game && !sl->game_offer.present) return 0;
    /* STUN is answered on the arriving socket and never reaches DTLS. */
    switch (gcs_stun_classify(dgram, len)) {
    case GCS_STUN_BINDING_REQUEST:
        if (pip == 0u || fd < 0) return 0;
        if (ufrag[0] != '\0') {
            /* ICE credentials exist (an offer was answered): only a check that
             * names our ufrag and verifies with our password is answered, and
             * the answer is signed with the same password (RFC 5389 10.1.2). */
            if (!gcs_stun_check_request(dgram, len, ufrag, pwd)) {
                if (!*verified)
                    gcs_sc_log("stadiacast slot %d: STUN check failed USERNAME/INTEGRITY, dropped",
                               slot);
                return 0;
            }
            if (!*verified) {
                struct in_addr a;
                a.s_addr = pip;
                gcs_sc_log("stadiacast slot %d: ICE check verified from %s:%u (%s)",
                           slot, inet_ntoa(a), (unsigned)pport,
                           is_game ? "game" : "display");
                *verified = 1;
            }
            if (!gcs_stun_build_binding_response_auth(dgram, len, ntohl(pip), pport, pwd,
                                                      resp, sizeof resp, &resp_len))
                return 0;
        } else if (!gcs_stun_build_binding_response(dgram, len, ntohl(pip), pport,
                                                   resp, sizeof resp, &resp_len)) {
            return 0;
        }
        return sc_send_to(fd, pip, pport, resp, resp_len);
    case GCS_STUN_BINDING_RESPONSE:
    case GCS_STUN_OTHER:
        /* Answers to our own checks (and errors/indications) only keep the
         * pair alive; they must never be fed to DTLS as if they were records. */
        return 1;
    case GCS_STUN_NONE:
    default:
        break;
    }
    linkp = is_game ? &sl->game_link : &sl->disp_link;
    if (*linkp < 0) {
        /* First real datagram on this transport; the peer must be known. */
        if (pip == 0u) return 0;
        if (!gcs_sc_link_open_slot(slot, 0u, 0u)) return 0;
        link = gcs_tl_open(slot, is_game ? 1 : 0, GCS_TL_TRANSPORT_DGRAM,
                           pip, pport, now);
        if (link < 0) {
            gcs_sc_log("stadiacast slot %d: cannot open %s DTLS link", slot,
                       is_game ? "game" : "display");
            return 0;
        }
        *linkp = link;
    } else {
        link = *linkp;
    }
    /* A ClientHello begins (or refreshes) the server handshake; any other
     * datagram takes the same path, since gcs_tl_feed() classifies it itself. */
    (void)gcs_dtls_is_client_hello(dgram, len);
    if (gcs_tl_feed(link, dgram, len, now) < 0) {
        sc_drop(sl, is_game, 1);
        return -1;
    }
    /* Drain every complete application record the feed produced. */
    while (gcs_tl_read_app(link, app, sizeof app, &app_len) == 1) {
        if (is_game) (void)gcs_sc_rpc_on_game_app(slot, app, app_len, now);
        else (void)gcs_sc_rpc_on_app(slot, app, app_len, now);
        app_len = 0;
        if (*linkp < 0) break;          /* the handler closed this link */
    }
    /* The controller ended the game session (close_notify): free the link. */
    if (is_game && *linkp >= 0) {
        GcsTlLink *ln = gcs_tl_at(*linkp);
        if (ln != NULL && (ln->state == GCS_TL_ST_CLOSED || ln->state == GCS_TL_ST_FAILED)) {
            gcs_sc_log("stadiacast slot %d: game session closed by the controller", slot);
            sc_drop(sl, 1, 0);
        }
    }
    return 1;
}

void gcs_sc_link_tick(uint64_t now)
{
    GcsScRuntime *rt = gcs_sc_rt();
    int i, k;
    if (rt == NULL) return;
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        GcsScSlot *sl = &rt->slots[i];
        if (rt->udp_disp[i] < 0) continue;
        sc_stun_tick(rt, i, now);
        for (k = 0; k < 2; ++k) {          /* retransmit, then flush */
            int *lp = k ? &sl->game_link : &sl->disp_link;
            uint32_t pip;
            uint16_t pport;
            if (*lp < 0) continue;
            sc_peer(sl, k, &pip, &pport);
            if (sc_timer(*lp, now) < 0) { sc_drop(sl, k, 1); continue; }
            if (sc_pump(k ? rt->udp_game[i] : rt->udp_disp[i], *lp, pip, pport, now) < 0)
                sc_drop(sl, k, 1);
        }
        /* The game session is up once its own DTLS handshake lands. */
        if (sl->game_state == GCS_SC_GAME_ANSWERED && gcs_sc_link_game_connected(i)) {
            sl->game_state = GCS_SC_GAME_UP;
            gcs_sc_log("stadiacast slot %d: game session DTLS up", i);
        }
        /* Watchdog: a silent peer eventually loses its slot. */
        if (sl->state >= GCS_SC_DTLS_UP &&
            now >= sl->last_rx_ms + (uint64_t)GCS_SC_WATCHDOG_MS) {
            gcs_sc_log("stadiacast slot %d: peer silent for %u ms, closing",
                       i, (unsigned)GCS_SC_WATCHDOG_MS);
            sc_drop(sl, 0, 0);
            sc_drop(sl, 1, 0);
            sl->state = GCS_SC_CLOSING;
            sl->want_remove = 1;
        }
        /* A registered slot is DTLS_UP as soon as the handshake lands. */
        if (sl->state == GCS_SC_REGISTERED && gcs_sc_link_connected(i)) {
            sl->state = GCS_SC_DTLS_UP;
            sl->dtls_up_ms = now;
        }
    }
}

static int sc_send_on(int slot, int is_game, const uint8_t *data, size_t len)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsScSlot *sl;
    int link;
    uint32_t pip;
    uint16_t pport;
    if (!SC_SLOT_OK(rt, slot) || data == NULL || len == 0u) return 0;
    if (len > (size_t)GCS_SC_FRAME_BUF_MAX) return 0;
    sl = &rt->slots[slot];
    link = is_game ? sl->game_link : sl->disp_link;
    if (link < 0) return 0;
    if (gcs_tl_write_app(link, data, len) != 1) return 0;
    sc_peer(sl, is_game, &pip, &pport);
    /* Flush at once so a reply is never held back for a tick. */
    if (sc_pump(is_game ? rt->udp_game[slot] : rt->udp_disp[slot], link,
                pip, pport, gcs_sc_now_ms()) < 0) {
        sc_drop(sl, is_game, 1);
        return 0;
    }
    return 1;
}

int gcs_sc_link_send_display(int slot, const uint8_t *data, size_t len)
{ return sc_send_on(slot, 0, data, len); }

int gcs_sc_link_send_game(int slot, const uint8_t *data, size_t len)
{ return sc_send_on(slot, 1, data, len); }

/* RFC 5245 15.4: ufrag >= 4 and password >= 22 ICE characters. Ours are 8
 * and 24, from OpenSSL's RNG, like stadiacast's random_ice_string(). */
int gcs_sc_ice_new_credentials(GcsScSlot *sl)
{
    static const char ice_chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned char rnd[8 + 24 + 8];
    size_t i;
    if (sl == NULL || RAND_bytes(rnd, (int)sizeof rnd) != 1) return 0;
    for (i = 0; i < 8u; i++) sl->ice_ufrag[i] = ice_chars[rnd[i] & 63u];
    sl->ice_ufrag[8] = '\0';
    for (i = 0; i < 24u; i++) sl->ice_pwd[i] = ice_chars[rnd[8 + i] & 63u];
    sl->ice_pwd[24] = '\0';
    sl->ice_tiebreaker = 0;
    for (i = 0; i < 8u; i++) sl->ice_tiebreaker = (sl->ice_tiebreaker << 8) | rnd[32 + i];
    sl->ice_verified = 0;
    return 1;
}

int gcs_sc_link_connected(int slot)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsTlLink *ln;
    if (!SC_SLOT_OK(rt, slot) || rt->slots[slot].disp_link < 0) return 0;
    ln = gcs_tl_at(rt->slots[slot].disp_link);
    return (ln != NULL && ln->state == GCS_TL_ST_CONNECTED) ? 1 : 0;
}

int gcs_sc_link_game_connected(int slot)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsTlLink *ln;
    if (!SC_SLOT_OK(rt, slot) || rt->slots[slot].game_link < 0) return 0;
    ln = gcs_tl_at(rt->slots[slot].game_link);
    return (ln != NULL && ln->state == GCS_TL_ST_CONNECTED) ? 1 : 0;
}

void gcs_sc_link_game_close(int slot)
{
    GcsScRuntime *rt = gcs_sc_rt();
    if (!SC_SLOT_OK(rt, slot)) return;
    sc_drop(&rt->slots[slot], 1, 0);
}

/* game_session.py: GAME_ICE_UFRAG_LEN 6, GAME_ICE_PWD_LEN 24 (limits 7 / 31). */
int gcs_sc_link_game_begin(int slot, const GcsSdpOffer *offer)
{
    static const char ice_chars[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    GcsScRuntime *rt = gcs_sc_rt();
    GcsScSlot *sl;
    unsigned char rnd[6 + 24];
    size_t i;
    if (!SC_SLOT_OK(rt, slot) || offer == NULL || !offer->present) return 0;
    if (RAND_bytes(rnd, (int)sizeof rnd) != 1) return 0;
    sl = &rt->slots[slot];
    sc_drop(sl, 1, 0);                  /* a new session replaces the old one */
    sl->game_offer = *offer;
    for (i = 0; i < 6u; i++) sl->game_ice_ufrag[i] = ice_chars[rnd[i] & 63u];
    sl->game_ice_ufrag[6] = '\0';
    for (i = 0; i < 24u; i++) sl->game_ice_pwd[i] = ice_chars[rnd[6 + i] & 63u];
    sl->game_ice_pwd[24] = '\0';
    sl->game_ice_verified = 0;
    sl->game_peer_ip_be = 0u;           /* the controller opens a new flow */
    sl->game_peer_port = 0u;
    return 1;
}
