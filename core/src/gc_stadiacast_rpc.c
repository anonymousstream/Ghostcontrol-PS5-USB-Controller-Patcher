/* SPDX-License-Identifier: GPL-3.0-or-later */
/* StadiaCast RPC layer for the display link: WireHeader2 framing, the
 * RpcMessage envelope, the controller-state poll and the generic display
 * notification helper. link.c hands us raw DTLS application records WITH the
 * 8-byte WireHeader2 still attached, so every entry point parses it here.
 * No allocation, no I/O: replies go out through gcs_sc_link_send_display. */
#include "gc_stadiacast_internal.h"
#include <stdio.h>
#include <string.h>
#define GCS_SC_RPC_CODE_INVALID_ARGUMENT 3
#define GCS_SC_RPC_CODE_UNIMPLEMENTED   12
/* DisplayToController (what we send) */
#define GCS_SC_D2C_PROXY_RESPONSE       1u
#define GCS_SC_D2C_GET_CONTROLLER_STATE 2u
#define GCS_SC_D2C_FOCUS_GAME           4u
#define GCS_SC_D2C_START_GAME           8u
#define GCS_SC_D2C_CURRENT_TIME         21u
/* ControllerToDisplay (what the controller sends) */
#define GCS_SC_C2D_PROXY_REQUEST        1u
#define GCS_SC_C2D_DISCONNECT           8u
#define GCS_SC_C2D_KEEPALIVE            14u
#define GCS_SC_C2D_GET_CURRENT_TIME     18u

static uint32_t s_ticket[GCS_SC_MAX_SLOTS];       /* GetControllerStateRequest ticket, 0 = unused */
static uint32_t s_next_ticket[GCS_SC_MAX_SLOTS];  /* last ticket used on the display link */
static unsigned s_stray_mask;                     /* log-once bits for other link ids */
static GcsInputReport s_rtp_rep[GCS_SC_MAX_SLOTS];  /* display link's input: a series only names what changed */
static GcsInputReport s_game_rep[GCS_SC_MAX_SLOTS]; /* game link's input, same rule */
static uint64_t s_game_seq[GCS_SC_MAX_SLOTS];       /* newest game series read, 0 = none */
static uint16_t s_rtp_seq[GCS_SC_MAX_SLOTS];        /* RTP sequence of our acks (display) */
static uint16_t s_game_rtp_seq[GCS_SC_MAX_SLOTS];   /* RTP sequence on the game link */
static int s_logged_rtp, s_logged_compressed, s_logged_err, s_logged_game_in;
#define GCS_SC_RTP_PT_INPUT   96u
#define GCS_SC_RPC_FIRST_MS   600u   /* controller drops display RPCs before its OnConnected (~0.5 s) */
/* game_session.py: StartGame some time after READY; focus_game asked again
 * after 1 s without an answer, four times in all; a display-link report is
 * believed again once the game session has been quiet for 0.5 s. */
#define GCS_SC_START_GAME_DELAY_MS 1000u
#define GCS_SC_START_GAME_RETRY_MS 5000u
#define GCS_SC_START_GAME_MAX      3u
#define GCS_SC_FOCUS_ANSWER_MS     1000u
#define GCS_SC_FOCUS_TRIES         4u
#define GCS_SC_FOCUS_QUIET_MS      500u
/* Stadia (16), Assistant (10), Capture (11): the display link keeps
 * reporting these while the game has the focus (protocol.md section 5). */
#define GCS_SC_DISPLAY_BUTTONS ((1u << 16) | (1u << 10) | (1u << 11))

static void reached_ready(GcsScSlot *sl, uint64_t now_ms)
{
    sl->controller_state_ok = 1;
    sl->state = GCS_SC_RPC_READY;
    sl->ready_ms = now_ms;
}

/* Input of any kind: the slot is READY at the latest, and STREAMING once it talks. */
static void note_input(GcsScSlot *sl)
{
    if (sl->state == GCS_SC_DTLS_UP) {
        reached_ready(sl, gcs_sc_now_ms());
        gcs_sc_log("stadiacast slot %d: input before state reply, treating as RPC_READY", sl->slot);
    }
    if (sl->state == GCS_SC_RPC_READY) sl->state = GCS_SC_STREAMING;
}

/* One input of the two links (ControllerSession._on_report): with the focus on
 * the game, the game link's state plus the display link's own buttons;
 * otherwise the display link's state alone. */
static void apply_merged(int slot)
{
    GcsScSlot *sl = &gcs_sc_rt()->slots[slot];
    GcsInputReport rep;
    if (sl->game_focus) {
        rep = s_game_rep[slot];
        rep.buttons = (rep.buttons & ~GCS_SC_DISPLAY_BUTTONS) |
                      (s_rtp_rep[slot].buttons & GCS_SC_DISPLAY_BUTTONS);
        rep.present = 1;
    } else {
        rep = s_rtp_rep[slot];
        if (!rep.present) return;
    }
    gcs_sc_input_apply(sl, &rep);
}

/* Two reports differ in a stick, a trigger or a game's button (anything but
 * the display's own buttons). */
static int game_part_differs(const GcsInputReport *a, const GcsInputReport *b)
{
    return ((a->buttons ^ b->buttons) & ~GCS_SC_DISPLAY_BUTTONS) != 0u ||
           a->lx != b->lx || a->ly != b->ly || a->rx != b->rx || a->ry != b->ry ||
           a->l2 != b->l2 || a->r2 != b->r2;
}

static int game_part_active(const GcsInputReport *r)
{
    return (r->buttons & ~GCS_SC_DISPLAY_BUTTONS) != 0u || r->lx || r->ly || r->rx ||
           r->ry || r->l2 || r->r2;
}

/* The display link reported. While the game has the focus that is only news
 * when the game session has gone quiet and the display link reports a game's
 * control anew (game_session.py game_focus_lost). */
static void display_report(int slot, const GcsInputReport *before, uint64_t now_ms)
{
    GcsScSlot *sl = &gcs_sc_rt()->slots[slot];
    if (sl->game_focus && now_ms >= sl->game_rx_ms + GCS_SC_FOCUS_QUIET_MS &&
        game_part_differs(before, &s_rtp_rep[slot])) {
        sl->game_focus = 0;
        gcs_sc_log("stadiacast slot %d: game focus lost, input from the display link again", slot);
    }
    apply_merged(slot);
}

static void merge_named(GcsInputReport *cur, const GcsInputProto *ip)
{
    if (ip->mask & GCS_IN_BUTTONS) cur->buttons = ip->rep.buttons;
    if (ip->mask & GCS_IN_LX) cur->lx = ip->rep.lx;
    if (ip->mask & GCS_IN_LY) cur->ly = ip->rep.ly;
    if (ip->mask & GCS_IN_RX) cur->rx = ip->rep.rx;
    if (ip->mask & GCS_IN_RY) cur->ry = ip->rep.ry;
    if (ip->mask & GCS_IN_L2) cur->l2 = ip->rep.l2;
    if (ip->mask & GCS_IN_R2) cur->r2 = ip->rep.r2;
    cur->present = 1;
}

/* Input as RTP in WireHeader2 0x66: InputProtocolMessage, acked with its sequence number. */
static void rtp_input(int slot, const uint8_t *body, size_t body_len, uint64_t now_ms)
{
    GcsScSlot *sl = &gcs_sc_rt()->slots[slot];
    GcsInputProto ip;
    GcsInputReport before = s_rtp_rep[slot];
    const uint8_t *pl = body;
    size_t pl_len = body_len;
    uint8_t ack[16], pkt[40], frame[64];
    size_t n = 0, pn = 0, fn;
    if (gcs_rtp_parse(body, body_len, &pl, &pl_len) == 0) { pl = body; pl_len = body_len; }
    if (!gcs_input_proto_parse(pl, pl_len, &ip)) {
        if (!s_logged_err) { s_logged_err = 1; gcs_sc_log("stadiacast slot %d: unreadable input message on 0x66", slot); }
        return;
    }
    if (ip.compressed && !s_logged_compressed) {
        s_logged_compressed = 1;
        gcs_sc_log("stadiacast slot %d: compressed input series not supported", slot);
    }
    if (!s_logged_rtp) { s_logged_rtp = 1; gcs_sc_log("stadiacast slot %d: input arrives as RTP on 0x66", slot); }
    if (ip.mask) {
        merge_named(&s_rtp_rep[slot], &ip);
        display_report(slot, &before, now_ms);
        sl->pps_count++;
        note_input(sl);
    }
    if (ip.has_series &&
        gcs_input_ack_encode(ack, sizeof ack, &n, ip.sequence_number) &&
        gcs_rtp_build(pkt, sizeof pkt, &pn, GCS_SC_RTP_PT_INPUT, ++s_rtp_seq[slot],
                      (uint32_t)gcs_sc_now_ms() * 90u, 0x53544143u, 1, ack, n)) {
        fn = gcs_wire_pack(GCS_WIRE_ID_RTP, pkt, pn, frame, sizeof frame);
        if (fn) (void)gcs_sc_link_send_display(slot, frame, fn);
    }
}

int gcs_sc_game_send_input_proto(int slot, const uint8_t *msg, size_t len)
{
    GcsScRuntime *rt = gcs_sc_rt();
    uint8_t pkt[512], frame[512 + 16];
    size_t pn = 0, fn;
    if (rt == NULL || slot < 0 || slot >= GCS_SC_MAX_SLOTS || msg == NULL || len == 0u) return 0;
    if (rt->slots[slot].game_rtp) {
        if (!gcs_rtp_build(pkt, sizeof pkt, &pn, GCS_SC_RTP_PT_INPUT, ++s_game_rtp_seq[slot],
                           (uint32_t)gcs_sc_now_ms() * 90u, 0x53544147u, 1, msg, len))
            return 0;
        fn = gcs_wire_pack(GCS_WIRE_ID_RTP, pkt, pn, frame, sizeof frame);
    } else {
        fn = gcs_wire_pack(GCS_WIRE_ID_RTP, msg, len, frame, sizeof frame);
    }
    return fn ? gcs_sc_link_send_game(slot, frame, fn) : 0;
}

/* The game session's 0x66: a stream of changes, every series repeating what we
 * have not acknowledged yet (protocol.md section 6.8). Read in order, a series
 * at most once: one not newer than the newest read is only acknowledged again. */
static void game_input(int slot, const uint8_t *body, size_t body_len, uint64_t now_ms)
{
    GcsScSlot *sl = &gcs_sc_rt()->slots[slot];
    GcsInputProto ip;
    const uint8_t *pl = body;
    size_t pl_len = body_len;
    uint8_t ack[16];
    size_t n = 0;
    int is_rtp = gcs_rtp_parse(body, body_len, &pl, &pl_len) != 0;
    if (!is_rtp) { pl = body; pl_len = body_len; }
    if (!gcs_input_proto_parse(pl, pl_len, &ip)) {
        if (!s_logged_err) { s_logged_err = 1; gcs_sc_log("stadiacast slot %d: unreadable input message on the game link", slot); }
        return;
    }
    if (!ip.has_series) return;                /* an ack of our rumble, or nothing */
    if (sl->game_rtp != is_rtp) {
        sl->game_rtp = is_rtp;                 /* answer in the controller's own framing */
        gcs_sc_log("stadiacast slot %d: game link 0x66 framing is %s", slot, is_rtp ? "RTP" : "bare");
    }
    if (ip.sequence_number > s_game_seq[slot]) {
        s_game_seq[slot] = ip.sequence_number;
        if (ip.mask) {
            merge_named(&s_game_rep[slot], &ip);
            sl->game_rx_ms = now_ms;
            if (!s_logged_game_in) {
                s_logged_game_in = 1;
                gcs_sc_log("stadiacast slot %d: input arrives on the game link", slot);
            }
            /* Something held or moved on the game session stands for the
             * controller's OK to focus_game when that answer was lost. */
            if (!sl->game_focus && game_part_active(&s_game_rep[slot])) {
                sl->game_focus = 1;
                sl->focus_ticket = 0;
                gcs_sc_log("stadiacast slot %d: game focus taken from game-link input", slot);
            }
            apply_merged(slot);
            sl->pps_count++;
            note_input(sl);
        }
    }
    if (gcs_input_ack_encode(ack, sizeof ack, &n, ip.sequence_number))
        (void)gcs_sc_game_send_input_proto(slot, ack, n);
}

/* Append raw bytes to a writer, for submessage bodies with no field number. */
static int pbw_raw(GcsPbWriter *w, const uint8_t *data, size_t n)
{
    if (!w->ok) return 0;
    if (n == 0) return 1;
    if (!data || w->len > w->cap || w->cap - w->len < n) { w->ok = 0; return 0; }
    memcpy(w->buf + w->len, data, n);
    w->len += n;
    return 1;
}

/* Wrap one RpcMessage body in WireHeader2 id 0x0075 and hand it to link. */
static int rpc_wrap_send(int slot, const uint8_t *body, size_t body_len)
{
    uint8_t frame[GCS_SC_FRAME_BUF_MAX];
    size_t total = gcs_wire_pack(GCS_WIRE_ID_RPC_DISP, body, body_len, frame, sizeof frame);
    if (total == 0) return 0;
    return gcs_sc_link_send_display(slot, frame, total);
}

/* RpcMessage.response{ticket, [code, error_message], [payload]}; code_ok
 * omits both code and error_message. */
static int rpc_reply(int slot, uint32_t ticket, int code_ok, int code_abs,
                     const char *err, const uint8_t *inner, size_t inner_len)
{
    uint8_t body[GCS_SC_APP_BUF_MAX];
    size_t body_len = 0;
    if (!gcs_rpc_encode_response(body, sizeof body, &body_len, ticket, code_ok,
                                 code_abs, err, inner, inner_len)) {
        gcs_sc_log("stadiacast slot %d: cannot encode RPC response", slot);
        return 0;
    }
    if (!rpc_wrap_send(slot, body, body_len)) {
        gcs_sc_log("stadiacast slot %d: cannot send RPC response", slot);
        return 0;
    }
    return 1;
}

static void reply_ok(int slot, uint32_t ticket, const uint8_t *in, size_t n)
{ (void)rpc_reply(slot, ticket, 1, 0, NULL, in, n); }

static void reply_unimplemented(int slot, uint32_t ticket)
{ (void)rpc_reply(slot, ticket, 0, GCS_SC_RPC_CODE_UNIMPLEMENTED, "Unimplemented RPC", NULL, 0); }

/* First length-delimited field of a oneof message: number plus body.
 * DisplayToController is a oneof, so exactly one field is present; an empty
 * message yields field 0. Returns 0 on malformed input. */
static int first_submessage(const uint8_t *data, size_t len, uint32_t *field,
                            const uint8_t **sub, size_t *sub_len)
{
    GcsPbReader r;
    *field = 0; *sub = NULL; *sub_len = 0;
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t f = 0, w = 0;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (w == 2 && *field == 0) {
            if (!gcs_pbr_bytes(&r, sub, sub_len)) return 0;
            *field = f;
            continue;
        }
        if (!gcs_pbr_skip(&r, w)) return 0;
    }
    return r.ok;
}

/* Byte-exact raw bytes of varint field `want`, so a negative int64 is echoed
 * unchanged (10-byte varint included). 0 if absent or malformed. */
static int raw_varint_field(const uint8_t *data, size_t len, uint32_t want,
                            const uint8_t **raw, size_t *raw_len)
{
    GcsPbReader r;
    *raw = NULL; *raw_len = 0;
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t f = 0, w = 0;
        const uint8_t *start;
        uint64_t v = 0;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (f == want && w == 0) {
            start = r.p;
            if (!gcs_pbr_varint(&r, &v)) return 0;
            *raw = start;
            *raw_len = (size_t)(r.p - start);
            return 1;
        }
        if (!gcs_pbr_skip(&r, w)) return 0;
    }
    return 0;
}

/* DisplayToController{21:{1:<echoed raw>, 2:display_time_us}} */
static int build_current_time(uint64_t now_ms, const uint8_t *raw, size_t raw_len,
                              uint8_t *out, size_t cap, size_t *out_len)
{
    GcsPbWriter w;
    GcsPbSub sub;
    gcs_pbw_init(&w, out, cap);
    if (!gcs_pbw_sub_begin(&w, GCS_SC_D2C_CURRENT_TIME, &sub)) return 0;
    if (!gcs_pbw_tag(&w, 1, 0) || !pbw_raw(&w, raw, raw_len)) return 0;
    if (!gcs_pbw_uint(&w, 2, now_ms * 1000u)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    *out_len = w.len;
    return 1;
}

/* Wrap DisplayToController in RpcMessage.request{ticket, payload} on the
 * display link. Tickets come from the slot's own counter, never 0. */
static int rpc_send_request(int slot, const uint8_t *d2c, size_t d2c_len, uint32_t *ticket_out)
{
    uint8_t body[256];
    GcsPbWriter w;
    GcsPbSub sub;
    uint32_t ticket = s_next_ticket[slot] + 1u;
    if (ticket == 0) ticket = 1;            /* wrap: never ticket 0 */
    gcs_pbw_init(&w, body, sizeof body);
    if (!gcs_pbw_sub_begin(&w, 1, &sub)) return 0;
    if (!gcs_pbw_uint(&w, 1, (uint64_t)ticket)) return 0;
    if (!gcs_pbw_bytes(&w, 2, d2c, d2c_len)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    if (!rpc_wrap_send(slot, body, w.len)) return 0;
    s_next_ticket[slot] = ticket;
    if (ticket_out) *ticket_out = ticket;
    return 1;
}

/* DisplayToController #8 StartGame {1: key (max 23), 2: 1}. */
static int send_start_game(int slot)
{
    GcsScSlot *sl = &gcs_sc_rt()->slots[slot];
    uint8_t d2c[64];
    GcsPbWriter w;
    GcsPbSub sub;
    if (sl->game_key[0] == '\0')
        snprintf(sl->game_key, sizeof sl->game_key, "gc%d-%016llx", slot,
                 (unsigned long long)gcs_sc_now_us());
    gcs_pbw_init(&w, d2c, sizeof d2c);
    if (!gcs_pbw_sub_begin(&w, GCS_SC_D2C_START_GAME, &sub)) return 0;
    if (!gcs_pbw_string(&w, 1, sl->game_key) || !gcs_pbw_uint(&w, 2, 1)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    if (!rpc_send_request(slot, d2c, w.len, &sl->start_ticket)) return 0;
    sl->game_starts++;
    sl->game_state = GCS_SC_GAME_STARTING;
    gcs_sc_log("stadiacast slot %d: StartGame sent (key %s, try %u)", slot,
               sl->game_key, sl->game_starts);
    return 1;
}

/* DisplayToController #4 focus_game {}: the controller reports on the game link. */
static int send_focus_game(int slot, uint64_t now_ms)
{
    GcsScSlot *sl = &gcs_sc_rt()->slots[slot];
    uint8_t d2c[16];
    GcsPbWriter w;
    GcsPbSub sub;
    gcs_pbw_init(&w, d2c, sizeof d2c);
    if (!gcs_pbw_sub_begin(&w, GCS_SC_D2C_FOCUS_GAME, &sub)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    if (!rpc_send_request(slot, d2c, w.len, &sl->focus_ticket)) return 0;
    sl->focus_tries++;
    sl->focus_ms = now_ms;
    gcs_sc_log("stadiacast slot %d: focus_game sent (try %u)", slot, sl->focus_tries);
    return 1;
}

static void rpc_handle_response(int slot, const GcsRpcIn *rpc, uint64_t now_ms)
{
    GcsScSlot *sl = &gcs_sc_rt()->slots[slot];
    if (rpc->ticket == 0) return;
    if (rpc->ticket == s_ticket[slot]) {
        /* The controller answers our GetControllerStateRequest: that is READY.
         * A non-zero status (e.g. INTERNAL while it is not handed over yet)
         * leaves the slot polling. */
        if (sl->controller_state_ok) return;
        if (rpc->code != 0) {
            gcs_sc_log("stadiacast slot %d: controller state reply code %u, will retry",
                       slot, (unsigned)rpc->code);
            sl->last_state_req_ms = now_ms;      /* pace the retry */
            return;
        }
        if (sl->state == GCS_SC_DTLS_UP) reached_ready(sl, now_ms);
        else sl->controller_state_ok = 1;
        gcs_sc_log("stadiacast slot %d: RPC_READY (controller state received)", slot);
        return;
    }
    if (rpc->ticket == sl->start_ticket) {
        /* Held by the controller until GAME_STARTED (OK) or GAME_STOPPED. */
        sl->start_ticket = 0;
        if (rpc->code != 0) {
            gcs_sc_log("stadiacast slot %d: StartGame refused, code %u", slot, (unsigned)rpc->code);
            gcs_sc_link_game_close(slot);
            sl->game_state = GCS_SC_GAME_NONE;
            sl->game_next_start_ms = now_ms + GCS_SC_START_GAME_RETRY_MS;
            return;
        }
        gcs_sc_log("stadiacast slot %d: StartGame OK (game started)", slot);
        sl->focus_tries = 0;
        if (!sl->game_focus && !send_focus_game(slot, now_ms))
            gcs_sc_log("stadiacast slot %d: cannot send focus_game", slot);
        return;
    }
    if (rpc->ticket == sl->focus_ticket) {
        sl->focus_ticket = 0;
        if (rpc->code != 0) {
            gcs_sc_log("stadiacast slot %d: focus_game refused, code %u; input stays on the display link",
                       slot, (unsigned)rpc->code);
            return;
        }
        if (!sl->game_focus) {
            sl->game_focus = 1;
            sl->game_rx_ms = now_ms;
            gcs_sc_log("stadiacast slot %d: focus_game OK, input on the game link", slot);
            apply_merged(slot);
        }
    }
}

/* ControllerToDisplay #1 ProxyRequest {1: 1, 2: key, 4: inner RpcMessage request
 * with a StreamerRequest}: the controller's StreamingClient offers the game
 * session. Answer: an OK response holding DisplayToController #1
 * ProxyResponse {1: inner RpcMessage response with a StreamerResponse}. */
static void handle_proxy_request(int slot, uint32_t ticket, const uint8_t *pr, size_t pr_len)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsScSlot *sl = &rt->slots[slot];
    GcsPbReader r;
    GcsRpcIn inner;
    GcsSdpOffer offer;
    GcsPbWriter w;
    GcsPbSub sub;
    const uint8_t *body = NULL, *init = NULL, *offer_b = NULL;
    size_t body_len = 0, init_len = 0, offer_len = 0;
    uint8_t sresp[768], inner_out[1024], d2c[1100];
    size_t sresp_len = 0, inner_len = 0;
    char key[24] = "", fingerprint[128];
    uint16_t port;

    gcs_pbr_init(&r, pr, pr_len);
    while (r.ok && r.p < r.end) {
        uint32_t f = 0, wt = 0;
        const uint8_t *b;
        size_t bn;
        if (!gcs_pbr_tag(&r, &f, &wt)) break;
        if (wt == 2 && (f == 2 || f == 4)) {
            if (!gcs_pbr_bytes(&r, &b, &bn)) break;
            if (f == 4) { body = b; body_len = bn; }
            else snprintf(key, sizeof key, "%.*s", (int)(bn < 23u ? bn : 23u), (const char *)b);
        } else if (!gcs_pbr_skip(&r, wt)) break;
    }
    if (!r.ok || body == NULL || !gcs_rpc_parse(body, body_len, &inner) ||
        inner.is_response || inner.is_notification || !inner.has_payload) {
        gcs_sc_log("stadiacast slot %d: unparsable ProxyRequest", slot);
        (void)rpc_reply(slot, ticket, 0, GCS_SC_RPC_CODE_INVALID_ARGUMENT,
                        "Unparsable proxied StreamerRequest", NULL, 0);
        return;
    }
    /* StreamerRequest{1: InitializationRequest{2: RtcSdpOffer}} */
    gcs_pbr_init(&r, inner.payload, inner.payload_len);
    while (r.ok && r.p < r.end) {
        uint32_t f = 0, wt = 0;
        if (!gcs_pbr_tag(&r, &f, &wt)) break;
        if (f == 1 && wt == 2) { if (!gcs_pbr_bytes(&r, &init, &init_len)) break; }
        else if (!gcs_pbr_skip(&r, wt)) break;
    }
    if (init != NULL) {
        gcs_pbr_init(&r, init, init_len);
        while (r.ok && r.p < r.end) {
            uint32_t f = 0, wt = 0;
            if (!gcs_pbr_tag(&r, &f, &wt)) break;
            if (f == 2 && wt == 2) { if (!gcs_pbr_bytes(&r, &offer_b, &offer_len)) break; }
            else if (!gcs_pbr_skip(&r, wt)) break;
        }
    }
    port = (uint16_t)(rt->cfg.udp_base_port + 2u * (unsigned)slot + 1u);
    if (init == NULL) {
        gcs_sc_log("stadiacast slot %d: ProxyRequest without InitializationRequest", slot);
        if (!gcs_rpc_encode_response(inner_out, sizeof inner_out, &inner_len, inner.ticket, 0,
                                     GCS_SC_RPC_CODE_UNIMPLEMENTED,
                                     "Unimplemented StreamerRequest in local receiver", NULL, 0))
            return;
    } else if (offer_b == NULL || !gcs_sdp_parse_offer(offer_b, offer_len, &offer)) {
        gcs_sc_log("stadiacast slot %d: undecodable game-session offer", slot);
        if (!gcs_rpc_encode_response(inner_out, sizeof inner_out, &inner_len, inner.ticket, 0,
                                     GCS_SC_RPC_CODE_INVALID_ARGUMENT,
                                     "Undecodable RtcSdpOffer", NULL, 0))
            return;
    } else if (!gcs_sc_link_game_begin(slot, &offer) ||
               !gcs_tl_fingerprint(fingerprint, sizeof fingerprint) ||
               !gcs_sdp_encode_game_init_response(sresp, sizeof sresp, &sresp_len, &offer,
                                                  sl->game_ice_ufrag, sl->game_ice_pwd,
                                                  fingerprint, "ghostcontrol-stadiacast",
                                                  rt->lan_ip, port) ||
               !gcs_rpc_encode_response(inner_out, sizeof inner_out, &inner_len, inner.ticket,
                                        1, 0, NULL, sresp, sresp_len)) {
        gcs_sc_log("stadiacast slot %d: cannot build the game-session answer", slot);
        (void)rpc_reply(slot, ticket, 0, GCS_SC_RPC_CODE_INVALID_ARGUMENT,
                        "local receiver cannot answer", NULL, 0);
        return;
    } else {
        /* A new game session: its input builds on nothing, and its game has
         * not got the focus yet. */
        memset(&s_game_rep[slot], 0, sizeof s_game_rep[slot]);
        s_game_seq[slot] = 0;
        sl->game_focus = 0;
        sl->game_rtp = 1;               /* the controller's default; mirrored once it talks */
        sl->game_state = GCS_SC_GAME_ANSWERED;
        gcs_sc_rumble_reset_slot(slot); /* the new session's series start at 1 */
        apply_merged(slot);
        gcs_sc_log("stadiacast slot %d: game session offer (key '%s', raw_dtls %d) answered: %s:%u",
                   slot, key, offer.raw_dtls, rt->lan_ip, (unsigned)port);
    }
    /* DisplayToController{1: ProxyResponse{1: data}} */
    gcs_pbw_init(&w, d2c, sizeof d2c);
    if (!gcs_pbw_sub_begin(&w, GCS_SC_D2C_PROXY_RESPONSE, &sub) ||
        !gcs_pbw_bytes(&w, 1, inner_out, inner_len) ||
        !gcs_pbw_sub_end(&w, &sub) || !w.ok) {
        gcs_sc_log("stadiacast slot %d: cannot encode ProxyResponse", slot);
        return;
    }
    reply_ok(slot, ticket, d2c, w.len);
}

/* Every request is answered with the request's own ticket. Field 2 is what
 * the DISPLAY sends, so a controller never expects it; it and every unknown
 * field fall through to UNIMPLEMENTED. */
static void rpc_handle_request(int slot, const GcsRpcIn *rpc, uint64_t now_ms)
{
    uint32_t field = 0;
    const uint8_t *sub = NULL;
    size_t sub_len = 0;
    const uint8_t *ct = NULL;
    size_t ct_len = 0;
    uint8_t inner[64];
    size_t inner_len = 0;
    GcsScSlot *sl;
    if (!first_submessage(rpc->payload, rpc->has_payload ? rpc->payload_len : 0,
                          &field, &sub, &sub_len)) {
        gcs_sc_log("stadiacast slot %d: unreadable DisplayToController request", slot);
        reply_unimplemented(slot, rpc->ticket);
        return;
    }
    switch (field) {
    case GCS_SC_C2D_PROXY_REQUEST:
        handle_proxy_request(slot, rpc->ticket, sub, sub_len);
        break;
    case GCS_SC_C2D_KEEPALIVE:
        reply_ok(slot, rpc->ticket, NULL, 0);
        break;
    case GCS_SC_C2D_GET_CURRENT_TIME:
        /* Echo controller_time_us bit-identically: the controller check-fails
         * otherwise. Without it, answer an empty OK rather than invent one. */
        if (!raw_varint_field(sub, sub_len, 1, &ct, &ct_len) ||
            !build_current_time(now_ms, ct, ct_len, inner, sizeof inner, &inner_len))
            reply_ok(slot, rpc->ticket, NULL, 0);
        else
            reply_ok(slot, rpc->ticket, inner, inner_len);
        break;
    case GCS_SC_C2D_DISCONNECT:
        reply_ok(slot, rpc->ticket, NULL, 0);
        sl = &gcs_sc_rt()->slots[slot];
        sl->want_remove = 1;
        gcs_sc_log("stadiacast slot %d: display asked to disconnect", slot);
        break;
    default:
        reply_unimplemented(slot, rpc->ticket);
        break;
    }
}

int gcs_sc_rpc_on_app(int slot, const uint8_t *payload, size_t len, uint64_t now_ms)
{
    GcsScRuntime *rt;
    GcsScSlot *sl;
    GcsRpcIn rpc;
    GcsInputReport rep;
    const uint8_t *body = NULL;
    size_t body_len = 0;
    uint16_t id = 0;
    unsigned bit;
    if (slot < 0 || slot >= GCS_SC_MAX_SLOTS) return 0;
    rt = gcs_sc_rt();
    if (!rt) return 0;
    sl = &rt->slots[slot];
    if (!gcs_wire_parse(payload, len, &id, &body, &body_len)) {
        gcs_sc_log("stadiacast slot %d: malformed record", slot);
        return 0;
    }
    if (id == GCS_WIRE_ID_RTP) {
        sl->last_rx_ms = now_ms;
        rtp_input(slot, body, body_len, now_ms);
        return 1;
    }
    if (id != GCS_WIRE_ID_RPC_CTRL) {
        bit = (id == GCS_WIRE_ID_RPC_DISP) ? 1u : (id == GCS_WIRE_ID_RTP) ? 2u :
              (id == GCS_WIRE_ID_RPC_GAME) ? 4u : 0u;
        if (bit == 0) return 0;
        if (!(s_stray_mask & bit)) {
            s_stray_mask |= bit;
            gcs_sc_log("stadiacast slot %d: ignoring wire id 0x%04x on the display link",
                       slot, (unsigned)id);
        }
        return 0;
    }
    if (!gcs_rpc_parse(body, body_len, &rpc)) {
        gcs_sc_log("stadiacast slot %d: malformed RpcMessage", slot);
        return 0;
    }
    sl->last_rx_ms = now_ms;
    if (rpc.is_response) {
        rpc_handle_response(slot, &rpc, now_ms);
        return 1;
    }
    if (rpc.is_notification) {
        /* ControllerToDisplay.message3 carries the input report. */
        if (gcs_input_parse(rpc.payload, rpc.payload_len, &rep) == 1 && rep.present) {
            GcsInputReport before = s_rtp_rep[slot];
            s_rtp_rep[slot] = rep;          /* a full report, not a change */
            display_report(slot, &before, now_ms);  /* pad.c owns the mapping */
            sl->pps_count++;
            note_input(sl);
        }
        return 1;
    }
    rpc_handle_request(slot, &rpc, now_ms);
    return 1;
}

/* DisplayToController{2:{2:display_supports_send_log_report=true}}, framed as
 * RpcMessage.request{ticket, payload}. */
static int rpc_send_state_req(int slot)
{
    uint8_t disp[32];
    GcsPbWriter w;
    GcsPbSub sub;
    gcs_pbw_init(&w, disp, sizeof disp);
    if (!gcs_pbw_sub_begin(&w, GCS_SC_D2C_GET_CONTROLLER_STATE, &sub)) return 0;
    if (!gcs_pbw_bool(&w, 2, 1) || !gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    return rpc_send_request(slot, disp, w.len, &s_ticket[slot]);
}

void gcs_sc_rpc_tick(uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    int i;
    if (!rt) return;
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        GcsScSlot *sl = &rt->slots[i];

        /* READY: start the game session (the only path to rumble and to the
         * game link's input rate), then give the game the focus. */
        if ((sl->state == GCS_SC_RPC_READY || sl->state == GCS_SC_STREAMING) &&
            sl->controller_state_ok && rt->cfg.rumble_enabled) {
            if (sl->game_state == GCS_SC_GAME_NONE && sl->start_ticket == 0 &&
                sl->game_starts < GCS_SC_START_GAME_MAX &&
                now_ms >= sl->ready_ms + GCS_SC_START_GAME_DELAY_MS &&
                now_ms >= sl->game_next_start_ms) {
                if (!send_start_game(i)) {
                    gcs_sc_log("stadiacast slot %d: cannot send StartGame", i);
                    sl->game_next_start_ms = now_ms + GCS_SC_START_GAME_RETRY_MS;
                }
            }
            if (sl->focus_ticket != 0 && !sl->game_focus &&
                now_ms >= sl->focus_ms + GCS_SC_FOCUS_ANSWER_MS) {
                if (sl->focus_tries < GCS_SC_FOCUS_TRIES) {
                    (void)send_focus_game(i, now_ms);
                } else {
                    gcs_sc_log("stadiacast slot %d: focus_game unanswered %u times, giving up",
                               i, sl->focus_tries);
                    sl->focus_ticket = 0;
                }
            }
        }

        /* Handshake done but no controller state yet: poll, paced. */
        if (sl->state != GCS_SC_DTLS_UP || sl->controller_state_ok) continue;
        if (now_ms < sl->dtls_up_ms + GCS_SC_RPC_FIRST_MS) continue;
        if (sl->last_state_req_ms != 0 &&
            (now_ms < sl->last_state_req_ms ||
             now_ms - sl->last_state_req_ms < GCS_SC_STATE_REQ_MS)) continue;
        if (!rpc_send_state_req(i)) {
            gcs_sc_log("stadiacast slot %d: cannot send controller state request", i);
            continue;
        }
        sl->last_state_req_ms = now_ms;
    }
}

void gcs_sc_rpc_reset_slot(int slot)
{
    GcsScRuntime *rt = gcs_sc_rt();
    if (!rt || slot < 0 || slot >= GCS_SC_MAX_SLOTS) return;
    rt->slots[slot].controller_state_ok = 0;
    rt->slots[slot].last_state_req_ms = 0;
    memset(&s_rtp_rep[slot], 0, sizeof s_rtp_rep[slot]);
    memset(&s_game_rep[slot], 0, sizeof s_game_rep[slot]);
    s_game_seq[slot] = 0;
    s_ticket[slot] = 0;
    s_next_ticket[slot] = 0;
}

void gcs_sc_rpc_game_ended(int slot, uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsScSlot *sl;
    if (!rt || slot < 0 || slot >= GCS_SC_MAX_SLOTS) return;
    sl = &rt->slots[slot];
    sl->game_focus = 0;
    sl->focus_ticket = 0;
    sl->game_offer.present = 0;
    memset(&s_game_rep[slot], 0, sizeof s_game_rep[slot]);
    s_game_seq[slot] = 0;
    if (sl->game_state == GCS_SC_GAME_ANSWERED || sl->game_state == GCS_SC_GAME_UP) {
        sl->game_state = GCS_SC_GAME_NONE;
        sl->game_next_start_ms = now_ms + GCS_SC_START_GAME_RETRY_MS;
    }
    /* Nothing is held from the game session: the display link's last report
     * stands until it reports again. */
    if (sl->state >= GCS_SC_RPC_READY && sl->state < GCS_SC_CLOSING) apply_merged(slot);
}

/* Game-link application data: input (and acks of our rumble) on 0x66, and the
 * game session's own RPCs (0xFFFA, or 0x74), answered with an empty OK on the
 * id they came on (game_session.py --game-rpc-reply). */
int gcs_sc_rpc_on_game_app(int slot, const uint8_t *payload, size_t len, uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    GcsRpcIn rpc;
    const uint8_t *body = NULL;
    size_t body_len = 0;
    uint16_t id = 0;
    uint8_t out[64], frame[96];
    size_t out_len = 0, fn;
    if (!rt || slot < 0 || slot >= GCS_SC_MAX_SLOTS) return 0;
    if (!gcs_wire_parse(payload, len, &id, &body, &body_len)) return 0;
    rt->slots[slot].last_rx_ms = now_ms;
    if (id == GCS_WIRE_ID_RTP) {
        game_input(slot, body, body_len, now_ms);
        return 1;
    }
    if (!gcs_rpc_parse(body, body_len, &rpc)) return 0;
    if (rpc.is_response || rpc.is_notification) return 1;
    if (!gcs_rpc_encode_response(out, sizeof out, &out_len, rpc.ticket, 1, 0, NULL, NULL, 0))
        return 0;
    fn = gcs_wire_pack(id, out, out_len, frame, sizeof frame);
    return fn ? gcs_sc_link_send_game(slot, frame, fn) : 0;
}

int gcs_sc_rpc_send_display(int slot, uint32_t field, const uint8_t *body, size_t body_len)
{
    uint8_t disp[GCS_SC_APP_BUF_MAX];
    uint8_t rpc[GCS_SC_APP_BUF_MAX];
    GcsPbWriter w;
    GcsPbSub sub;
    size_t disp_len;
    if (slot < 0 || slot >= GCS_SC_MAX_SLOTS) return 0;
    if (field == 0 || field > 0x1FFFFFFFu) return 0;
    if (body_len > 0 && !body) return 0;
    if (body_len > sizeof disp) return 0;

    /* DisplayToController{field: body}; an empty body is an empty submessage. */
    gcs_pbw_init(&w, disp, sizeof disp);
    if (!gcs_pbw_sub_begin(&w, field, &sub)) return 0;
    if (!pbw_raw(&w, body, body_len)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    disp_len = w.len;

    /* RpcMessage.notification{ticket: 0, payload: DisplayToController} */
    gcs_pbw_init(&w, rpc, sizeof rpc);
    if (!gcs_pbw_sub_begin(&w, 3, &sub)) return 0;
    if (!gcs_pbw_uint(&w, 1, 0)) return 0;
    if (!gcs_pbw_bytes(&w, 2, disp, disp_len)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    return rpc_wrap_send(slot, rpc, w.len);
}
