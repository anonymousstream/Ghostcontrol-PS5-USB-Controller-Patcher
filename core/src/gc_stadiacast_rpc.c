/* SPDX-License-Identifier: GPL-3.0-or-later */
/* StadiaCast RPC layer for the display link: WireHeader2 framing, the
 * RpcMessage envelope, the controller-state poll and the generic display
 * notification helper. link.c hands us raw DTLS application records WITH the
 * 8-byte WireHeader2 still attached, so every entry point parses it here.
 * No allocation, no I/O: replies go out through gcs_sc_link_send_display. */
#include "gc_stadiacast_internal.h"
#include <string.h>
#define GCS_SC_RPC_CODE_UNIMPLEMENTED   12
#define GCS_SC_D2C_GET_CONTROLLER_STATE 2u
#define GCS_SC_D2C_DISCONNECT           8u
#define GCS_SC_D2C_KEEPALIVE            14u
#define GCS_SC_D2C_GET_CURRENT_TIME     18u
#define GCS_SC_D2C_CURRENT_TIME         21u

static uint32_t s_ticket[GCS_SC_MAX_SLOTS];  /* per-slot request ticket, 0 = unused */
static unsigned s_stray_mask;                /* log-once bits for other link ids */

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
    case GCS_SC_D2C_KEEPALIVE:
        reply_ok(slot, rpc->ticket, NULL, 0);
        break;
    case GCS_SC_D2C_GET_CURRENT_TIME:
        /* Echo controller_time_us bit-identically: the controller check-fails
         * otherwise. Without it, answer an empty OK rather than invent one. */
        if (!raw_varint_field(sub, sub_len, 1, &ct, &ct_len) ||
            !build_current_time(now_ms, ct, ct_len, inner, sizeof inner, &inner_len))
            reply_ok(slot, rpc->ticket, NULL, 0);
        else
            reply_ok(slot, rpc->ticket, inner, inner_len);
        break;
    case GCS_SC_D2C_DISCONNECT:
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
    if (rpc.is_notification) {
        /* ControllerToDisplay.message3 carries the input report. */
        if (gcs_input_parse(rpc.payload, rpc.payload_len, &rep) == 1 && rep.present) {
            gcs_sc_input_apply(sl, &rep);   /* pad.c owns the mapping */
            sl->pps_count++;
            if (sl->state == GCS_SC_RPC_READY) sl->state = GCS_SC_STREAMING;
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
    uint8_t body[64];
    GcsPbWriter w;
    GcsPbSub sub;
    size_t disp_len;
    uint32_t ticket = s_ticket[slot] + 1u;
    if (ticket == 0) ticket = 1;            /* wrap: never ticket 0 */
    gcs_pbw_init(&w, disp, sizeof disp);
    if (!gcs_pbw_sub_begin(&w, GCS_SC_D2C_GET_CONTROLLER_STATE, &sub)) return 0;
    if (!gcs_pbw_bool(&w, 2, 1) || !gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    disp_len = w.len;
    gcs_pbw_init(&w, body, sizeof body);
    if (!gcs_pbw_sub_begin(&w, 1, &sub)) return 0;
    if (!gcs_pbw_uint(&w, 1, (uint64_t)ticket)) return 0;
    if (!gcs_pbw_bytes(&w, 2, disp, disp_len)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub) || !w.ok) return 0;
    if (!rpc_wrap_send(slot, body, w.len)) return 0;
    s_ticket[slot] = ticket;
    return 1;
}

void gcs_sc_rpc_tick(uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    int i;
    if (!rt) return;
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        GcsScSlot *sl = &rt->slots[i];

        /* Handshake done but no controller state yet: poll, paced. */
        if (sl->state != GCS_SC_DTLS_UP || sl->controller_state_ok) continue;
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
    s_ticket[slot] = 0;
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
