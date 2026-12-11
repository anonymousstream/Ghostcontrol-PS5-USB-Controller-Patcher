/* SPDX-License-Identifier: GPL-3.0-or-later */
/* StadiaCast display-link wire/protobuf/RPC helpers. Field numbers per the
 * reference schemas: rpc_message, controller_message, discovery_api, input. */
#include "gc_stadiacast_proto.h"
#include <string.h>

/* WireHeader2: version nibble=0 | id LE16 | total LE24 | 0 */
size_t gcs_wire_pack(uint16_t id, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t cap)
{
    size_t total = GCS_WIRE_HEADER_LEN + payload_len;
    if (!out || (payload_len && !payload) || payload_len > 0xFFFFFFu - GCS_WIRE_HEADER_LEN || cap < total) return 0;
    out[0] = 0; out[1] = 0; out[2] = (uint8_t)id; out[3] = (uint8_t)(id >> 8);
    out[4] = (uint8_t)total; out[5] = (uint8_t)(total >> 8); out[6] = (uint8_t)(total >> 16); out[7] = 0;
    if (payload_len) memcpy(out + GCS_WIRE_HEADER_LEN, payload, payload_len);
    return total;
}
int gcs_wire_parse(const uint8_t *rec, size_t rec_len, uint16_t *id, const uint8_t **payload, size_t *payload_len)
{
    size_t total;
    if (!rec || rec_len < GCS_WIRE_HEADER_LEN || (rec[0] & 0xF0u) != 0) return 0;
    total = (size_t)rec[4] | ((size_t)rec[5] << 8) | ((size_t)rec[6] << 16);
    if (total != rec_len || total < GCS_WIRE_HEADER_LEN) return 0;
    if (id) *id = (uint16_t)(rec[2] | (rec[3] << 8));
    if (payload) *payload = rec + GCS_WIRE_HEADER_LEN;
    if (payload_len) *payload_len = total - GCS_WIRE_HEADER_LEN;
    return 1;
}
int gcs_wire_id_valid(uint16_t id) { return (id >= 1u && id <= 0xFFu) || id == 0xFFFEu || id == 0xFFFFu; }

/* protobuf writer */
static int gcs_put(GcsPbWriter *w, uint8_t b)
{ if (!w->ok || w->len >= w->cap) { w->ok = 0; return 0; } w->buf[w->len++] = b; return 1; }
void gcs_pbw_init(GcsPbWriter *w, uint8_t *buf, size_t cap)
{ w->buf = buf; w->cap = buf ? cap : 0; w->len = 0; w->ok = (buf != NULL) && (cap != 0); }
int gcs_pbw_varint(GcsPbWriter *w, uint64_t v)
{
    if (!w->ok) return 0;
    while (v >= 0x80u) { if (!gcs_put(w, (uint8_t)((v & 0x7Fu) | 0x80u))) return 0; v >>= 7; }
    gcs_put(w, (uint8_t)v); return w->ok;
}
int gcs_pbw_svarint(GcsPbWriter *w, int32_t v) { return gcs_pbw_varint(w, ((uint32_t)v << 1) ^ (uint32_t)-(int32_t)(v < 0)); }
int gcs_pbw_tag(GcsPbWriter *w, uint32_t field, uint32_t wire)
{ if (!w->ok || field == 0 || field > 0x1FFFFFFFu) return 0; return gcs_pbw_varint(w, ((uint64_t)field << 3) | (wire & 7u)); }
int gcs_pbw_bytes(GcsPbWriter *w, uint32_t field, const void *data, size_t n)
{
    if (!w->ok || (n && !data)) { w->ok = 0; return 0; }
    if (n == 0) return 1;
    if (!gcs_pbw_tag(w, field, 2) || !gcs_pbw_varint(w, (uint64_t)n)) return 0;
    if (w->cap - w->len < n) { w->ok = 0; return 0; }
    memcpy(w->buf + w->len, data, n); w->len += n; return 1;
}
int gcs_pbw_string(GcsPbWriter *w, uint32_t field, const char *s)
{ if (!s) { w->ok = 0; return 0; } return gcs_pbw_bytes(w, field, s, strlen(s)); }
int gcs_pbw_uint(GcsPbWriter *w, uint32_t field, uint64_t v) { return gcs_pbw_tag(w, field, 0) && gcs_pbw_varint(w, v); }
int gcs_pbw_sint(GcsPbWriter *w, uint32_t field, int32_t v) { return gcs_pbw_tag(w, field, 0) && gcs_pbw_svarint(w, v); }
int gcs_pbw_bool(GcsPbWriter *w, uint32_t field, int v) { return gcs_pbw_uint(w, field, v ? 1u : 0u); }
int gcs_pbw_sub_begin(GcsPbWriter *w, uint32_t field, GcsPbSub *sub)
{
    if (!w->ok || !sub || !gcs_pbw_tag(w, field, 2)) return 0;
    sub->pos = w->len;
    if (!gcs_put(w, 0x80u) || !gcs_put(w, 0x80u) || !gcs_put(w, 0x80u) || !gcs_put(w, 0x80u) || !gcs_put(w, 0x00u)) return 0;
    return 1;
}
int gcs_pbw_sub_end(GcsPbWriter *w, const GcsPbSub *sub)
{
    size_t n, i;
    if (!w->ok || !sub || sub->pos > w->len || w->len - sub->pos < 5) { w->ok = 0; return 0; }
    n = w->len - sub->pos - 5;
    if (n >= ((size_t)1 << 28)) { w->ok = 0; return 0; }
    for (i = 0; i < 5; i++) w->buf[sub->pos + i] = (uint8_t)(((n >> (7 * i)) & 0x7Fu) | 0x80u);
    w->buf[sub->pos + 4] = (uint8_t)((n >> 28) & 0x7Fu); return 1;
}

/* protobuf reader */
void gcs_pbr_init(GcsPbReader *r, const uint8_t *data, size_t len)
{ r->p = data; r->end = data ? data + len : NULL; r->ok = (data != NULL); }
int gcs_pbr_varint(GcsPbReader *r, uint64_t *v)
{
    uint64_t acc = 0; unsigned shift = 0;
    if (!r->ok) return 0;
    while (shift < 64) {
        uint8_t b; if (r->p >= r->end) { r->ok = 0; return 0; }
        b = *r->p++; acc |= (uint64_t)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) { if (v) *v = acc; return 1; }
        shift += 7;
    }
    r->ok = 0; return 0;
}
int gcs_pbr_tag(GcsPbReader *r, uint32_t *field, uint32_t *wire)
{
    uint64_t key;
    if (!gcs_pbr_varint(r, &key)) return 0;
    if ((key >> 3) == 0 || (key >> 3) > 0x1FFFFFFFu) { r->ok = 0; return 0; }
    if (field) *field = (uint32_t)(key >> 3);
    if (wire) *wire = (uint32_t)(key & 7u);
    return 1;
}
int gcs_pbr_svarint(GcsPbReader *r, int32_t *v)
{
    uint64_t u = 0; uint32_t t;
    if (!gcs_pbr_varint(r, &u)) return 0;
    t = (uint32_t)u; if (v) *v = (int32_t)((t >> 1) ^ (0u - (t & 1u))); return 1;
}
int gcs_pbr_bytes(GcsPbReader *r, const uint8_t **data, size_t *n)
{
    uint64_t v;
    if (!gcs_pbr_varint(r, &v)) return 0;
    if (v > (uint64_t)(size_t)(r->end - r->p)) { r->ok = 0; return 0; }
    if (data) *data = r->p;
    if (n) *n = (size_t)v;
    r->p += (size_t)v; return 1;
}
int gcs_pbr_skip(GcsPbReader *r, uint32_t wire)
{
    uint64_t v; const uint8_t *d; size_t n;
    if (!r->ok) return 0;
    if (wire == 0) return gcs_pbr_varint(r, &v);
    if (wire == 1) { if ((size_t)(r->end - r->p) < 8) { r->ok = 0; return 0; } r->p += 8; return 1; }
    if (wire == 2) return gcs_pbr_bytes(r, &d, &n);
    if (wire == 5) { if ((size_t)(r->end - r->p) < 4) { r->ok = 0; return 0; } r->p += 4; return 1; }
    r->ok = 0; return 0;
}

/* RpcMessage oneof request=1/response=2/notification=3 */
int gcs_rpc_parse(const uint8_t *data, size_t len, GcsRpcIn *out)
{
    GcsPbReader r; int seen = 0;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t field, wire; uint64_t t;
        if (!gcs_pbr_tag(&r, &field, &wire)) return 0;
        if (field != 1 && field != 2 && field != 3) { if (!gcs_pbr_skip(&r, wire)) return 0; continue; }
        {   GcsPbReader in; const uint8_t *d = NULL; size_t n = 0;
            if (wire != 2 || seen) return 0;
            if (!gcs_pbr_bytes(&r, &d, &n)) return 0;
            seen = 1; out->is_notification = (field == 3); out->is_response = (field == 2);
            gcs_pbr_init(&in, d, n);
            while (in.ok && in.p < in.end) {
                uint32_t f, w;
                if (!gcs_pbr_tag(&in, &f, &w)) return 0;
                if (f == 1 && w == 0) { if (!gcs_pbr_varint(&in, &t)) return 0; out->ticket = (uint32_t)t; }
                else if (out->is_response && f == 2 && w == 0) { if (!gcs_pbr_varint(&in, &t)) return 0; out->code = (uint32_t)t; }
                else if ((out->is_response ? f == 4 : f == 2) && w == 2) {
                    if (!gcs_pbr_bytes(&in, &d, &n)) return 0;
                    out->has_payload = 1; out->payload = d; out->payload_len = n;
                } else if (!gcs_pbr_skip(&in, w)) return 0;
            }
            if (!in.ok) return 0;
        }
    }
    return r.ok;
}
int gcs_rpc_encode_response(uint8_t *out, size_t cap, size_t *out_len, uint32_t ticket,
                            int code_ok, int code_abs, const char *error_message,
                            const uint8_t *payload, size_t payload_len)
{
    GcsPbWriter w; GcsPbSub sub;
    gcs_pbw_init(&w, out, cap);
    if (!gcs_pbw_sub_begin(&w, 2, &sub) || !gcs_pbw_uint(&w, 1, ticket)) return 0;
    if (!code_ok) {
        if (!gcs_pbw_uint(&w, 2, (uint64_t)(uint32_t)code_abs)) return 0;
        if (error_message && error_message[0] && !gcs_pbw_string(&w, 3, error_message)) return 0;
    }
    if (payload_len && !gcs_pbw_bytes(&w, 4, payload, payload_len)) return 0;
    if (!gcs_pbw_sub_end(&w, &sub)) return 0;
    if (out_len) *out_len = w.len;
    return 1;
}

/* ControllerToDisplay.message3 (oneof field 3) input report */
int gcs_input_parse(const uint8_t *ctd, size_t len, GcsInputReport *out)
{
    GcsPbReader r;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    gcs_pbr_init(&r, ctd, len);
    while (r.ok && r.p < r.end) {
        uint32_t field, wire; const uint8_t *d = NULL; size_t n = 0; GcsPbReader m;
        if (!gcs_pbr_tag(&r, &field, &wire)) return 0;
        if (field != 3 || wire != 2) { if (!gcs_pbr_skip(&r, wire)) return 0; continue; }
        if (!gcs_pbr_bytes(&r, &d, &n)) return 0;
        gcs_pbr_init(&m, d, n);
        while (m.ok && m.p < m.end) {
            uint32_t f, w;
            if (!gcs_pbr_tag(&m, &f, &w)) return 0;
            if (w == 0 && f >= 2 && f <= 5) {
                int32_t sv = 0; int32_t *dst = (f == 2) ? &out->lx : (f == 3) ? &out->ly : (f == 4) ? &out->rx : &out->ry;
                if (!gcs_pbr_svarint(&m, &sv)) return 0;
                *dst = sv;
            } else if (w == 0 && (f == 1 || f == 6 || f == 7)) {
                uint64_t uv = 0;
                if (!gcs_pbr_varint(&m, &uv)) return 0;
                if (f == 1) out->buttons = (uint32_t)uv; else if (f == 6) out->l2 = (uint32_t)uv; else out->r2 = (uint32_t)uv;
            } else if (!gcs_pbr_skip(&m, w)) return 0;
        }
        if (!m.ok) return 0;
        out->present = 1; return 1;
    }
    return 0;
}

/* InputProtocolMessage{7:series{2 seq,3 ts,4:slim{10:fb{1:vib}}}} */
int gcs_vib_encode(uint8_t *out, size_t cap, size_t *out_len, uint32_t gamepad_id,
                   uint32_t left, uint32_t right, uint64_t seq, uint64_t base_ts_us, int emit_zero_fields)
{
    GcsPbWriter w; GcsPbSub ip, series, fb, vib;
    if (left > 0xFFFFu) left = 0xFFFFu;
    if (right > 0xFFFFu) right = 0xFFFFu;
    gcs_pbw_init(&w, out, cap);
    if (!gcs_pbw_sub_begin(&w, 7, &ip)) return 0;
    if (!gcs_pbw_uint(&w, 2, seq) || !gcs_pbw_uint(&w, 3, base_ts_us)) return 0;
    if (!gcs_pbw_sub_begin(&w, 4, &series)) return 0;
    if (!gcs_pbw_sub_begin(&w, 10, &fb) || !gcs_pbw_sub_begin(&w, 1, &vib)) return 0;
    if (!gcs_pbw_uint(&w, 1, gamepad_id)) return 0;
    if ((emit_zero_fields || left != 0) && !gcs_pbw_uint(&w, 2, left)) return 0;
    if ((emit_zero_fields || right != 0) && !gcs_pbw_uint(&w, 3, right)) return 0;
    if (!gcs_pbw_sub_end(&w, &vib) || !gcs_pbw_sub_end(&w, &fb) || !gcs_pbw_sub_end(&w, &series) || !gcs_pbw_sub_end(&w, &ip)) return 0;
    if (out_len) *out_len = w.len;
    return 1;
}

/* discovery_api */
static void gcs_copy_str(char *dst, size_t cap, const uint8_t *src, size_t n)
{
    size_t i; if (cap == 0) return; if (n > cap - 1) n = cap - 1;
    for (i = 0; i < n; i++) dst[i] = (char)src[i];
    dst[n] = '\0';
}
int gcs_disc_encode_fw_check(uint8_t *out, size_t cap, size_t *out_len)
{ GcsPbWriter w; gcs_pbw_init(&w, out, cap); gcs_pbw_bool(&w, 1, 0); if (w.ok && out_len) *out_len = w.len; return w.ok; }
int gcs_disc_parse_register(const uint8_t *data, size_t len, GcsRegisterRequest *out)
{
    GcsPbReader r;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t field, wire; const uint8_t *d = NULL; size_t n = 0;
        if (!gcs_pbr_tag(&r, &field, &wire)) return 0;
        if ((field == 1 || field == 3) && wire == 2) {
            if (!gcs_pbr_bytes(&r, &d, &n)) return 0;
            if (field == 1) gcs_copy_str(out->device_id, sizeof(out->device_id), d, n);
            else gcs_copy_str(out->cloud_device_id, sizeof(out->cloud_device_id), d, n);
        } else if (field == 4 && wire == 2) {
            size_t i; uint32_t acc = 0;
            if (!gcs_pbr_bytes(&r, &d, &n)) return 0;
            for (i = 0; i < n; i++) { if (d[i] < '0' || d[i] > '9') break; acc = acc * 10u + (uint32_t)(d[i] - '0'); }
            out->attempt_id = acc;
        } else if (field == 5 && wire == 2) {
            GcsPbReader dr;
            if (!gcs_pbr_bytes(&r, &d, &n)) return 0;
            out->has_discovery = 1;
            gcs_pbr_init(&dr, d, n);
            while (dr.ok && dr.p < dr.end) {
                uint32_t f, w;
                if (!gcs_pbr_tag(&dr, &f, &w)) return 0;
                if (f == 4 && w == 2) {
                    const uint8_t *sd = NULL; size_t sn = 0;
                    if (!gcs_pbr_bytes(&dr, &sd, &sn)) return 0;
                    out->has_sdp_bundle = 1; out->sdp_bundle = sd; out->sdp_bundle_len = sn;
                } else if (!gcs_pbr_skip(&dr, w)) return 0;
            }
            if (!dr.ok) return 0;
        } else if (!gcs_pbr_skip(&r, wire)) return 0;
    }
    return r.ok;
}
int gcs_disc_encode_register_response(uint8_t *out, size_t cap, size_t *out_len, const char *registration_id, uint32_t poll_interval_ms,
                                      const char *registration_token, const char *display_id, const char *display_token)
{
    GcsPbWriter w; GcsPbSub disp;
    if (poll_interval_ms == 0) return 0;
    gcs_pbw_init(&w, out, cap);
    if (registration_id && registration_id[0] && !gcs_pbw_string(&w, 1, registration_id)) return 0;
    if (!gcs_pbw_uint(&w, 2, poll_interval_ms)) return 0;
    if (registration_token && registration_token[0] && !gcs_pbw_string(&w, 3, registration_token)) return 0;
    if (display_token && display_token[0]) {
        if (!gcs_pbw_sub_begin(&w, 5, &disp)) return 0;
        if (display_id && display_id[0] && !gcs_pbw_string(&w, 1, display_id)) return 0;
        if (!gcs_pbw_string(&w, 4, display_token) || !gcs_pbw_sub_end(&w, &disp)) return 0;
    }
    if (out_len) *out_len = w.len;
    return 1;
}
int gcs_disc_encode_discover_response(uint8_t *out, size_t cap, size_t *out_len, const char *display_id, const char *display_token)
{
    GcsPbWriter w;
    if (!display_token || !display_token[0]) return 0;
    gcs_pbw_init(&w, out, cap);
    if (display_id && display_id[0] && !gcs_pbw_string(&w, 1, display_id)) return 0;
    if (!gcs_pbw_string(&w, 4, display_token)) return 0;
    if (out_len) *out_len = w.len;
    return 1;
}

/* ---- Input as RTP + InputProtocolMessage ---------------------------- */
int gcs_rtp_parse(const uint8_t *d, size_t len, const uint8_t **payload, size_t *plen)
{
    size_t off, cc;
    if (len < 12u || (d[0] >> 6) != 2u) return 0;
    cc = d[0] & 0x0Fu;
    off = 12u + 4u * cc;
    if (d[0] & 0x10u) {                                 /* header extension */
        size_t xl;
        if (len < off + 4u) return 0;
        xl = 4u * (((size_t)d[off + 2] << 8) | d[off + 3]);
        off += 4u + xl;
    }
    if (off > len) return 0;
    if (d[0] & 0x20u) {                                 /* padding */
        size_t pad = d[len - 1];
        if (pad == 0 || off + pad > len) return 0;
        len -= pad;
    }
    *payload = d + off; *plen = len - off;
    return 1;
}
int gcs_rtp_build(uint8_t *out, size_t cap, size_t *out_len, uint8_t pt, uint16_t seq,
                  uint32_t ts, uint32_t ssrc, int marker, const uint8_t *payload, size_t plen)
{
    if (!out || cap < 12u + plen || (plen && !payload)) return 0;
    out[0] = 0x80; out[1] = (uint8_t)((marker ? 0x80u : 0u) | (pt & 0x7Fu));
    out[2] = (uint8_t)(seq >> 8); out[3] = (uint8_t)seq;
    out[4] = (uint8_t)(ts >> 24); out[5] = (uint8_t)(ts >> 16); out[6] = (uint8_t)(ts >> 8); out[7] = (uint8_t)ts;
    out[8] = (uint8_t)(ssrc >> 24); out[9] = (uint8_t)(ssrc >> 16); out[10] = (uint8_t)(ssrc >> 8); out[11] = (uint8_t)ssrc;
    if (plen) memcpy(out + 12, payload, plen);
    if (out_len) *out_len = 12u + plen;
    return 1;
}
/* GamepadMessage_V2: 2 buttons, 3..6 sint32 sticks, 7/8 triggers; omitted = unchanged by this message */
static int gcs_gamepad_v2(const uint8_t *d, size_t n, GcsInputProto *o)
{
    GcsPbReader r; gcs_pbr_init(&r, d, n);
    while (r.ok && r.p < r.end) {
        uint32_t f, w;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (w == 0 && f >= 3 && f <= 6) {
            int32_t sv = 0;
            if (!gcs_pbr_svarint(&r, &sv)) return 0;
            if (f == 3) { o->rep.lx = sv; o->mask |= GCS_IN_LX; } else if (f == 4) { o->rep.ly = sv; o->mask |= GCS_IN_LY; }
            else if (f == 5) { o->rep.rx = sv; o->mask |= GCS_IN_RX; } else { o->rep.ry = sv; o->mask |= GCS_IN_RY; }
        } else if (w == 0 && (f == 2 || f == 7 || f == 8)) {
            uint64_t uv = 0;
            if (!gcs_pbr_varint(&r, &uv)) return 0;
            if (f == 2) { o->rep.buttons = (uint32_t)uv; o->mask |= GCS_IN_BUTTONS; }
            else if (f == 7) { o->rep.l2 = (uint32_t)uv; o->mask |= GCS_IN_L2; }
            else { o->rep.r2 = (uint32_t)uv; o->mask |= GCS_IN_R2; }
        } else if (!gcs_pbr_skip(&r, w)) return 0;
    }
    return r.ok;
}
int gcs_input_proto_parse(const uint8_t *data, size_t len, GcsInputProto *out)
{
    GcsPbReader r;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t f, w; const uint8_t *d = NULL; size_t n = 0;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (f == 5 && w == 2) { out->compressed = 1; if (!gcs_pbr_skip(&r, w)) return 0; continue; }
        if (f != 7 || w != 2) { if (!gcs_pbr_skip(&r, w)) return 0; continue; }
        if (!gcs_pbr_bytes(&r, &d, &n)) return 0;
        {   GcsPbReader s; gcs_pbr_init(&s, d, n);
            while (s.ok && s.p < s.end) {
                uint32_t sf, sw;
                if (!gcs_pbr_tag(&s, &sf, &sw)) return 0;
                if (sf == 2 && sw == 0) {
                    if (!gcs_pbr_varint(&s, &out->sequence_number)) return 0;
                    out->has_series = 1;
                } else if (sf == 4 && sw == 2) {       /* InputMessageSlim */
                    const uint8_t *md = NULL; size_t mn = 0; GcsPbReader m;
                    if (!gcs_pbr_bytes(&s, &md, &mn)) return 0;
                    gcs_pbr_init(&m, md, mn);
                    while (m.ok && m.p < m.end) {
                        uint32_t mf, mw;
                        if (!gcs_pbr_tag(&m, &mf, &mw)) return 0;
                        if (mf == 5 && mw == 2) {
                            const uint8_t *gd = NULL; size_t gn = 0;
                            if (!gcs_pbr_bytes(&m, &gd, &gn) || !gcs_gamepad_v2(gd, gn, out)) return 0;
                        } else if (!gcs_pbr_skip(&m, mw)) return 0;
                    }
                    if (!m.ok) return 0;
                } else if (!gcs_pbr_skip(&s, sw)) return 0;
            }
            if (!s.ok) return 0;
        }
    }
    return r.ok;
}
int gcs_input_ack_encode(uint8_t *out, size_t cap, size_t *out_len, uint64_t seq)
{
    GcsPbWriter w; gcs_pbw_init(&w, out, cap);
    if (!gcs_pbw_uint(&w, 4, seq) || !w.ok) return 0;
    if (out_len) *out_len = w.len;
    return 1;
}
