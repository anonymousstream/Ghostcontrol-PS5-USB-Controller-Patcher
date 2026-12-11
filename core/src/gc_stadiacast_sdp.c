/* SPDX-License-Identifier: GPL-3.0-or-later */
/* WebRTC signaling bundle and GMsg envelope (see gc_stadiacast_sdp.h).
 * Field numbers: webrtc_sdp.proto and discovery_api.proto in stadiacast. */
#include "gc_stadiacast_sdp.h"
#include "gc_stadiacast_proto.h"

#include <string.h>

/* WebRtcSdp.Type */
#define SDP_TYPE_OFFER     1u
#define SDP_TYPE_ANSWER    2u
#define SDP_TYPE_CANDIDATE 3u
/* RtcSdpVideoCodec */
#define VIDEO_CODEC_H264 1u
#define VIDEO_CODEC_VP9  3u
#define NETWORK_TYPE_ETHERNET 1u

static void sdp_copy_str(char *dst, size_t cap, const uint8_t *src, size_t n)
{
    size_t i;
    if (cap == 0u) return;
    if (n > cap - 1u) n = cap - 1u;
    for (i = 0; i < n; i++) dst[i] = (char)src[i];
    dst[n] = '\0';
}

static int sdp_copy_raw(uint8_t *dst, size_t cap, size_t *dst_len,
                        const uint8_t *src, size_t n)
{
    if (n > cap) return 0;          /* a format we cannot echo whole is skipped */
    if (n) memcpy(dst, src, n);
    *dst_len = n;
    return 1;
}

/* RtcSdpVideoFormat.codec (field 1), or 0. */
static uint32_t sdp_video_codec(const uint8_t *d, size_t n)
{
    GcsPbReader r;
    gcs_pbr_init(&r, d, n);
    while (r.ok && r.p < r.end) {
        uint32_t f, w; uint64_t v;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (f == 1 && w == 0) { if (!gcs_pbr_varint(&r, &v)) return 0; return (uint32_t)v; }
        if (!gcs_pbr_skip(&r, w)) return 0;
    }
    return 0;
}

/* RtcSdpOffer: ufrag 3, password 4, video_format 16, audio_format 17,
 * raw_dtls 21, delayed_acks 23, use_rtp_timestamps 25. */
static int sdp_parse_offer(const uint8_t *d, size_t n, GcsSdpOffer *o)
{
    GcsPbReader r;
    int video_preferred = 0;
    gcs_pbr_init(&r, d, n);
    while (r.ok && r.p < r.end) {
        uint32_t f, w; const uint8_t *b; size_t bn; uint64_t v;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (w == 2 && (f == 3 || f == 4 || f == 16 || f == 17)) {
            if (!gcs_pbr_bytes(&r, &b, &bn)) return 0;
            if (f == 3) sdp_copy_str(o->ice_ufrag, sizeof o->ice_ufrag, b, bn);
            else if (f == 4) sdp_copy_str(o->ice_password, sizeof o->ice_password, b, bn);
            else if (f == 16) {
                uint32_t codec = sdp_video_codec(b, bn);
                int preferred = (codec == VIDEO_CODEC_H264 || codec == VIDEO_CODEC_VP9);
                if (o->video_format_len == 0u || (preferred && !video_preferred)) {
                    if (sdp_copy_raw(o->video_format, sizeof o->video_format,
                                     &o->video_format_len, b, bn))
                        video_preferred = preferred;
                }
            } else if (o->audio_format_len == 0u) {
                (void)sdp_copy_raw(o->audio_format, sizeof o->audio_format,
                                   &o->audio_format_len, b, bn);
            }
        } else if (w == 0 && (f == 21 || f == 23 || f == 25)) {
            if (!gcs_pbr_varint(&r, &v)) return 0;
            if (f == 21) o->raw_dtls = v != 0;
            else if (f == 23) o->delayed_acks = v != 0;
            else o->use_rtp_timestamps = v != 0;
        } else if (!gcs_pbr_skip(&r, w)) return 0;
    }
    return r.ok;
}

int gcs_sdp_parse_offer_bundle(const uint8_t *data, size_t len, GcsSdpOffer *out)
{
    GcsPbReader r;
    if (out == NULL || data == NULL) return 0;
    memset(out, 0, sizeof *out);
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t f, w; const uint8_t *b; size_t bn;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (f == 1 && w == 2) {                 /* WebRtcSdp sdp */
            GcsPbReader s; uint64_t type = 0;
            const uint8_t *ob = NULL; size_t on = 0;
            if (!gcs_pbr_bytes(&r, &b, &bn)) return 0;
            gcs_pbr_init(&s, b, bn);
            while (s.ok && s.p < s.end) {
                uint32_t sf, sw;
                if (!gcs_pbr_tag(&s, &sf, &sw)) return 0;
                if (sf == 1 && sw == 0) { if (!gcs_pbr_varint(&s, &type)) return 0; }
                else if (sf == 3 && sw == 2) { if (!gcs_pbr_bytes(&s, &ob, &on)) return 0; }
                else if (!gcs_pbr_skip(&s, sw)) return 0;
            }
            if (!s.ok || type != SDP_TYPE_OFFER || ob == NULL) return 0;
            if (!sdp_parse_offer(ob, on, out)) return 0;
        } else if (f == 2 && w == 2) {          /* ice_candidate: WebRtcSdp */
            GcsPbReader s;
            if (!gcs_pbr_bytes(&r, &b, &bn)) return 0;
            gcs_pbr_init(&s, b, bn);
            while (s.ok && s.p < s.end) {
                uint32_t sf, sw; const uint8_t *cb; size_t cn;
                if (!gcs_pbr_tag(&s, &sf, &sw)) return 0;
                if (sf == 5 && sw == 2) {       /* RtcIceCandidate */
                    GcsPbReader c;
                    char ip[40]; uint64_t port = 0;
                    int have_ip = 0;
                    if (!gcs_pbr_bytes(&s, &cb, &cn)) return 0;
                    ip[0] = '\0';
                    gcs_pbr_init(&c, cb, cn);
                    while (c.ok && c.p < c.end) {
                        uint32_t cf, cw; const uint8_t *vb; size_t vn; uint64_t v;
                        if (!gcs_pbr_tag(&c, &cf, &cw)) return 0;
                        if (cf == 5 && cw == 2) {
                            if (!gcs_pbr_bytes(&c, &vb, &vn)) return 0;
                            sdp_copy_str(ip, sizeof ip, vb, vn);
                            have_ip = 1;
                        } else if (cf == 6 && cw == 0) {
                            if (!gcs_pbr_varint(&c, &v)) return 0;
                            port = v;
                        } else if (!gcs_pbr_skip(&c, cw)) return 0;
                    }
                    if (out->cand_port == 0u && have_ip && ip[0] != '\0' &&
                        strchr(ip, ':') == NULL && port > 0u && port <= 65535u) {
                        memcpy(out->cand_ip, ip, sizeof out->cand_ip);
                        out->cand_port = (uint16_t)port;
                    }
                } else if (!gcs_pbr_skip(&s, sw)) return 0;
            }
        } else if (!gcs_pbr_skip(&r, w)) return 0;
    }
    if (!r.ok || out->ice_ufrag[0] == '\0' || out->ice_password[0] == '\0') return 0;
    out->present = 1;
    return 1;
}

int gcs_disc_parse_discover(const uint8_t *data, size_t len, GcsDiscoverRequest *out)
{
    GcsPbReader r;
    if (out == NULL) return 0;
    memset(out, 0, sizeof *out);
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t f, w; const uint8_t *b; size_t bn;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if ((f == 1 || f == 4) && w == 2) {
            if (!gcs_pbr_bytes(&r, &b, &bn)) return 0;
            if (f == 1) sdp_copy_str(out->device_id, sizeof out->device_id, b, bn);
            else { out->sdp_bundle = b; out->sdp_bundle_len = bn; }
        } else if (!gcs_pbr_skip(&r, w)) return 0;
    }
    return r.ok;
}

/* RtcSdpAnswer fields (no enclosing tag), shared by the display link's bundle
 * and the game session's InitializationResponse. */
static void sdp_write_answer(GcsPbWriter *w, const GcsSdpOffer *offer,
                             const char *ice_ufrag, const char *ice_password,
                             const char *fingerprint, const char *build_number)
{
    gcs_pbw_string(w, 1, ice_ufrag);
    gcs_pbw_string(w, 2, ice_password);
    gcs_pbw_string(w, 3, fingerprint);
    if (offer->video_format_len)
        gcs_pbw_bytes(w, 8, offer->video_format, offer->video_format_len);
    if (offer->audio_format_len)
        gcs_pbw_bytes(w, 9, offer->audio_format, offer->audio_format_len);
    if (offer->raw_dtls) gcs_pbw_bool(w, 10, 1);
    if (offer->delayed_acks) gcs_pbw_bool(w, 11, 1);
    gcs_pbw_bool(w, 12, 1);                     /* disable_game_stats */
    gcs_pbw_bool(w, 13, 1);                     /* disable_frame_tokens */
    if (build_number && build_number[0]) gcs_pbw_string(w, 14, build_number);
    gcs_pbw_uint(w, 15, NETWORK_TYPE_ETHERNET);
    if (offer->use_rtp_timestamps) gcs_pbw_bool(w, 17, 1);
}

/* RtcIceCandidate fields: one host candidate. */
static void sdp_write_candidate(GcsPbWriter *w, const char *cand_ip, uint16_t cand_port)
{
    gcs_pbw_string(w, 1, "0");                  /* sdp_mid; sdp_mline_index 0 omitted */
    gcs_pbw_string(w, 3, "1");                  /* foundation */
    gcs_pbw_uint(w, 4, GCS_SDP_HOST_PRIORITY);
    gcs_pbw_string(w, 5, cand_ip);
    gcs_pbw_uint(w, 6, cand_port);
}

int gcs_sdp_encode_answer_bundle(uint8_t *out, size_t cap, size_t *out_len,
                                 const GcsSdpOffer *offer,
                                 const char *ice_ufrag, const char *ice_password,
                                 const char *fingerprint, const char *build_number,
                                 const char *cand_ip, uint16_t cand_port)
{
    GcsPbWriter w;
    GcsPbSub sdp, ans, cand, ic;
    if (offer == NULL || ice_ufrag == NULL || ice_password == NULL ||
        fingerprint == NULL || cand_ip == NULL || cand_port == 0u)
        return 0;
    gcs_pbw_init(&w, out, cap);

    /* sdp: WebRtcSdp{ type = SDP_ANSWER, sdp_answer (4) } */
    gcs_pbw_sub_begin(&w, 1, &sdp);
    gcs_pbw_uint(&w, 1, SDP_TYPE_ANSWER);
    gcs_pbw_sub_begin(&w, 4, &ans);
    sdp_write_answer(&w, offer, ice_ufrag, ice_password, fingerprint, build_number);
    gcs_pbw_sub_end(&w, &ans);
    gcs_pbw_sub_end(&w, &sdp);

    /* ice_candidate: WebRtcSdp{ type = ICE_CANDIDATE, ice_candidate (5) } */
    gcs_pbw_sub_begin(&w, 2, &cand);
    gcs_pbw_uint(&w, 1, SDP_TYPE_CANDIDATE);
    gcs_pbw_sub_begin(&w, 5, &ic);
    sdp_write_candidate(&w, cand_ip, cand_port);
    gcs_pbw_sub_end(&w, &ic);
    gcs_pbw_sub_end(&w, &cand);

    if (!w.ok) return 0;
    if (out_len) *out_len = w.len;
    return 1;
}

int gcs_sdp_parse_offer(const uint8_t *data, size_t len, GcsSdpOffer *out)
{
    if (out == NULL || data == NULL) return 0;
    memset(out, 0, sizeof *out);
    if (!sdp_parse_offer(data, len, out)) return 0;
    if (out->ice_ufrag[0] == '\0' || out->ice_password[0] == '\0') return 0;
    out->present = 1;
    return 1;
}

int gcs_sdp_encode_game_init_response(uint8_t *out, size_t cap, size_t *out_len,
                                      const GcsSdpOffer *offer,
                                      const char *ice_ufrag, const char *ice_password,
                                      const char *fingerprint, const char *build_number,
                                      const char *cand_ip, uint16_t cand_port)
{
    uint8_t ans[512], cand[128];
    GcsPbWriter w;
    GcsPbSub init;
    size_t ans_len, cand_len;
    if (offer == NULL || ice_ufrag == NULL || ice_password == NULL ||
        fingerprint == NULL || cand_ip == NULL || cand_port == 0u)
        return 0;
    /* The controller's decoder for this message caps the strings (game_session.py
     * GAME_ANSWER_LIMITS / GAME_CANDIDATE_LIMITS): longer ones fail the decode. */
    if (strlen(ice_ufrag) > 7u || strlen(ice_password) > 31u ||
        strlen(fingerprint) > 127u || strlen(cand_ip) > 39u)
        return 0;
    gcs_pbw_init(&w, ans, sizeof ans);
    sdp_write_answer(&w, offer, ice_ufrag, ice_password, fingerprint, build_number);
    if (!w.ok) return 0;
    ans_len = w.len;
    gcs_pbw_init(&w, cand, sizeof cand);
    sdp_write_candidate(&w, cand_ip, cand_port);
    if (!w.ok) return 0;
    cand_len = w.len;

    /* StreamerResponse{ initialization (1): { answer (1), candidate (2) } } */
    gcs_pbw_init(&w, out, cap);
    gcs_pbw_sub_begin(&w, 1, &init);
    gcs_pbw_bytes(&w, 1, ans, ans_len);
    gcs_pbw_bytes(&w, 2, cand, cand_len);
    gcs_pbw_sub_end(&w, &init);
    if (!w.ok) return 0;
    if (out_len) *out_len = w.len;
    return 1;
}

int gcs_gmsg_parse_poll(const uint8_t *data, size_t len, GcsGmsgPoll *out)
{
    GcsPbReader r;
    if (out == NULL) return 0;
    memset(out, 0, sizeof *out);
    gcs_pbr_init(&r, data, len);
    while (r.ok && r.p < r.end) {
        uint32_t f, w; const uint8_t *b; size_t bn; uint64_t v;
        if (!gcs_pbr_tag(&r, &f, &w)) return 0;
        if (f == 1 && w == 2) {
            if (!gcs_pbr_bytes(&r, &b, &bn)) return 0;
            sdp_copy_str(out->subscription, sizeof out->subscription, b, bn);
        } else if (f == 2 && w == 2) {
            GcsPbReader m;
            if (!gcs_pbr_bytes(&r, &b, &bn)) return 0;
            gcs_pbr_init(&m, b, bn);
            while (m.ok && m.p < m.end) {
                uint32_t mf, mw;
                if (!gcs_pbr_tag(&m, &mf, &mw)) return 0;
                if (mf == 1 && mw == 0) {
                    if (!gcs_pbr_varint(&m, &v)) return 0;
                    out->has_last_id = 1;
                    out->last_id = (int64_t)v;
                } else if (!gcs_pbr_skip(&m, mw)) return 0;
            }
            if (!m.ok) return 0;
        } else if (f == 4 && w == 0) {
            if (!gcs_pbr_varint(&r, &v)) return 0;
            out->ack = v != 0;
        } else if (!gcs_pbr_skip(&r, w)) return 0;
    }
    return r.ok;
}

int gcs_gmsg_encode_command(uint8_t *out, size_t cap, size_t *out_len,
                            int64_t id, const uint8_t *payload, size_t payload_len)
{
    GcsPbWriter w;
    GcsPbSub msg, cmd;
    if (payload == NULL || payload_len == 0u) return 0;
    gcs_pbw_init(&w, out, cap);
    gcs_pbw_sub_begin(&w, 1, &msg);                       /* GmsgEnvelope.message */
    gcs_pbw_uint(&w, 1, (uint64_t)id);                    /* GmsgMessage.id */
    gcs_pbw_uint(&w, 2, GCS_GMSG_TYPE_COMMAND);           /* type = 42 */
    gcs_pbw_sub_begin(&w, GCS_GMSG_EXT_CONTROLLER_COMMAND, &cmd);
    gcs_pbw_bytes(&w, 1, payload, payload_len);           /* ControllerCommand.payload */
    gcs_pbw_sub_end(&w, &cmd);
    gcs_pbw_sub_end(&w, &msg);
    if (!w.ok) return 0;
    if (out_len) *out_len = w.len;
    return 1;
}
