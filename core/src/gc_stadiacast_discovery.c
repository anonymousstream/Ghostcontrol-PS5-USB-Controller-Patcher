/* SPDX-License-Identifier: GPL-3.0-or-later */
/* StadiaCast discovery: the display's single identity (display_id /
 * display_token), the controller registration slots and the HTTP route table.
 * A "slot" here is a Stadia controller registration, NOT a console player
 * slot: the display advertises one identity while several controllers may
 * register against it, and each registration gets its own token.
 *
 * Nothing here allocates, opens a socket, prints or links DTLS: claim() only
 * marks a slot REGISTERED, and link.c opens UDP/DTLS when that controller's
 * first datagram arrives. Every entry point runs with the runtime lock held
 * by its caller. */

#include "gc_stadiacast_internal.h"
#include <time.h>

#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

/* Longer paths are never one of ours (the HTTP layer caps paths at 128). */
#define GCS_SC_ROUTE_PATH_MAX 192u
#define GCS_SC_DEFAULT_POLL_MS 1000u

/* "<updatecheck status=\"noupdate\"/>" - 31 bytes, no XML declaration. */
/* Omaha "no update" reply: a full <response> with one <app> per appid of the
 * request (the controller's client does not accept a bare fragment and
 * retries forever). Mirrors stadiacast's receiver._omaha(). */
static int sc_omaha(const uint8_t *req, size_t req_len, char *out, size_t cap,
                    size_t *out_len, int *status)
{
    size_t off = 0, pos = 0, found = 0;
    time_t now = time(NULL);
    long days = (long)(now / 86400) - 13514;   /* days since 2007-01-01 */
    int w = snprintf(out, cap,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<response protocol=\"3.0\" server=\"stadiacast\">"
        "<daystart elapsed_seconds=\"%ld\" elapsed_days=\"%ld\"/>",
        (long)(now % 86400), days);
    if (w < 0 || (size_t)w >= cap) return 0;
    pos = (size_t)w;
    while (found < 8u && req != NULL && off + 6u < req_len) {
        const char *at = NULL;
        size_t i;
        for (i = off; i + 7u < req_len; i++)
            if (memcmp(req + i, "appid=\"", 7) == 0) { at = (const char *)req + i + 7; off = i + 7; break; }
        if (at == NULL) break;
        {
            char id[64];
            size_t n = 0;
            while (off + n < req_len && at[n] != '"' && n + 1u < sizeof id) {
                char ch = at[n];
                int ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') ||
                         (ch >= 'A' && ch <= 'Z') || ch == '{' || ch == '}' || ch == '-' ||
                         ch == '_' || ch == '.';
                id[n++] = ok ? ch : '_';
            }
            id[n] = '\0';
            w = snprintf(out + pos, cap - pos,
                "<app appid=\"%s\" status=\"ok\"><updatecheck status=\"noupdate\"/>"
                "<ping status=\"ok\"/></app>", id);
            if (w < 0 || (size_t)w >= cap - pos) return 0;
            pos += (size_t)w;
            found++;
        }
    }
    if (found == 0u) {
        w = snprintf(out + pos, cap - pos,
            "<app appid=\"{00000000-0000-0000-0000-000000000000}\" status=\"ok\">"
            "<updatecheck status=\"noupdate\"/><ping status=\"ok\"/></app>");
        if (w < 0 || (size_t)w >= cap - pos) return 0;
        pos += (size_t)w;
    }
    w = snprintf(out + pos, cap - pos, "</response>");
    if (w < 0 || (size_t)w >= cap - pos) return 0;
    *out_len = pos + (size_t)w;
    *status = 200;
    return 1;
}

/* s_token_seq makes every generated token unique for the process lifetime;
 * s_token_calls is a salt bumped on every claim. */
static uint32_t s_token_seq;
static uint32_t s_token_calls;
static int sc_streq(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return 0;
    while (*a != '\0' && *a == *b) { a++; b++; }
    return *a == *b;
}

static int sc_starts_with(const char *s, const char *prefix)
{
    if (s == NULL || prefix == NULL) return 0;
    while (*prefix != '\0') { if (*s != *prefix) return 0; s++; prefix++; }
    return 1;
}

static void sc_copy_id(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (dst == NULL || cap == 0) return;
    if (src != NULL) while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}

/* The display is the box itself: lan_ip:443, never empty. */
static void sc_set_display_id(const GcsScRuntime *rt, GcsScSlot *sl)
{
    const char *ip = (rt != NULL && rt->lan_ip[0] != '\0') ? rt->lan_ip : "0.0.0.0";
    snprintf(sl->display_id, sizeof sl->display_id, "%.40s:443", ip);
}

/* Token = "%08x%08x%08x" of (monotonic sequence, slot index, claim salt):
 * 24 hex chars, always non-empty, unique per process, written only once per
 * registration so the controller may re-poll with the same token. */
static void sc_make_token(GcsScSlot *sl, int idx)
{
    s_token_seq++;
    snprintf(sl->display_token, sizeof sl->display_token, "%08x%08x%08x",
             (unsigned)s_token_seq, (unsigned)idx, (unsigned)s_token_calls);
}

/* Eviction is the only way a registered controller is displaced, and it is
 * conservative: a REGISTERED slot becomes evictable only after
 * GCS_SC_REGISTER_IDLE_MS of silence, oldest first. Returns the slot index,
 * or -1 when every slot is still fresh. */
static int sc_evict_oldest(const GcsScRuntime *rt, uint64_t now_ms)
{
    int i, best = -1;
    uint64_t best_ms = 0;

    for (i = 0; i < GCS_SC_MAX_SLOTS; i++) {
        const GcsScSlot *sl = &rt->slots[i];
        if (sl->state != GCS_SC_REGISTERED) continue;
        if (now_ms < sl->registered_ms) continue;
        if (now_ms - sl->registered_ms < GCS_SC_REGISTER_IDLE_MS) continue;
        if (best < 0 || sl->registered_ms < best_ms) { best = i; best_ms = sl->registered_ms; }
    }
    return best;
}

/* Wipe every per-connection field; pad is centred by gcs_sc_input_neutral. */
static void sc_slot_begin(GcsScSlot *sl, int idx, uint64_t now_ms)
{
    *sl = (GcsScSlot){ 0 };       /* disp_link/game_link fixed up below */
    sl->slot = idx;
    sl->state = GCS_SC_REGISTERED;
    sl->registered_ms = now_ms;
    sl->last_rx_ms = now_ms;
    sl->pps_ms = now_ms;
    sl->disp_link = -1;
    sl->game_link = -1;
    gcs_sc_input_neutral(sl);
    gcs_sc_rpc_reset_slot(idx);
    gcs_sc_rumble_reset_slot(idx);
}

/* Begin a registration in the given slot index (free, evicted or re-begun). */
static int sc_claim_at(GcsScRuntime *rt, int idx, const GcsRegisterRequest *req,
                       uint32_t poll_ms, uint64_t now_ms)
{
    GcsScSlot *sl;
    uint32_t interval;
    const char *dev;

    /* poll_ms is only a hint (some clients insist on non-zero); the route
     * always echoes the default and the slot stores nothing from it. */
    interval = (poll_ms == 0u) ? GCS_SC_DEFAULT_POLL_MS : poll_ms;
    s_token_calls++;

    sl = &rt->slots[idx];
    dev = (req != NULL && req->device_id[0] != '\0') ? req->device_id : "";
    sc_slot_begin(sl, idx, now_ms);
    sc_copy_id(sl->device_id, sizeof sl->device_id, dev);
    snprintf(sl->registration_id, sizeof sl->registration_id, "local-%.40s",
             sl->device_id);
    sc_set_display_id(rt, sl);
    sc_make_token(sl, idx);
    gcs_sc_log("stadiacast: slot %d registered device='%s' poll=%ums",
               idx, sl->device_id, (unsigned)interval);
    return idx;
}

int gcs_sc_slot_claim(const GcsRegisterRequest *req, uint32_t poll_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    uint64_t now_ms;
    int i, idx = -1;

    if (rt == NULL) return -1;
    now_ms = gcs_sc_now_ms();

    for (i = 0; i < GCS_SC_MAX_SLOTS; i++)
        if (rt->slots[i].state == GCS_SC_FREE) { idx = i; break; }
    if (idx < 0) idx = sc_evict_oldest(rt, now_ms);
    if (idx < 0) return -1;
    return sc_claim_at(rt, idx, req, poll_ms, now_ms);
}

int gcs_sc_slot_by_token(const char *token)
{
    GcsScRuntime *rt = gcs_sc_rt();
    int i;

    if (rt == NULL || token == NULL || token[0] == '\0') return -1;
    for (i = 0; i < GCS_SC_MAX_SLOTS; i++) {
        const GcsScSlot *sl = &rt->slots[i];
        if (sl->state < GCS_SC_REGISTERED || sl->state >= GCS_SC_CLOSING) continue;
        if (sl->display_token[0] != '\0' && sc_streq(sl->display_token, token))
            return i;
    }
    return -1;
}

int gcs_sc_slot_tick(uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    int i, changed = 0;

    if (rt == NULL) return 0;
    for (i = 0; i < GCS_SC_MAX_SLOTS; i++) {
        GcsScSlot *sl = &rt->slots[i];
        if (sl->state != GCS_SC_REGISTERED) continue;
        if (gcs_sc_link_connected(i)) continue;
        if (now_ms < sl->registered_ms) continue;
        if (now_ms - sl->registered_ms < GCS_SC_REGISTER_IDLE_MS) continue;
        /* Nothing ever linked up: hand the slot to the loop, which owns
         * CLOSING -> FREE once links and the vpad entry are torn down. */
        sl->state = GCS_SC_CLOSING;
        sl->want_remove = 1;
        changed++;
    }
    return changed;
}

/* ---- WebRTC signaling over GMsg ------------------------------------------
 *
 * The controller is the offerer (DiscoverDisplayRequest field 4, or the
 * resumed discovery inside RegisterControllerRequest). Each new offer gets
 * fresh ICE credentials and a new GMsg id; /gmsg answers with the answer
 * bundle until a poll acks that id (protocol.md section 3). */

#define GCS_SC_BUILD_NUMBER "ghostcontrol-stadiacast"
#define GCS_SC_ANSWER_MAX   1024u

static int64_t s_gmsg_seq;

static void sc_take_offer(GcsScSlot *sl, int idx, const uint8_t *bundle, size_t len)
{
    GcsSdpOffer offer;
    if (bundle == NULL || len == 0u) return;
    if (!gcs_sdp_parse_offer_bundle(bundle, len, &offer)) {
        gcs_sc_log("stadiacast: slot %d: unreadable SDP offer bundle (%u bytes)",
                   idx, (unsigned)len);
        return;
    }
    /* The same offer re-sent (the controller retries DiscoverDisplay) keeps
     * our credentials and the pending GMsg, so an answer already in flight
     * stays valid. */
    if (sl->offer.present && sl->ice_ufrag[0] != '\0' &&
        strcmp(sl->offer.ice_ufrag, offer.ice_ufrag) == 0 &&
        strcmp(sl->offer.ice_password, offer.ice_password) == 0)
        return;
    if (!gcs_sc_ice_new_credentials(sl)) {
        gcs_sc_log("stadiacast: slot %d: no random bytes for ICE credentials", idx);
        return;
    }
    sl->offer = offer;
    sl->cand_ip_be = 0u;
    sl->cand_port = 0u;
    if (offer.cand_port != 0u && offer.cand_ip[0] != '\0') {
        struct in_addr ia;
        if (inet_pton(AF_INET, offer.cand_ip, &ia) == 1) {
            sl->cand_ip_be = ia.s_addr;
            sl->cand_port = offer.cand_port;
            gcs_sc_log("stadiacast: slot %d: offer candidate %s:%u", idx, offer.cand_ip,
                       (unsigned)offer.cand_port);
        }
    }
    sl->gmsg_id = ++s_gmsg_seq;
    sl->gmsg_acked = 0;
    gcs_sc_log("stadiacast: slot %d: offer from controller (ufrag=%s raw_dtls=%d); "
               "answer queued as GMsg #%lld", idx, offer.ice_ufrag, offer.raw_dtls,
               (long long)sl->gmsg_id);
}

/* The slot a DiscoverDisplay belongs to: its device_id when known, else the
 * first live registration (a controller may discover without registering
 * this boot), else a new claim. */
static int sc_discover_slot(GcsScRuntime *rt, const char *device_id)
{
    int i;
    if (device_id != NULL && device_id[0] != '\0')
        for (i = 0; i < GCS_SC_MAX_SLOTS; i++)
            if (rt->slots[i].state >= GCS_SC_REGISTERED &&
                rt->slots[i].state < GCS_SC_CLOSING &&
                sc_streq(rt->slots[i].device_id, device_id)) return i;
    for (i = 0; i < GCS_SC_MAX_SLOTS; i++)
        if (rt->slots[i].state >= GCS_SC_REGISTERED &&
            rt->slots[i].state < GCS_SC_CLOSING) return i;
    return -1;
}

/* /gmsg: 1 with the envelope in out, or 0 for "no message" (an empty 200). */
static int sc_gmsg_answer(GcsScRuntime *rt, const uint8_t *body, size_t body_len,
                          char *out, size_t cap, size_t *out_len)
{
    GcsGmsgPoll poll;
    GcsScSlot *sl;
    uint8_t bundle[GCS_SC_ANSWER_MAX];
    char fingerprint[128];
    size_t blen = 0;
    int idx;

    if (!gcs_gmsg_parse_poll(body, body_len, &poll)) return 0;
    idx = gcs_sc_slot_by_token(poll.subscription);
    if (idx < 0) return 0;
    sl = &rt->slots[idx];
    if (sl->gmsg_id == 0 || !sl->offer.present) return 0;
    if (poll.has_last_id && poll.last_id == sl->gmsg_id && !sl->gmsg_acked) {
        sl->gmsg_acked = 1;
        gcs_sc_log("stadiacast: slot %d: GMsg #%lld acked by the controller",
                   idx, (long long)sl->gmsg_id);
    }
    if (sl->gmsg_acked) return 0;
    if (!gcs_tl_fingerprint(fingerprint, sizeof fingerprint)) {
        gcs_sc_log("stadiacast: slot %d: no DTLS fingerprint, answer not sent", idx);
        return 0;
    }
    if (!gcs_sdp_encode_answer_bundle(bundle, sizeof bundle, &blen, &sl->offer,
                                      sl->ice_ufrag, sl->ice_pwd, fingerprint,
                                      GCS_SC_BUILD_NUMBER, rt->lan_ip,
                                      (uint16_t)(rt->cfg.udp_base_port + 2u * (unsigned)idx)))
        return 0;
    if (out == NULL ||
        !gcs_gmsg_encode_command((uint8_t *)(void *)out, cap, out_len,
                                 sl->gmsg_id, bundle, blen))
        return 0;
    return 1;
}

static int sc_empty(size_t *out_len, int *status, int code)
{
    *out_len = 0;
    *status = code;
    return 1;
}

/* Copy n bytes into the response, or report that it does not fit (the caller
 * then answers a bodiless 500 instead). */
static int sc_body(const void *src, size_t n, char *out, size_t cap,
                   size_t *out_len, int *status, int code)
{
    if (n > cap || (n != 0 && (out == NULL || src == NULL))) return 0;
    if (n != 0) memcpy(out, src, n);
    *out_len = n;
    *status = code;
    return 1;
}

/* The encoders never overrun cap; a refusal becomes a bodiless 500. */
static int sc_encoded(size_t wrote, size_t cap, size_t *out_len, int *status)
{
    if (wrote > cap) return sc_empty(out_len, status, 500);
    *out_len = wrote;
    *status = 200;
    return 1;
}

int gcs_sc_route(const char *method, const char *path,
                 const uint8_t *body, size_t body_len, int is_tls,
                 char *out, size_t cap, size_t *out_len, int *status)
{
    GcsScRuntime *rt;
    GcsScSlot *sl;
    char p[GCS_SC_ROUTE_PATH_MAX];
    size_t n = 0, wrote = 0;
    int idx;

    if (method == NULL || path == NULL || out_len == NULL || status == NULL)
        return 0;
    *out_len = 0;
    *status = 0;

    /* Exact path match; strip a query string without mutating the caller's
     * buffer. Longer than any route we serve -> not handled. */
    while (path[n] != '\0' && path[n] != '?') {
        if (n + 1u >= sizeof p) return 0;
        p[n] = path[n];
        n++;
    }
    p[n] = '\0';

    if (sc_streq(method, "GET")) {
        if (sc_streq(p, "/generate_204")) return sc_empty(out_len, status, 204);
        /* Chromecast device probing we deliberately do not answer. */
        if (sc_starts_with(p, "/cast/chromecast/device/android")) return 0;
        if (sc_streq(p, "/cast/chromecast/device/stadiaconfig"))
            return sc_body("{}", 2u, out, cap, out_len, status, 200);
        return 0;
    }
    if (!sc_streq(method, "POST")) return 0;

    /* Port 80 stays minimal: probes only, everything below is TLS-only. */
    if (!is_tls) return 0;

    if (sc_streq(p, "/service/update2"))
        return sc_omaha(body, body_len, out, cap, out_len, status);
    if (sc_streq(p, "/log/batch"))                  /* clearcut telemetry */
        return sc_empty(out_len, status, 200);
    if (sc_streq(p, "/v1:ResolveDiscovery"))
        return sc_empty(out_len, status, 200);
    rt = gcs_sc_rt();

    if (sc_streq(p, "/gmsg")) {                     /* no long-poll here */
        if (rt != NULL && sc_gmsg_answer(rt, body, body_len, out, cap, out_len)) {
            *status = 200;
            return 1;
        }
        return sc_empty(out_len, status, 200);
    }

    if (sc_streq(p, "/v1:FirmwareVersionCheck")) {
        if (out == NULL || cap == 0) return sc_empty(out_len, status, 500);
        if (!gcs_disc_encode_fw_check((uint8_t *)(void *)out, cap, &wrote))
            return sc_empty(out_len, status, 500);
        return sc_encoded(wrote, cap, out_len, status);
    }

    if (sc_streq(p, "/v1:RegisterController")) {
        GcsRegisterRequest req;
        int existing = -1, k;
        if (rt == NULL) return sc_empty(out_len, status, 500);
        if (!gcs_disc_parse_register(body, body_len, &req))
            return sc_empty(out_len, status, 400);
        gcs_sc_log("stadiacast: RegisterController device='%s' discovery=%d offer=%uB",
                   req.device_id, req.has_discovery,
                   (unsigned)(req.has_sdp_bundle ? req.sdp_bundle_len : 0u));
        if (req.device_id[0] != '\0')
            for (k = 0; k < GCS_SC_MAX_SLOTS; k++)
                if (rt->slots[k].state >= GCS_SC_REGISTERED &&
                    rt->slots[k].state < GCS_SC_CLOSING &&
                    sc_streq(rt->slots[k].device_id, req.device_id)) { existing = k; break; }
        if (existing >= 0 && !req.has_discovery) {
            idx = existing;                 /* leave the session untouched */
        } else if (existing >= 0 && rt->slots[existing].state == GCS_SC_REGISTERED) {
            idx = sc_claim_at(rt, existing, &req, GCS_SC_DEFAULT_POLL_MS, gcs_sc_now_ms());
        } else {
            if (existing >= 0) {            /* linked slot: the controller rebooted */
                rt->slots[existing].state = GCS_SC_CLOSING;
                rt->slots[existing].want_remove = 1;
                gcs_sc_log("stadiacast: slot %d: re-registered after link; closing old slot",
                           existing);
            }
            idx = gcs_sc_slot_claim(&req, GCS_SC_DEFAULT_POLL_MS);
        }
        if (idx < 0) return sc_empty(out_len, status, 500);
        sl = &rt->slots[idx];
        /* The autolinking boot resumes a discovery that already carries the offer. */
        if (req.has_discovery && req.has_sdp_bundle)
            sc_take_offer(sl, idx, req.sdp_bundle, req.sdp_bundle_len);
        /* The display oneof is sent only when the controller asked for
         * discovery; without it the controller would go back to setup mode. */
        if (out == NULL || cap == 0) return sc_empty(out_len, status, 500);
        if (!gcs_disc_encode_register_response((uint8_t *)(void *)out, cap, &wrote,
                                               sl->registration_id,
                                               GCS_SC_DEFAULT_POLL_MS,
                                               sl->display_token,
                                               req.has_discovery ? sl->display_id : NULL,
                                               req.has_discovery ? sl->display_token : NULL))
            return sc_empty(out_len, status, 500);
        return sc_encoded(wrote, cap, out_len, status);
    }

    if (sc_streq(p, "/v1:DiscoverDisplay")) {
        GcsDiscoverRequest dreq;
        if (rt == NULL) return sc_empty(out_len, status, 500);
        if (!gcs_disc_parse_discover(body, body_len, &dreq))
            return sc_empty(out_len, status, 400);
        idx = sc_discover_slot(rt, dreq.device_id);
        if (idx < 0) {
            GcsRegisterRequest synth;
            memset(&synth, 0, sizeof synth);
            sc_copy_id(synth.device_id, sizeof synth.device_id, dreq.device_id);
            idx = gcs_sc_slot_claim(&synth, GCS_SC_DEFAULT_POLL_MS);
        }
        if (idx < 0) return sc_empty(out_len, status, 500);
        sl = &rt->slots[idx];
        sc_take_offer(sl, idx, dreq.sdp_bundle, dreq.sdp_bundle_len);
        if (sl->display_id[0] == '\0') sc_set_display_id(rt, sl);
        if (sl->display_token[0] == '\0') {
            s_token_calls++;
            sc_make_token(sl, idx);
        }
        if (out == NULL || cap == 0) return sc_empty(out_len, status, 500);
        if (!gcs_disc_encode_discover_response((uint8_t *)(void *)out, cap, &wrote,
                                               sl->display_id, sl->display_token))
            return sc_empty(out_len, status, 500);
        return sc_encoded(wrote, cap, out_len, status);
    }

    return 0;   /* unhandled: the HTTP layer answers 404 */
}
