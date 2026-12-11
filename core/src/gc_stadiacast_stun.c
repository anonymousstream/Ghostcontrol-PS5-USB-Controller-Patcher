/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * RFC 5389 STUN binding helpers for the Stadia display/game UDP links.
 *
 * Behaviour copied from the two reference implementations:
 *   stadiacast/src/stadiacast/rtc/stun.py (xor_address / parse_xor_address,
 *   pad4-aligned attribute packing, header layout)
 *   stadiacast-esp32/main/stadia_transport.c (handle_stun / stun_send_check,
 *   stun_pack_attr, stun_crc32)
 *
 * The unauthenticated builders emit XOR-MAPPED-ADDRESS (0x0020) and FINGERPRINT
 * (0x8028) only. The ICE path uses the *_auth / check builders at the bottom,
 * which add USERNAME / PRIORITY / ICE-CONTROLLED and MESSAGE-INTEGRITY
 * (HMAC-SHA1); the session layer passes the passwords in.
 */
#include "gc_stadiacast_stun.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#define GCS_STUN_MAGIC_0 0x21u
#define GCS_STUN_MAGIC_1 0x12u
#define GCS_STUN_MAGIC_2 0xA4u
#define GCS_STUN_MAGIC_3 0x42u

#define GCS_STUN_ATTR_HDR_LEN 4u
#define GCS_STUN_XMA_VAL_LEN  8u
#define GCS_STUN_XMA_ATTR_LEN (GCS_STUN_ATTR_HDR_LEN + GCS_STUN_XMA_VAL_LEN)
#define GCS_STUN_FP_VAL_LEN   4u
#define GCS_STUN_FP_ATTR_LEN  (GCS_STUN_ATTR_HDR_LEN + GCS_STUN_FP_VAL_LEN)
#define GCS_STUN_TXID_LEN     12u
#define GCS_STUN_FP_XOR       0x5354554Eu

#define GCS_STUN_TXID_OFS 8u

/* Smallest response we can produce: header + XOR-MAPPED-ADDRESS + FINGERPRINT. */
#define GCS_STUN_RESPONSE_LEN \
    (GCS_STUN_HEADER_LEN + GCS_STUN_XMA_ATTR_LEN + GCS_STUN_FP_ATTR_LEN)
/* Request: header + FINGERPRINT. */
#define GCS_STUN_REQUEST_LEN (GCS_STUN_HEADER_LEN + GCS_STUN_FP_ATTR_LEN)

static void put_u16(uint8_t *dst, uint16_t val)
{
    dst[0] = (uint8_t)(val >> 8);
    dst[1] = (uint8_t)(val & 0xFFu);
}

static void put_u32(uint8_t *dst, uint32_t val)
{
    dst[0] = (uint8_t)(val >> 24);
    dst[1] = (uint8_t)(val >> 16);
    dst[2] = (uint8_t)(val >> 8);
    dst[3] = (uint8_t)(val & 0xFFu);
}

static uint16_t get_u16(const uint8_t *src)
{
    return (uint16_t)(((uint16_t)src[0] << 8) | (uint16_t)src[1]);
}

static uint32_t get_u32(const uint8_t *src)
{
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

/* CRC-32 (IEEE) then XOR with the FINGERPRINT constant, per RFC 5389 15.5 and
 * stun.py:78 / stadia_transport.c:453. */
static uint32_t stun_fingerprint(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    for (i = 0; i < len; i++) {
        int bit;
        crc ^= (uint32_t)data[i];
        for (bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xEDB88320u : 0u);
    }
    return (crc ^ 0xFFFFFFFFu) ^ GCS_STUN_FP_XOR;
}

static int header_ok(const uint8_t *dgram, size_t len, size_t *body_len)
{
    uint16_t msg_len;

    if (!dgram || len < GCS_STUN_HEADER_LEN) return 0;
    if ((dgram[0] & 0xC0u) != 0) return 0;
    if (dgram[4] != GCS_STUN_MAGIC_0 || dgram[5] != GCS_STUN_MAGIC_1 ||
        dgram[6] != GCS_STUN_MAGIC_2 || dgram[7] != GCS_STUN_MAGIC_3)
        return 0;
    msg_len = get_u16(dgram + 2);
    if ((msg_len & 3u) != 0) return 0;
    if ((size_t)msg_len > len - GCS_STUN_HEADER_LEN) return 0;
    if (body_len) *body_len = (size_t)msg_len;
    return 1;
}

GcsStunKind gcs_stun_classify(const uint8_t *dgram, size_t len)
{
    uint16_t msg_type;

    if (!header_ok(dgram, len, NULL)) return GCS_STUN_NONE;
    msg_type = get_u16(dgram);
    if (msg_type == GCS_STUN_TYPE_BINDING_REQUEST) return GCS_STUN_BINDING_REQUEST;
    if (msg_type == GCS_STUN_TYPE_BINDING_RESPONSE) return GCS_STUN_BINDING_RESPONSE;
    return GCS_STUN_OTHER;
}

int gcs_stun_build_binding_response(const uint8_t *req, size_t req_len,
                                    uint32_t peer_ip_be, uint16_t peer_port,
                                    uint8_t *out, size_t cap, size_t *out_len)
{
    uint16_t x_port;
    uint32_t x_ip;
    uint32_t fingerprint;
    size_t pos;

    if (!out || !out_len || cap < GCS_STUN_RESPONSE_LEN) return 0;
    if (!header_ok(req, req_len, NULL)) return 0;
    if (get_u16(req) != GCS_STUN_TYPE_BINDING_REQUEST) return 0;

    memset(out, 0, GCS_STUN_RESPONSE_LEN);
    put_u16(out + 0, GCS_STUN_TYPE_BINDING_RESPONSE);
    put_u16(out + 2, (uint16_t)(GCS_STUN_XMA_ATTR_LEN + GCS_STUN_FP_ATTR_LEN));
    put_u32(out + 4, GCS_STUN_MAGIC_COOKIE);
    memcpy(out + GCS_STUN_TXID_OFS, req + GCS_STUN_TXID_OFS, GCS_STUN_TXID_LEN);

    /* RFC 5389 15.2: x-port = port ^ (magic >> 16), x-address = addr ^ magic.
     * Same arithmetic as stun.py:125 and stadia_transport.c:428-433. */
    x_port = (uint16_t)(peer_port ^ (uint16_t)(GCS_STUN_MAGIC_COOKIE >> 16));
    x_ip = peer_ip_be ^ GCS_STUN_MAGIC_COOKIE;

    pos = GCS_STUN_HEADER_LEN;
    put_u16(out + pos, GCS_STUN_ATTR_XOR_MAPPED_ADDRESS);
    put_u16(out + pos + 2, (uint16_t)GCS_STUN_XMA_VAL_LEN);
    out[pos + 4] = 0x00u; /* reserved */
    out[pos + 5] = 0x01u; /* family: IPv4 */
    put_u16(out + pos + 6, x_port);
    put_u32(out + pos + 8, x_ip);
    pos += GCS_STUN_XMA_ATTR_LEN;

    /* FINGERPRINT covers the message with its length field already including
     * the 8-byte attribute itself (stun.py:78, stadia_transport.c:451-455). */
    put_u16(out + 2, (uint16_t)(pos - GCS_STUN_HEADER_LEN + GCS_STUN_FP_ATTR_LEN));
    fingerprint = stun_fingerprint(out, pos);

    put_u16(out + pos, GCS_STUN_ATTR_FINGERPRINT);
    put_u16(out + pos + 2, (uint16_t)GCS_STUN_FP_VAL_LEN);
    put_u32(out + pos + 4, fingerprint);
    pos += GCS_STUN_FP_ATTR_LEN;

    *out_len = pos;
    return 1;
}

/* Deterministic 12-byte transaction id: splitmix-style scramble of the counter,
 * so replaying a counter reproduces the same id. */
static void fill_txid(uint8_t *dst, uint32_t counter)
{
    uint32_t state = counter * 0x9E3779B9u + 0x7F4A7C15u;
    unsigned i;

    for (i = 0; i < GCS_STUN_TXID_LEN; i++) {
        state = state * 1664525u + 1013904223u;
        dst[i] = (uint8_t)(state >> 24);
    }
}

int gcs_stun_build_binding_request(uint32_t transaction_counter,
                                   uint8_t *out, size_t cap, size_t *out_len)
{
    uint32_t fingerprint;
    size_t pos;

    if (!out || !out_len || cap < GCS_STUN_REQUEST_LEN) return 0;

    memset(out, 0, GCS_STUN_REQUEST_LEN);
    put_u16(out + 0, GCS_STUN_TYPE_BINDING_REQUEST);
    put_u16(out + 2, (uint16_t)GCS_STUN_FP_ATTR_LEN);
    put_u32(out + 4, GCS_STUN_MAGIC_COOKIE);
    fill_txid(out + GCS_STUN_TXID_OFS, transaction_counter);
    pos = GCS_STUN_HEADER_LEN;

    fingerprint = stun_fingerprint(out, pos);

    put_u16(out + pos, GCS_STUN_ATTR_FINGERPRINT);
    put_u16(out + pos + 2, (uint16_t)GCS_STUN_FP_VAL_LEN);
    put_u32(out + pos + 4, fingerprint);
    pos += GCS_STUN_FP_ATTR_LEN;

    *out_len = pos;
    return 1;
}

int gcs_stun_parse_xor_mapped(const uint8_t *dgram, size_t len,
                              uint32_t *ip_be, uint16_t *port_host)
{
    size_t body_len;
    size_t pos;
    size_t end;

    if (!ip_be || !port_host) return 0;
    if (!header_ok(dgram, len, &body_len)) return 0;

    pos = GCS_STUN_HEADER_LEN;
    end = GCS_STUN_HEADER_LEN + body_len;
    while (pos + GCS_STUN_ATTR_HDR_LEN <= end) {
        uint16_t attr_type = get_u16(dgram + pos);
        uint16_t attr_len = get_u16(dgram + pos + 2);
        size_t padded = (size_t)attr_len + ((4u - ((size_t)attr_len & 3u)) & 3u);

        if (pos + GCS_STUN_ATTR_HDR_LEN + (size_t)attr_len > end) return 0;
        if (attr_type == GCS_STUN_ATTR_XOR_MAPPED_ADDRESS) {
            const uint8_t *val = dgram + pos + GCS_STUN_ATTR_HDR_LEN;
            if (attr_len < GCS_STUN_XMA_VAL_LEN) return 0;
            if (val[1] != 0x01u) return 0; /* IPv4 only, like stun.py:129 */
            *port_host = (uint16_t)(get_u16(val + 2) ^
                                    (uint16_t)(GCS_STUN_MAGIC_COOKIE >> 16));
            *ip_be = get_u32(val + 4) ^ GCS_STUN_MAGIC_COOKIE;
            return 1;
        }
        pos += GCS_STUN_ATTR_HDR_LEN + padded;
    }
    return 0;
}

/* ---- ICE short-term credentials ------------------------------------------ */

#define GCS_STUN_MI_LEN      20u
#define GCS_STUN_MI_ATTR_LEN (GCS_STUN_ATTR_HDR_LEN + GCS_STUN_MI_LEN)
#define SHA1_BLOCK           64u

/* HMAC-SHA1 (RFC 2104) on EVP digests only, so it builds without the
 * HMAC()/HMAC_CTX API that OpenSSL 3 deprecates. Two data parts keep the
 * header (with a patched length) separate from the body. */
static int stun_hmac_sha1(const uint8_t *key, size_t key_len,
                          const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len, uint8_t mac[GCS_STUN_MI_LEN])
{
    uint8_t k[SHA1_BLOCK], pad[SHA1_BLOCK], inner[EVP_MAX_MD_SIZE];
    unsigned int inner_len = 0, mac_len = 0;
    EVP_MD_CTX *ctx;
    size_t i;
    int ok = 0;

    memset(k, 0, sizeof k);
    if (key_len > SHA1_BLOCK) {
        unsigned int kl = 0;
        if (EVP_Digest(key, key_len, k, &kl, EVP_sha1(), NULL) != 1) return 0;
    } else if (key_len) {
        memcpy(k, key, key_len);
    }
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) return 0;
    for (i = 0; i < SHA1_BLOCK; i++) pad[i] = (uint8_t)(k[i] ^ 0x36u);
    if (EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, pad, SHA1_BLOCK) != 1 ||
        (a_len && EVP_DigestUpdate(ctx, a, a_len) != 1) ||
        (b_len && EVP_DigestUpdate(ctx, b, b_len) != 1) ||
        EVP_DigestFinal_ex(ctx, inner, &inner_len) != 1)
        goto done;
    for (i = 0; i < SHA1_BLOCK; i++) pad[i] = (uint8_t)(k[i] ^ 0x5Cu);
    if (EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, pad, SHA1_BLOCK) != 1 ||
        EVP_DigestUpdate(ctx, inner, inner_len) != 1 ||
        EVP_DigestFinal_ex(ctx, mac, &mac_len) != 1 || mac_len != GCS_STUN_MI_LEN)
        goto done;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    return ok;
}

/* Append one attribute (value padded to 4). */
static int stun_put_attr(uint8_t *out, size_t cap, size_t *pos, uint16_t type,
                         const void *val, size_t len)
{
    size_t padded = len + ((4u - (len & 3u)) & 3u);
    if (len > 0xFFFFu || *pos + GCS_STUN_ATTR_HDR_LEN + padded > cap) return 0;
    put_u16(out + *pos, type);
    put_u16(out + *pos + 2, (uint16_t)len);
    if (len) memcpy(out + *pos + GCS_STUN_ATTR_HDR_LEN, val, len);
    memset(out + *pos + GCS_STUN_ATTR_HDR_LEN + len, 0, padded - len);
    *pos += GCS_STUN_ATTR_HDR_LEN + padded;
    return 1;
}

/* Close a message built in out[0..pos): MESSAGE-INTEGRITY (when key) then
 * FINGERPRINT, each computed with the length field covering itself. */
static int stun_finish(uint8_t *out, size_t cap, size_t pos, const char *key,
                       size_t *out_len)
{
    if (key != NULL) {
        uint8_t mac[GCS_STUN_MI_LEN];
        if (pos + GCS_STUN_MI_ATTR_LEN > cap) return 0;
        put_u16(out + 2, (uint16_t)(pos - GCS_STUN_HEADER_LEN + GCS_STUN_MI_ATTR_LEN));
        if (!stun_hmac_sha1((const uint8_t *)key, strlen(key), out, pos, NULL, 0, mac))
            return 0;
        if (!stun_put_attr(out, cap, &pos, GCS_STUN_ATTR_MESSAGE_INTEGRITY, mac, sizeof mac))
            return 0;
    }
    if (pos + GCS_STUN_FP_ATTR_LEN > cap) return 0;
    put_u16(out + 2, (uint16_t)(pos - GCS_STUN_HEADER_LEN + GCS_STUN_FP_ATTR_LEN));
    {
        uint8_t fp[4];
        put_u32(fp, stun_fingerprint(out, pos));
        if (!stun_put_attr(out, cap, &pos, GCS_STUN_ATTR_FINGERPRINT, fp, sizeof fp))
            return 0;
    }
    *out_len = pos;
    return 1;
}

int gcs_stun_check_request(const uint8_t *dgram, size_t len,
                           const char *local_ufrag, const char *local_pwd)
{
    size_t body_len, pos, end, ul;
    const uint8_t *user = NULL, *mi = NULL;
    size_t user_len = 0, mi_off = 0;
    int have_fp = 0;
    uint8_t hdr[GCS_STUN_HEADER_LEN], mac[GCS_STUN_MI_LEN];

    if (local_ufrag == NULL || local_pwd == NULL || local_ufrag[0] == '\0') return 0;
    if (!header_ok(dgram, len, &body_len)) return 0;
    if (get_u16(dgram) != GCS_STUN_TYPE_BINDING_REQUEST) return 0;
    pos = GCS_STUN_HEADER_LEN;
    end = GCS_STUN_HEADER_LEN + body_len;
    while (pos + GCS_STUN_ATTR_HDR_LEN <= end) {
        uint16_t t = get_u16(dgram + pos), l = get_u16(dgram + pos + 2);
        size_t padded = (size_t)l + ((4u - ((size_t)l & 3u)) & 3u);
        if (pos + GCS_STUN_ATTR_HDR_LEN + (size_t)l > end) return 0;
        if (t == GCS_STUN_ATTR_USERNAME && user == NULL) {
            user = dgram + pos + GCS_STUN_ATTR_HDR_LEN; user_len = l;
        } else if (t == GCS_STUN_ATTR_MESSAGE_INTEGRITY && mi == NULL) {
            if (l != GCS_STUN_MI_LEN) return 0;
            mi = dgram + pos + GCS_STUN_ATTR_HDR_LEN; mi_off = pos;
        } else if (t == GCS_STUN_ATTR_FINGERPRINT) {
            uint8_t chk[GCS_STUN_HEADER_LEN];
            if (l != GCS_STUN_FP_VAL_LEN) return 0;
            memcpy(chk, dgram, GCS_STUN_HEADER_LEN);
            put_u16(chk + 2, (uint16_t)(pos - GCS_STUN_HEADER_LEN + GCS_STUN_FP_ATTR_LEN));
            {   /* CRC over the patched header plus the body before FINGERPRINT */
                uint32_t crc = 0xFFFFFFFFu; size_t i; int bit;
                for (i = 0; i < pos; i++) {
                    crc ^= (uint32_t)(i < GCS_STUN_HEADER_LEN ? chk[i] : dgram[i]);
                    for (bit = 0; bit < 8; bit++)
                        crc = (crc >> 1) ^ ((crc & 1u) ? 0xEDB88320u : 0u);
                }
                if (((crc ^ 0xFFFFFFFFu) ^ GCS_STUN_FP_XOR) !=
                    get_u32(dgram + pos + GCS_STUN_ATTR_HDR_LEN))
                    return 0;
            }
            have_fp = 1;
        }
        pos += GCS_STUN_ATTR_HDR_LEN + padded;
    }
    (void)have_fp;
    ul = strlen(local_ufrag);
    if (user == NULL || user_len <= ul || memcmp(user, local_ufrag, ul) != 0 || user[ul] != ':')
        return 0;
    if (mi == NULL) return 0;
    memcpy(hdr, dgram, GCS_STUN_HEADER_LEN);
    put_u16(hdr + 2, (uint16_t)(mi_off - GCS_STUN_HEADER_LEN + GCS_STUN_MI_ATTR_LEN));
    if (!stun_hmac_sha1((const uint8_t *)local_pwd, strlen(local_pwd), hdr, sizeof hdr,
                        dgram + GCS_STUN_HEADER_LEN, mi_off - GCS_STUN_HEADER_LEN, mac))
        return 0;
    return CRYPTO_memcmp(mac, mi, GCS_STUN_MI_LEN) == 0;
}

int gcs_stun_build_binding_response_auth(const uint8_t *req, size_t req_len,
                                         uint32_t peer_ip_be, uint16_t peer_port,
                                         const char *key,
                                         uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t xma[GCS_STUN_XMA_VAL_LEN];
    size_t pos = GCS_STUN_HEADER_LEN;
    if (!out || !out_len || cap < GCS_STUN_HEADER_LEN) return 0;
    if (!header_ok(req, req_len, NULL)) return 0;
    if (get_u16(req) != GCS_STUN_TYPE_BINDING_REQUEST) return 0;
    memset(out, 0, GCS_STUN_HEADER_LEN);
    put_u16(out + 0, GCS_STUN_TYPE_BINDING_RESPONSE);
    put_u32(out + 4, GCS_STUN_MAGIC_COOKIE);
    memcpy(out + GCS_STUN_TXID_OFS, req + GCS_STUN_TXID_OFS, GCS_STUN_TXID_LEN);
    xma[0] = 0x00u;
    xma[1] = 0x01u;
    put_u16(xma + 2, (uint16_t)(peer_port ^ (uint16_t)(GCS_STUN_MAGIC_COOKIE >> 16)));
    put_u32(xma + 4, peer_ip_be ^ GCS_STUN_MAGIC_COOKIE);
    if (!stun_put_attr(out, cap, &pos, GCS_STUN_ATTR_XOR_MAPPED_ADDRESS, xma, sizeof xma))
        return 0;
    return stun_finish(out, cap, pos, key, out_len);
}

int gcs_stun_build_check(uint32_t transaction_counter,
                         const char *remote_ufrag, const char *local_ufrag,
                         const char *remote_pwd, uint64_t tiebreaker,
                         uint8_t *out, size_t cap, size_t *out_len)
{
    char user[256];
    uint8_t prio[4], tb[8];
    size_t pos = GCS_STUN_HEADER_LEN, ul, rl, i;
    if (!out || !out_len || !remote_ufrag || !local_ufrag || !remote_pwd) return 0;
    if (cap < GCS_STUN_HEADER_LEN) return 0;
    rl = strlen(remote_ufrag);
    ul = strlen(local_ufrag);
    if (rl == 0u || ul == 0u || rl + 1u + ul >= sizeof user) return 0;
    memcpy(user, remote_ufrag, rl);
    user[rl] = ':';
    memcpy(user + rl + 1u, local_ufrag, ul + 1u);
    memset(out, 0, GCS_STUN_HEADER_LEN);
    put_u16(out + 0, GCS_STUN_TYPE_BINDING_REQUEST);
    put_u32(out + 4, GCS_STUN_MAGIC_COOKIE);
    fill_txid(out + GCS_STUN_TXID_OFS, transaction_counter);
    put_u32(prio, 2130706431u);              /* host candidate priority */
    for (i = 0; i < 8u; i++) tb[i] = (uint8_t)(tiebreaker >> (56u - 8u * i));
    if (!stun_put_attr(out, cap, &pos, GCS_STUN_ATTR_USERNAME, user, rl + 1u + ul) ||
        !stun_put_attr(out, cap, &pos, GCS_STUN_ATTR_PRIORITY, prio, sizeof prio) ||
        !stun_put_attr(out, cap, &pos, GCS_STUN_ATTR_ICE_CONTROLLED, tb, sizeof tb))
        return 0;
    return stun_finish(out, cap, pos, remote_pwd, out_len);
}
