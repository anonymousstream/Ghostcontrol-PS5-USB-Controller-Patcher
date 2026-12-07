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
 * Attributes emitted here: XOR-MAPPED-ADDRESS (0x0020) and FINGERPRINT (0x8028).
 * The ESP32 reference additionally appends MESSAGE-INTEGRITY, but that needs the
 * peer's ICE password (HMAC-SHA1), which lives in the session layer -- not in
 * this stateless module. Callers must add it when they have the key.
 */
#include "gc_stadiacast_stun.h"

#include <string.h>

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
