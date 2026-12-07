/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Buffer-only TLS/DTLS record helpers for the Stadiacast link layer.
 *
 * Every function is a pure function of its arguments: no globals, no statics,
 * no allocation, no I/O. All multi-byte lengths are big endian and every read
 * is bounds-checked against the caller's length before it happens.
 *
 * Sources followed byte for byte:
 *   http_server.py:73-97        client_hello_sni -- the SNI index arithmetic
 *   http_server.py:57           HANDSHAKE_FAILURE_ALERT = bytes((21,3,3,0,2,2,40))
 *   http_server.py:352-363      that alert is sent for CLEARCUT_HOSTS
 *   config.py:12                CLEARCUT_HOSTS = ("play.googleapis.com",)
 *   rtc/dtls.py:71-90           split_dtls_records -- 13-byte header, len at +11
 *   stadia_transport.c:1489-90  b0 == 22 && n >= 14 && g_udp_buf[13] == 1
 *   rtc/endpoint.py:518-520     len(record) > 13 && record[0] == 22 && record[13] == 1
 */
#include "gc_stadiacast_net.h"

/* --- small local readers ------------------------------------------------- */

static size_t rd_be16(const uint8_t *p)
{
    return ((size_t)p[0] << 8) | (size_t)p[1];
}

/* ASCII-only lower case, exactly what str.lower() means for this alphabet. */
static char lower_ascii(char ch)
{
    if (ch >= 'A' && ch <= 'Z') return (char)(ch - 'A' + 'a');
    return ch;
}

int gcs_tls_parse_sni(const uint8_t *rec, size_t len, char *host, size_t cap)
{
    size_t h_end;   /* absolute end of the handshake body, clamped to len */
    size_t hlen;    /* readable bytes of the handshake body */
    size_t hoff = 9u; /* 5 record header + 4 handshake header bytes */
    size_t i;
    size_t ext_end;

    if (rec == NULL || host == NULL || cap == 0u) return 0;
    /* http_server.py:77 -- `data[0] != 22 or data[5] != 1` */
    if (len < 6u) return 0;
    if (rec[0] != GCS_TLS_CONTENT_HANDSHAKE) return 0;
    if (rec[5] != GCS_TLS_HANDSHAKE_CLIENT_HELLO) return 0;

    /* http_server.py:79 -- hello = data[9 : 5 + be16(data[3:5])], a Python
     * slice, so a length field longer than the bytes supplied just clamps. */
    h_end = 5u + rd_be16(rec + 3);
    if (h_end > len) h_end = len;
    if (h_end <= hoff) return 0;
    hlen = h_end - hoff;

    /* http_server.py:80 -- i = 2 + 32 (client_version, random) */
    i = 2u + 32u;
    if (i >= hlen) return 0;
    /* http_server.py:81 -- i += 1 + hello[i] (session_id) */
    i += 1u + (size_t)rec[hoff + i];
    if (i + 2u > hlen) return 0;
    /* http_server.py:82 -- i += 2 + be16(hello[i:i+2]) (cipher_suites) */
    i += 2u + rd_be16(rec + hoff + i);
    if (i >= hlen) return 0;
    /* http_server.py:83 -- i += 1 + hello[i] (compression_methods) */
    i += 1u + (size_t)rec[hoff + i];
    if (i + 2u > hlen) return 0;
    /* http_server.py:84 -- end = min(len(hello), i + 2 + be16(hello[i:i+2])) */
    ext_end = i + 2u + rd_be16(rec + hoff + i);
    if (ext_end > hlen) ext_end = hlen;
    i += 2u;

    /* http_server.py:86-94 -- walk the extensions. */
    while (i + 4u <= ext_end) {
        size_t kind = rd_be16(rec + hoff + i);
        size_t body_off = i + 4u;
        size_t body_len = rd_be16(rec + hoff + i + 2u);
        if (body_len > hlen - body_off) body_len = hlen - body_off;
        if (kind == 0u) {                     /* server_name */
            size_t name_len;
            size_t k;
            if (body_len < 5u) return 0;      /* list_len(2) type(1) len(2) */
            if (rec[hoff + body_off + 2u] != 0u) return 0;   /* name_type 0 */
            name_len = rd_be16(rec + hoff + body_off + 3u);
            if (name_len == 0u) return 0;     /* Python's `or None` */
            if (name_len > body_len - 5u) return 0;  /* truncated name */
            if (name_len + 1u > cap) return 0;       /* would not fit */
            for (k = 0; k < name_len; k++) {
                char ch = (char)rec[hoff + body_off + 5u + k];
                if (ch == '\0') return 0;
                if ((unsigned char)ch >= 0x7Fu) return 0;  /* not ASCII */
                host[k] = lower_ascii(ch);
            }
            host[name_len] = '\0';
            return 1;
        }
        /* http_server.py:94 -- i += 4 + len(body) */
        i += 4u + body_len;
    }
    return 0;   /* no server_name extension */
}

/* --- DTLS ---------------------------------------------------------------- */

int gcs_dtls_is_client_hello(const uint8_t *d, size_t len)
{
    if (d == NULL) return 0;
    /* stadia_transport.c:1489-1490 / endpoint.py:518-520 need >13 bytes. */
    if (len < GCS_DTLS_RECORD_HEADER_LEN + 1u) return 0;
    if (d[0] != GCS_TLS_CONTENT_HANDSHAKE) return 0;
    if (d[GCS_DTLS_RECORD_HEADER_LEN] != GCS_TLS_HANDSHAKE_CLIENT_HELLO) return 0;
    return 1;
}

size_t gcs_dtls_split_datagrams(const uint8_t *buf, size_t len, size_t mtu,
                               GcsDgramEmit emit, void *ctx)
{
    size_t off;
    size_t cur_off = 0;
    size_t cur_len = 0;
    size_t emitted = 0;

    if (buf == NULL || emit == NULL) return 0;

    /* Pass 1: prove every record is whole before emitting anything, so a
     * truncated buffer can never cause a partial or out-of-range emit. */
    off = 0;
    while (off < len) {
        size_t payload;
        if (len - off < GCS_DTLS_RECORD_HEADER_LEN) return 0;
        payload = rd_be16(buf + off + 11);            /* rtc/dtls.py:77 */
        if (payload > len - off - GCS_DTLS_RECORD_HEADER_LEN) return 0;
        off += GCS_DTLS_RECORD_HEADER_LEN + payload;
    }

    /* Pass 2: group consecutive records into datagrams that fit mtu. */
    off = 0;
    while (off < len) {
        size_t payload = rd_be16(buf + off + 11);
        size_t rlen = GCS_DTLS_RECORD_HEADER_LEN + payload;
        if (cur_len != 0u && cur_len + rlen > mtu) {   /* rtc/dtls.py:81-83 */
            emitted++;
            if (!emit(ctx, buf + cur_off, cur_len)) return emitted;
            cur_len = 0;
        }
        if (cur_len == 0u) cur_off = off;
        cur_len += rlen;
        off += rlen;
    }
    if (cur_len != 0u) {                              /* rtc/dtls.py:88-89 */
        emitted++;
        if (!emit(ctx, buf + cur_off, cur_len)) return emitted;
    }
    return emitted;
}

/* --- refuse alert and block list ---------------------------------------- */

size_t gcs_tls_build_refuse_alert(uint8_t *out, size_t cap)
{
    /* http_server.py:57, byte for byte: a fatal handshake_failure alert. */
    if (out == NULL || cap < GCS_ALERT_BYTES_LEN) return 0;
    out[0] = GCS_TLS_CONTENT_ALERT;  /* 21: alert */
    out[1] = 3u;                         /* version 3.3 (TLS 1.2) */
    out[2] = 3u;
    out[3] = 0u;                         /* length 2 */
    out[4] = 2u;
    out[5] = 2u;                         /* fatal */
    out[6] = 40u;                        /* handshake_failure */
    return GCS_ALERT_BYTES_LEN;
}

int gcs_tls_sni_is_blocked(const char *host)
{
    /* config.py:12, the single CLEARCUT_HOSTS entry, compared case-insensitively. */
    const char *want = "play.googleapis.com";
    size_t k;

    if (host == NULL) return 0;
    for (k = 0; want[k] != '\0'; k++) {
        char got = host[k];
        if (got == '\0') return 0;
        if (lower_ascii(got) != want[k]) return 0;
    }
    return (host[k] == '\0') ? 1 : 0;
}

/* --- generic TLS record length ----------------------------------------- */

size_t gcs_tls_record_len(const uint8_t *rec, size_t len)
{
    size_t payload;
    if (rec == NULL) return 0;
    if (len < GCS_TLS_RECORD_HEADER_LEN) return 0;
    payload = rd_be16(rec + 3);
    if (payload > len - GCS_TLS_RECORD_HEADER_LEN) return 0;  /* incomplete */
    return GCS_TLS_RECORD_HEADER_LEN + payload;
}
