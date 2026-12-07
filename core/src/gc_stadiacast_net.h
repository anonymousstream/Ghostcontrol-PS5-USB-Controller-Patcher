/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Buffer-only TLS/DTLS record helpers for the Stadiacast link layer.
 *
 * No sockets, no OpenSSL, no allocation, no output: every entry point works on
 * caller-owned byte buffers so the logic can be host-tested and reused both by
 * the firmware side (UDP datagrams) and the receiver side (TCP TLS records).
 *
 * Reference behaviour (byte-exact ports, see the .c for the arithmetic):
 *   SNI parsing .... stadiacast/src/stadiacast/http_server.py:73-97
 *                    (client_hello_sni)
 *   DTLS grouping .. stadiacast/src/stadiacast/rtc/dtls.py:71-90
 *                    (split_dtls_records: 13-byte header, length at +11)
 *   ClientHello .... stadiacast-esp32/main/stadia_transport.c:1489-1490
 *                    (b0 == 22 && n >= 14 && data[13] == 1)
 *                    stadiacast/src/stadiacast/rtc/endpoint.py:518-520
 *   Refuse alert ... stadiacast/src/stadiacast/http_server.py:57
 *                    (HANDSHAKE_FAILURE_ALERT = bytes((21,3,3,0,2,2,40)))
 *                    sent for CLEARCUT_HOSTS (config.py:12)
 */

/* DTLS record header: type(1) version(2) epoch(2) sequence(6) length(2, BE).
 * The length field counts only the fragment AFTER these 13 bytes. */
#define GCS_DTLS_RECORD_HEADER_LEN 13u
/* TLS record header: type(1) version(2) length(2, BE). */
#define GCS_TLS_RECORD_HEADER_LEN  5u

#define GCS_TLS_CONTENT_HANDSHAKE  22u
#define GCS_TLS_CONTENT_ALERT      21u
#define GCS_TLS_HANDSHAKE_CLIENT_HELLO 1u

/* Fatal handshake_failure alert the receiver answers a blocked SNI with. */
#define GCS_ALERT_BYTES_LEN 7u

/* DTLS: is this datagram the start of a (re)negotiation ClientHello?
 * Returns 1 when len >= 14 (13-byte header + handshake type), d[0] == 22 and
 * d[13] == 1; 0 otherwise. Mirrors stadia_transport.c:1489-1490 and
 * endpoint.py:518-520 (`len(record) > 13`, `record[0] == 22`,
 * `record[13] == 1`). */
int gcs_dtls_is_client_hello(const uint8_t *d, size_t len);

/* Receives one assembled datagram. Must return 1 to continue, 0 to abort.
 * dgram is a read-only view INTO the buffer passed to
 * gcs_dtls_split_datagrams; it stays valid only while that buffer does. */
typedef int (*GcsDgramEmit)(void *ctx, const uint8_t *dgram, size_t len);

/* DTLS: split a buffer of concatenated DTLS records into whole records,
 * grouping consecutive records into datagrams that never exceed mtu and never
 * splitting a record. A single record larger than mtu is passed alone (the
 * caller decides whether to drop it).
 *
 * Every record's length field is validated against the remaining bytes BEFORE
 * anything is emitted, so a malformed buffer emits nothing.
 * Returns the number of datagrams emitted (also when emit() aborts early), or
 * 0 for malformed input: a truncated record header, or a length field that
 * runs past the supplied total. */
size_t gcs_dtls_split_datagrams(const uint8_t *buf, size_t len, size_t mtu,
                                GcsDgramEmit emit, void *ctx);

/* TLS: parse a single ClientHello record and extract the SNI host name.
 *
 * Mirrors http_server.py:73-97 exactly: requires data[0] == 22 and
 * data[5] == 1, then walks version/random/session_id/cipher_suites/
 * compression/extensions and reads extension type 0 (server_name),
 * name_type 0 (host_name).
 *
 * On success writes a lower-cased, NUL-terminated copy into host (cap bytes).
 * Returns 1 on success; 0 if this is not a ClientHello, it names no server,
 * the name does not fit cap, the record is truncated before the extensions
 * finish, or the name contains a NUL or a byte >= 0x7f. */
int gcs_tls_parse_sni(const uint8_t *rec, size_t len, char *host, size_t cap);

/* The exact fatal alert the receiver sends when a blocked SNI arrives:
 * bytes {21, 3, 3, 0, 2, 2, 40} (7 bytes). Returns 7, or 0 if cap < 7. */
size_t gcs_tls_build_refuse_alert(uint8_t *out, size_t cap);

/* Case-insensitive compare against the clearcut host list; host may be NULL.
 * Returns 1 if blocked (currently exactly "play.googleapis.com"), else 0. */
int gcs_tls_sni_is_blocked(const char *host);

/* 5 + the record's payload length when the whole record is present in len
 * bytes; 0 when the header is missing or the record is incomplete. */
size_t gcs_tls_record_len(const uint8_t *rec, size_t len);

#ifdef __cplusplus
}
#endif
