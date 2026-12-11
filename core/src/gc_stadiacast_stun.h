/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 5389 STUN binding, the subset the Stadia display/game UDP links need.
 *
 * Reference behaviour: stadiacast/src/stadiacast/rtc/stun.py and
 * stadiacast-esp32/main/stadia_transport.c (STUN helpers).
 */

#define GCS_STUN_HEADER_LEN   20u
#define GCS_STUN_MAGIC_COOKIE 0x2112A442u
#define GCS_STUN_TYPE_BINDING_REQUEST  0x0001u
#define GCS_STUN_TYPE_BINDING_RESPONSE 0x0101u

#define GCS_STUN_ATTR_XOR_MAPPED_ADDRESS 0x0020u
#define GCS_STUN_ATTR_FINGERPRINT        0x8028u

typedef enum {
    GCS_STUN_NONE = 0,
    GCS_STUN_BINDING_REQUEST,
    GCS_STUN_BINDING_RESPONSE,
    GCS_STUN_OTHER
} GcsStunKind;

/* Classify a datagram. Validates: len >= 20, top two bits zero, magic cookie
 * present, and the header length field consistent with the datagram size.
 * Returns GCS_STUN_NONE for anything malformed so callers can just drop it. */
GcsStunKind gcs_stun_classify(const uint8_t *dgram, size_t len);

/* Build a binding RESPONSE echoing req's transaction id.
 * peer_ip_be = peer address as a big-endian scalar, i.e. 192.168.4.50 is
 * 0xC0A80432u (the same value as ntohl(sin_addr.s_addr)); peer_port = host order.
 * Emits XOR-MAPPED-ADDRESS per RFC 5389 15.2 (IPv4) and a FINGERPRINT, which is
 * what both references send with every binding message.
 * Returns 1 on success, 0 on malformed input or insufficient cap. */
int gcs_stun_build_binding_response(const uint8_t *req, size_t req_len,
                                    uint32_t peer_ip_be, uint16_t peer_port,
                                    uint8_t *out, size_t cap, size_t *out_len);

/* Build a binding REQUEST (we send these proactively). The 12-byte transaction
 * id is derived deterministically from transaction_counter so tests are
 * reproducible. Returns 1 on success, 0 on malformed input or insufficient cap. */
int gcs_stun_build_binding_request(uint32_t transaction_counter,
                                   uint8_t *out, size_t cap, size_t *out_len);

/* Extract peer address from a response's XOR-MAPPED-ADDRESS. On success writes
 * the address as a big-endian scalar (matching gcs_stun_build_binding_response)
 * and the port in host order. Returns 1 on success, 0 if absent/malformed. */
int gcs_stun_parse_xor_mapped(const uint8_t *dgram, size_t len,
                              uint32_t *ip_be, uint16_t *port_host);

/* ---- ICE short-term credentials (RFC 5245 7.1.2 / RFC 5389 15.4) ----------
 * MESSAGE-INTEGRITY is HMAC-SHA1 keyed by the password of the agent that
 * RECEIVES the request: the controller signs its checks with our password and
 * verifies our responses with it too; our own checks are signed with the
 * controller's password. Matches stadiacast/src/stadiacast/rtc/stun.py and
 * endpoint.py (_send_check / _handle_stun). */
#define GCS_STUN_ATTR_USERNAME          0x0006u
#define GCS_STUN_ATTR_MESSAGE_INTEGRITY 0x0008u
#define GCS_STUN_ATTR_PRIORITY          0x0024u
#define GCS_STUN_ATTR_ICE_CONTROLLED    0x8029u
#define GCS_STUN_ATTR_ICE_CONTROLLING   0x802Au
#define GCS_STUN_AUTH_MAX_LEN           256u   /* largest message built below */

/* A binding request for us: USERNAME must start with "<local_ufrag>:" and
 * MESSAGE-INTEGRITY must verify with local_pwd. A FINGERPRINT, when present,
 * must be right. 1 = accept, 0 = drop. */
int gcs_stun_check_request(const uint8_t *dgram, size_t len,
                           const char *local_ufrag, const char *local_pwd);

/* Binding success response signed with key (our password), then FINGERPRINT.
 * peer_ip_be / peer_port as in gcs_stun_build_binding_response. */
int gcs_stun_build_binding_response_auth(const uint8_t *req, size_t req_len,
                                         uint32_t peer_ip_be, uint16_t peer_port,
                                         const char *key,
                                         uint8_t *out, size_t cap, size_t *out_len);

/* Our connectivity check as the CONTROLLED agent: USERNAME
 * "<remote_ufrag>:<local_ufrag>", PRIORITY (host), ICE-CONTROLLED tiebreaker,
 * MESSAGE-INTEGRITY keyed by remote_pwd, FINGERPRINT. */
int gcs_stun_build_check(uint32_t transaction_counter,
                         const char *remote_ufrag, const char *local_ufrag,
                         const char *remote_pwd, uint64_t tiebreaker,
                         uint8_t *out, size_t cap, size_t *out_len);

#ifdef __cplusplus
}
#endif
