/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "gc_stadiacast_net.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Stadiacast link layer: one OpenSSL connection per controller socket, plus
 * ephemeral HTTPS connections that are not tied to a controller slot.
 *
 * This header is deliberately OpenSSL-free so it can be compiled and included
 * on a host with no OpenSSL installed. The three OpenSSL types are forward
 * declared with the exact tags OpenSSL itself uses; repeating a typedef of the
 * same type is legal C11, so the .c may include <openssl/ssl.h> right after
 * this header without a conflict.
 *
 * The pure helpers at the bottom (gcs_tl_classify, gcs_tl_is_stale,
 * gcs_tl_state_name) never touch OpenSSL state and exist so the decision logic
 * is unit testable without a TLS stack.
 */

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct bio_st BIO;

#define GCS_TL_MTU_DEFAULT 1200u
#define GCS_TL_MAX_FRAGMENT 1000L   /* record payload cap so records fit an MTU */
#define GCS_TL_MAX_LINKS   8        /* 4 slots x 2 links (display+game) */

typedef enum { GCS_TL_TRANSPORT_STREAM = 0, GCS_TL_TRANSPORT_DGRAM = 1 } GcsTlTransport;
typedef enum {
    GCS_TL_ST_IDLE = 0,
    GCS_TL_ST_HANDSHAKE,
    GCS_TL_ST_CONNECTED,
    GCS_TL_ST_CLOSED,
    GCS_TL_ST_FAILED
} GcsTlState;
typedef enum {
    GCS_TL_R_NONE = 0,
    GCS_TL_R_WANT_READ,
    GCS_TL_R_WANT_WRITE,
    GCS_TL_R_FATAL,
    GCS_TL_R_DONE,
    GCS_TL_R_ZERO
} GcsTlResult;

typedef struct {
    int            in_use;
    int            slot;         /* 0..3, or -1 for an ephemeral HTTPS connection */
    int            is_game;      /* 1 for the game link, 0 for display */
    GcsTlTransport transport;
    GcsTlState     state;
    SSL           *ssl;
    BIO           *rbio;
    BIO           *wbio;
    uint32_t       peer_ip_be;   /* network byte order, as sin_addr.s_addr */
    uint16_t       peer_port;    /* HOST order */
    uint64_t       opened_ms;
    uint64_t       last_activity_ms;
    uint64_t       handshake_ms;
    uint64_t       bytes_in;
    uint64_t       bytes_out;
    long           last_error;
} GcsTlLink;

int   gcs_tl_init(void);          /* build both server contexts; idempotent; 0 ok, <0 fail */
void  gcs_tl_shutdown(void);
int   gcs_tl_ready(void);         /* 1 if contexts exist */
/* "sha-256 AA:BB:..." of the certificate the DTLS context presents: what the
 * WebRTC answer must carry, since the controller checks the peer certificate
 * against it. Needs gcs_tl_init(). 1 on success. cap >= 104. */
int   gcs_tl_fingerprint(char *out, size_t cap);
int   gcs_tl_open(int slot, int is_game, GcsTlTransport transport,
                  uint32_t peer_ip_be, uint16_t peer_port, uint64_t now_ms);
                  /* returns link INDEX (0..GCS_TL_MAX_LINKS-1) or -1 if the pool is full */
void  gcs_tl_close(int index);
GcsTlLink *gcs_tl_at(int index);  /* NULL if index invalid or not in_use */

/* Feed inbound bytes. DGRAM: exactly one datagram, which may hold several records.
   STREAM: any number of bytes (caller does reassembly). Advances the handshake.
   Returns: 1 if state or handshake progressed, 0 nothing to do, -1 fatal. */
int   gcs_tl_feed(int index, const uint8_t *data, size_t len, uint64_t now_ms);

/* Drain pending outbound records.
   DGRAM: group consecutive records into datagrams <= mtu using
          gcs_dtls_split_datagrams() from gc_stadiacast_net.h.
   STREAM: emit each record separately (a stream record must never be merged).
   Returns items emitted, or -1 fatal. */
int   gcs_tl_pump(int index, size_t mtu, GcsDgramEmit emit, void *ctx, uint64_t now_ms);

/* Read one complete application message. Returns 1 if something was read into out. */
int   gcs_tl_read_app(int index, uint8_t *out, size_t cap, size_t *out_len);
int   gcs_tl_write_app(int index, const uint8_t *data, size_t len);

/* DTLS retransmission timers. STREAM links always return 0 / 0.
   gcs_tl_next_timeout_ms: 1 if a timer is pending, else 0, filling ms (>=0).
   gcs_tl_handle_timeout:  1 if it retransmitted, 0 nothing, -1 fatal. */
int   gcs_tl_next_timeout_ms(int index, long *ms);
int   gcs_tl_handle_timeout(int index);

/* PURE helpers (no OpenSSL calls) so they can be unit tested on a host: */
GcsTlResult gcs_tl_classify(int ssl_ret, long ssl_err);
int         gcs_tl_is_stale(uint64_t now_ms, uint64_t last_ms, uint64_t idle_ms);
const char *gcs_tl_state_name(GcsTlState state);

#ifdef __cplusplus
}
#endif
