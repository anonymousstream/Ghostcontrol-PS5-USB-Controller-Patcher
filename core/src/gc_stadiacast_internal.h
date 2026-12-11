/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "gc_stadiacast.h"
#include "bt/pad.h"
#include "gc_stadiacast_dtls.h"
#include "gc_stadiacast_proto.h"   /* GcsInputReport / GcsRegisterRequest */
#include "gc_stadiacast_sdp.h"     /* GcsSdpOffer */

#ifdef __cplusplus
extern "C" {
#endif

/* Step 3 layering: the loop owns every fd and the poll set; link owns UDP and
 * the DTLS pool; rpc owns the WireHeader2/RpcMessage layer; pad is the ONLY
 * module that touches vpad_*; discovery owns the HTTPS registry and tokens.
 * Everything shared between those files lives here, and every entry point
 * below runs with the runtime lock held (gcs_sc_lock/gcs_sc_unlock). */

#define GCS_SC_MAX_SLOTS          GC_STADIACAST_MAX_CONTROLLERS
#define GCS_SC_STUN_FAST_MS       100u
#define GCS_SC_STUN_SLOW_MS       2500u
#define GCS_SC_WATCHDOG_MS        3000u
#define GCS_SC_INPUT_STALE_MS     500u
#define GCS_SC_RUMBLE_REFRESH_MS  2000u
#define GCS_SC_RUMBLE_WATCHDOG_MS 5000u
#define GCS_SC_STATE_REQ_MS       200u
#define GCS_SC_REGISTER_IDLE_MS   30000u
#define GCS_SC_HTTP_IDLE_MS       30000u
#define GCS_SC_HTTP_MAX_CONNS     8
#define GCS_SC_HTTP_REQUEST_MAX   16384u
#define GCS_SC_HTTP_RESPONSE_MAX  8192u
#define GCS_SC_APP_BUF_MAX        4096u
#define GCS_SC_FRAME_BUF_MAX      8192u

typedef enum {
    GCS_SC_FREE = 0, GCS_SC_REGISTERED, GCS_SC_DTLS_UP,
    GCS_SC_RPC_READY, GCS_SC_STREAMING, GCS_SC_CLOSING, GCS_SC_FAILED
} GcsScSlotState;

/* The game session (protocol.md section 6), per slot. */
typedef enum {
    GCS_SC_GAME_NONE = 0,     /* no StartGame outstanding */
    GCS_SC_GAME_STARTING,     /* StartGame sent, its reply held by the controller */
    GCS_SC_GAME_ANSWERED,     /* the controller's InitializationRequest answered */
    GCS_SC_GAME_UP            /* game-link DTLS connected */
} GcsScGameState;

typedef enum {
    GCS_SC_HCL_FREE = 0, GCS_SC_HCL_WAIT_HELLO, GCS_SC_HCL_HANDSHAKE,
    GCS_SC_HCL_READ_REQUEST, GCS_SC_HCL_WRITE_RESPONSE, GCS_SC_HCL_CLOSE
} GcsScHttpState;

typedef struct {
    GcsScSlotState state;
    int   slot;                       /* 0..3 */
    int   vpad_added;
    int   want_remove;
    int   input_fresh;
    int   controller_state_ok;

    uint32_t gamepad_id;              /* id reported by the controller */
    char  device_id[64];
    char  registration_id[64];
    char  display_id[64];
    char  display_token[64];

    /* WebRTC signaling for the display link (finding 1/2 of the PS5 plan):
     * the controller's offer, our ICE credentials, and the GMsg that carries
     * our answer until the controller acks its id. */
    GcsSdpOffer offer;
    char     ice_ufrag[16];           /* ours, sent in the answer */
    char     ice_pwd[40];
    uint64_t ice_tiebreaker;
    int      ice_verified;            /* a check from the controller verified */
    int64_t  gmsg_id;                 /* 0 = nothing queued */
    int      gmsg_acked;

    uint32_t peer_ip_be;              /* network byte order, as sin_addr.s_addr */
    uint16_t peer_port;               /* host order */
    uint32_t cand_ip_be;              /* the offer's own candidate (network order), 0 = none */
    uint16_t cand_port;               /* host order */

    /* The game session: StartGame on the display link, the controller's offer
     * proxied back (ProxyRequest), our answer for the game socket, a second
     * ICE/DTLS link there, focus_game, then input and rumble on that link. */
    GcsScGameState game_state;
    int      game_focus;              /* 1 = the controller reports on the game link */
    unsigned game_starts;             /* StartGame attempts on this connection */
    uint64_t game_next_start_ms;      /* no StartGame before this */
    uint32_t start_ticket;            /* pending StartGame request, 0 = none */
    uint32_t focus_ticket;            /* pending focus_game request, 0 = none */
    unsigned focus_tries;
    uint64_t focus_ms;                /* last focus_game sent */
    char     game_key[24];            /* StartGame key, max 23 */
    GcsSdpOffer game_offer;           /* the controller's game-session offer */
    char     game_ice_ufrag[8];       /* ours, max 7 for the controller's decoder */
    char     game_ice_pwd[32];        /* ours, max 31 */
    int      game_ice_verified;
    uint32_t game_peer_ip_be;         /* the game flow's own source address */
    uint16_t game_peer_port;
    int      game_rtp;                /* 0x66 on the game link as RTP (1) or bare (0): mirrored */
    uint64_t game_rx_ms;              /* last game-link report, or when the focus came */
    uint64_t ready_ms;                /* when the slot reached RPC_READY */

    pad_state  pad;                   /* last decoded input */
    pad_output out;                   /* rumble/led requested for this slot */

    int disp_link;                    /* DTLS pool index, or -1 */
    int game_link;

    uint64_t last_rx_ms;
    uint64_t last_input_ms;
    uint64_t last_rumble_ms;
    uint64_t last_state_req_ms;
    uint64_t dtls_up_ms;              /* when the display link finished DTLS */
    uint64_t registered_ms;
    uint64_t rumble_left;             /* 0..65535 */
    uint64_t rumble_right;
    uint64_t rumble_seq;

    uint64_t pps_ms;
    unsigned pps_count;
    uint16_t pps;
} GcsScSlot;

typedef struct {
    int  in_use;
    int  fd;
    int  is_tls;
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    GcsScHttpState state;
    uint64_t opened_ms;
    uint64_t last_io_ms;
    uint64_t deadline_ms;
    char peer_sni[128];
    char method[8];
    char path[128];
    size_t req_len;
    size_t req_used;
    size_t req_consumed;     /* bytes of the current request (head + body) */
    int keep_alive;
    int expect_continue;
    int continue_sent;
    unsigned requests;       /* served on this connection */
    unsigned empty_polls;    /* empty GMsg replies on this connection */
    int idx;                 /* index in conns, for log lines */
    size_t resp_len;
    size_t resp_used;
    uint8_t req[GCS_SC_HTTP_REQUEST_MAX];
    uint8_t resp[GCS_SC_HTTP_RESPONSE_MAX];
} GcsScHttpConn;

typedef struct {
    int initialized;
    int running;
    volatile int stopping;
    GcStadiacastConfig cfg;

    int http_fd;
    int https_fd;
    int ntp_fd;
    int udp_disp[GCS_SC_MAX_SLOTS];
    int udp_game[GCS_SC_MAX_SLOTS];
    int wake_rd;
    int wake_wr;

    int  bind_errno;
    char bind_errstr[128];
    char lan_ip[64];

    GcsScSlot slots[GCS_SC_MAX_SLOTS];
    GcsScHttpConn conns[GCS_SC_HTTP_MAX_CONNS];
} GcsScRuntime;

GcsScRuntime *gcs_sc_rt(void);
void gcs_sc_lock(void);      /* implemented in gc_stadiacast.c, recursive mutex */
void gcs_sc_unlock(void);
void gcs_sc_log(const char *fmt, ...);
uint64_t gcs_sc_now_ms(void);  /* monotonic milliseconds, owned by gc_stadiacast.c */
uint64_t gcs_sc_now_us(void);  /* monotonic microseconds, owned by gc_stadiacast.c */

/* gc_stadiacast_sock.c */
int  gcs_sc_sock_bind_tcp(uint16_t port, char *err, size_t errsz);
int  gcs_sc_sock_bind_udp(uint16_t port, char *err, size_t errsz);
int  gcs_sc_sock_nonblock(int fd);
void gcs_sc_sock_close(int *fd);
int  gcs_sc_wake_create(int *rd, int *wr);
void gcs_sc_wake_signal(void);
void gcs_sc_wake_drain(void);
int  gcs_sc_lan_ip(char *out, size_t cap);

/* gc_stadiacast_pad.c */
void gcs_sc_input_apply(GcsScSlot *sl, const GcsInputReport *rep);
void gcs_sc_input_neutral(GcsScSlot *sl);
void gcs_sc_pad_tick(uint64_t now_ms);
void gcs_sc_pad_remove_all(void);

/* gc_stadiacast_rpc.c */
int  gcs_sc_rpc_on_app(int slot, const uint8_t *payload, size_t len, uint64_t now_ms);
void gcs_sc_rpc_tick(uint64_t now_ms);
void gcs_sc_rpc_reset_slot(int slot);
int  gcs_sc_rpc_send_display(int slot, uint32_t field, const uint8_t *body, size_t body_len);
/* DTLS application data of the game link (WireHeader2 still attached). */
int  gcs_sc_rpc_on_game_app(int slot, const uint8_t *payload, size_t len, uint64_t now_ms);
/* The game link is gone (closed or failed): back to the display link's input. */
void gcs_sc_rpc_game_ended(int slot, uint64_t now_ms);
/* An InputProtocolMessage on the game link's 0x66, in the framing the
 * controller uses there (RTP or bare). 1 if handed to DTLS. */
int  gcs_sc_game_send_input_proto(int slot, const uint8_t *msg, size_t len);

/* gc_stadiacast_link.c */
int  gcs_sc_link_open_slot(int slot, uint32_t peer_ip_be, uint16_t peer_port);
void gcs_sc_link_close_slot(int slot);
void gcs_sc_link_close_all(void);
void gcs_sc_link_tick(uint64_t now_ms);
int  gcs_sc_link_on_datagram(int slot, int is_game, const uint8_t *dgram, size_t len, uint64_t now_ms);
int  gcs_sc_link_send_display(int slot, const uint8_t *data, size_t len);
int  gcs_sc_link_send_game(int slot, const uint8_t *data, size_t len);
int  gcs_sc_link_connected(int slot);
int  gcs_sc_link_game_connected(int slot);
/* A new game-session offer: drop any old game link, store the offer, make
 * fresh game ICE credentials and forget the old game flow. 1 on success. */
int  gcs_sc_link_game_begin(int slot, const GcsSdpOffer *offer);
void gcs_sc_link_game_close(int slot);
/* Fresh ICE ufrag/password/tiebreaker for a new offer. 1 on success. */
int  gcs_sc_ice_new_credentials(GcsScSlot *sl);

/* gc_stadiacast_rumble.c */
void gcs_sc_rumble_tick(uint64_t now_ms);
void gcs_sc_rumble_test(int slot);   /* arm a short test pulse for the next tick */
int  gcs_sc_rumble_can_test(int slot);  /* 1 = the next tick would really send it */
void gcs_sc_rumble_reset_slot(int slot);

/* gc_stadiacast_discovery.c */
int  gcs_sc_slot_claim(const GcsRegisterRequest *req, uint32_t poll_ms);
int  gcs_sc_slot_by_token(const char *token);
int  gcs_sc_slot_tick(uint64_t now_ms);
int  gcs_sc_route(const char *method, const char *path,
                  const uint8_t *body, size_t body_len, int is_tls,
                  char *out, size_t cap, size_t *out_len, int *status);

/* gc_stadiacast_http_parse.c : pure HTTP string work, no sockets, no OpenSSL */
size_t gcs_sc_http_find(const uint8_t *b, size_t n, const char *s, size_t ln);
int    gcs_sc_http_ci_eq(const uint8_t *a, const char *s, size_t n);
int    gcs_sc_http_build_response(GcsScHttpConn *c, int st, const uint8_t *body, size_t n);
int    gcs_sc_http_parse_request(GcsScHttpConn *c, const uint8_t **body, size_t *blen);
short  gcs_sc_http_poll_events(int conn_index);

/* gc_stadiacast_http.c */
int  gcs_sc_http_init(void);
void gcs_sc_http_shutdown(void);
int  gcs_sc_http_accept(int is_tls);
void gcs_sc_http_on_event(int conn_index);
void gcs_sc_http_tick(uint64_t now_ms);
void gcs_sc_http_close_all(void);

/* gc_stadiacast_loop.c */
int  gcs_sc_loop_start(void);
void gcs_sc_loop_stop(void);

#ifdef __cplusplus
}
#endif
