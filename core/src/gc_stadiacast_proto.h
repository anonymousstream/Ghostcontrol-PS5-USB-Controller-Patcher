/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * StadiaCast display-link wire format, protobuf and RPC helpers.
 * Pure C11: only <stddef.h> and <stdint.h>; no allocation, no I/O.
 */

/* WireHeader2: 8-byte record header, little-endian. */
#define GCS_WIRE_HEADER_LEN   8u

#define GCS_WIRE_ID_RTP       0x0066u   /* bare InputProtocolMessage / RTP on game link */
#define GCS_WIRE_ID_RPC_CTRL  0x0074u   /* controller -> display RpcMessage */
#define GCS_WIRE_ID_RPC_DISP  0x0075u   /* display -> controller RpcMessage */
#define GCS_WIRE_ID_RPC_GAME  0xFFFAu   /* game session only */

/* Pack payload into out. Returns total bytes written, or 0 on error. */
size_t gcs_wire_pack(uint16_t id, const uint8_t *payload, size_t payload_len,
                     uint8_t *out, size_t cap);

/* Parse one record. Returns 1 and fills outputs, 0 if malformed. */
int gcs_wire_parse(const uint8_t *rec, size_t rec_len, uint16_t *id,
                   const uint8_t **payload, size_t *payload_len);

/* Valid ids per controller: 1..0xFF, or 0xFFFE/0xFFFF. */
int gcs_wire_id_valid(uint16_t id);

/* ------------------------------------------------------------------ */
/* Protobuf writer                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int ok;
} GcsPbWriter;

typedef struct {
    size_t pos;
} GcsPbSub;

void gcs_pbw_init(GcsPbWriter *w, uint8_t *buf, size_t cap);
int  gcs_pbw_varint(GcsPbWriter *w, uint64_t v);
int  gcs_pbw_svarint(GcsPbWriter *w, int32_t v);
int  gcs_pbw_tag(GcsPbWriter *w, uint32_t field, uint32_t wire);
int  gcs_pbw_bytes(GcsPbWriter *w, uint32_t field, const void *data, size_t n);
int  gcs_pbw_string(GcsPbWriter *w, uint32_t field, const char *s);
int  gcs_pbw_uint(GcsPbWriter *w, uint32_t field, uint64_t v);
int  gcs_pbw_sint(GcsPbWriter *w, uint32_t field, int32_t v);
int  gcs_pbw_bool(GcsPbWriter *w, uint32_t field, int v);

/* Write tag, then a 5-byte padded varint placeholder; patch it at sub_end. */
int  gcs_pbw_sub_begin(GcsPbWriter *w, uint32_t field, GcsPbSub *sub);
int  gcs_pbw_sub_end(GcsPbWriter *w, const GcsPbSub *sub);

/* ------------------------------------------------------------------ */
/* Protobuf reader                                                     */
/* ------------------------------------------------------------------ */

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    int ok;
} GcsPbReader;

void gcs_pbr_init(GcsPbReader *r, const uint8_t *data, size_t len);
int  gcs_pbr_tag(GcsPbReader *r, uint32_t *field, uint32_t *wire);
int  gcs_pbr_varint(GcsPbReader *r, uint64_t *v);
int  gcs_pbr_svarint(GcsPbReader *r, int32_t *v);
int  gcs_pbr_bytes(GcsPbReader *r, const uint8_t **data, size_t *n);
int  gcs_pbr_skip(GcsPbReader *r, uint32_t wire);

/* ------------------------------------------------------------------ */
/* RpcMessage envelope                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t ticket;
    int      is_notification;   /* 1 if outer oneof was 3, else 0 */
    int      is_response;       /* 1 if outer oneof was 2 (code/payload as in encode_response) */
    uint32_t code;              /* response status code, 0 = OK */
    int      has_payload;
    const uint8_t *payload;     /* points into the input buffer */
    size_t   payload_len;
} GcsRpcIn;

/* Decode an RpcMessage. 1 on success, 0 malformed. */
int gcs_rpc_parse(const uint8_t *data, size_t len, GcsRpcIn *out);

/* Encode RpcMessage.response. code_ok != 0 omits code and error_message. */
int gcs_rpc_encode_response(uint8_t *out, size_t cap, size_t *out_len,
                            uint32_t ticket, int code_ok, int code_abs,
                            const char *error_message,
                            const uint8_t *payload, size_t payload_len);

/* ------------------------------------------------------------------ */
/* ControllerToDisplay.message3 input report                          */
/* ------------------------------------------------------------------ */

typedef struct {
    int      present;
    uint32_t buttons;
    int32_t  lx, ly, rx, ry;   /* -32768..32767, Y up = + */
    uint32_t l2, r2;           /* 0..255 */
} GcsInputReport;

/* Returns 1 if message3 was found and decoded, else 0. */
int gcs_input_parse(const uint8_t *ctd, size_t len, GcsInputReport *out);

/* ------------------------------------------------------------------ */
/* Input as RTP + InputProtocolMessage (WireHeader2 0x66)              */
/* ------------------------------------------------------------------ */

#define GCS_IN_BUTTONS 0x01u
#define GCS_IN_LX      0x02u
#define GCS_IN_LY      0x04u
#define GCS_IN_RX      0x08u
#define GCS_IN_RY      0x10u
#define GCS_IN_L2      0x20u
#define GCS_IN_R2      0x40u

typedef struct {
    int      has_series;        /* a series with a sequence_number was seen */
    uint64_t sequence_number;   /* to be acked */
    int      compressed;        /* compressed_series seen (not decoded) */
    uint32_t mask;             /* GCS_IN_* of the fields the series NAMED */
    GcsInputReport rep;        /* named fields, later messages win; others 0 */
} GcsInputProto;

/* Strip an RTP header (v2, CSRC, extension, padding). 0 if not RTP. */
int gcs_rtp_parse(const uint8_t *data, size_t len, const uint8_t **payload, size_t *payload_len);
int gcs_rtp_build(uint8_t *out, size_t cap, size_t *out_len, uint8_t pt, uint16_t seq,
                  uint32_t ts, uint32_t ssrc, int marker,
                  const uint8_t *payload, size_t payload_len);
/* InputProtocolMessage{input_message_series{gamepad_message_v2...}} -> out. 1 ok. */
int gcs_input_proto_parse(const uint8_t *data, size_t len, GcsInputProto *out);
/* InputProtocolMessage{4: ack_sequence_number} */
int gcs_input_ack_encode(uint8_t *out, size_t cap, size_t *out_len, uint64_t seq);

/* ------------------------------------------------------------------ */
/* GamepadVibrationMessage_V2 (game link, WireHeader2 0x66)           */
/* ------------------------------------------------------------------ */

/* Encode InputProtocolMessage{7:series{2,3,4:slim{10:fb{1:vib}}}}.
 * left/right are clamped to 0..65535; emit_zero_fields forces both. */
int gcs_vib_encode(uint8_t *out, size_t cap, size_t *out_len,
                   uint32_t gamepad_id, uint32_t left, uint32_t right,
                   uint64_t seq, uint64_t base_ts_us, int emit_zero_fields);

/* ------------------------------------------------------------------ */
/* HTTPS signaling (discovery_api.proto)                               */
/* ------------------------------------------------------------------ */

typedef struct {
    char   device_id[64];       /* truncated to 63 */
    char   cloud_device_id[64];
    uint32_t attempt_id;
    int    has_discovery;
    int    has_sdp_bundle;
    const uint8_t *sdp_bundle;  /* points into input */
    size_t sdp_bundle_len;
} GcsRegisterRequest;

int gcs_disc_encode_fw_check(uint8_t *out, size_t cap, size_t *out_len);

int gcs_disc_parse_register(const uint8_t *data, size_t len,
                            GcsRegisterRequest *out);

/* poll_interval_ms must be > 0; empty display_token omits the display oneof. */
int gcs_disc_encode_register_response(uint8_t *out, size_t cap, size_t *out_len,
                                      const char *registration_id,
                                      uint32_t poll_interval_ms,
                                      const char *registration_token,
                                      const char *display_id,
                                      const char *display_token);

/* display_token must be non-empty. */
int gcs_disc_encode_discover_response(uint8_t *out, size_t cap, size_t *out_len,
                                      const char *display_id,
                                      const char *display_token);

#ifdef __cplusplus
}
#endif
