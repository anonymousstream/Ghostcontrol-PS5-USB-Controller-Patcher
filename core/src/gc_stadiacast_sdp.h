/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * WebRTC signaling in the controller's protobuf dialect, and the GMsg push
 * channel that carries it. Pure C11: no allocation, no I/O.
 *
 * Reference: stadiacast/src/stadiacast/signaling.py (build_answer,
 * candidate_message, bundle), stadiacast/docs/protocol.md sections 2-4, and
 * the schemas webrtc_sdp.proto / discovery_api.proto.
 *
 * The controller is the WebRTC offerer: DiscoverDisplayRequest.sdp_offer_bundle
 * (field 4) is a WebRtcSdpAndIceCandidates holding an RtcSdpOffer. The display
 * answers with its own bundle delivered as a GMsg (type 42, extension
 * 269197544), re-sent until the controller acks the message id.
 */

#define GCS_SDP_UFRAG_MAX   64u
#define GCS_SDP_PWD_MAX     128u
#define GCS_SDP_FMT_MAX     128u    /* raw RtcSdpVideoFormat / RtcSdpAudioFormat bytes */
#define GCS_SDP_HOST_PRIORITY 2130706431u   /* (126 << 24) | (65535 << 8) | 255 */
#define GCS_GMSG_TYPE_COMMAND 42u
#define GCS_GMSG_EXT_CONTROLLER_COMMAND 269197544u

/* What the receiver keeps from the controller's RtcSdpOffer. */
typedef struct {
    int      present;
    char     ice_ufrag[GCS_SDP_UFRAG_MAX];
    char     ice_password[GCS_SDP_PWD_MAX];
    int      raw_dtls;
    int      delayed_acks;
    int      use_rtp_timestamps;
    uint8_t  video_format[GCS_SDP_FMT_MAX];   /* the first H264/VP9 one, else the first */
    size_t   video_format_len;
    uint8_t  audio_format[GCS_SDP_FMT_MAX];   /* the first one */
    size_t   audio_format_len;
    char     cand_ip[40];                     /* first IPv4 candidate the controller offered */
    uint16_t cand_port;
} GcsSdpOffer;

/* Parse a serialized WebRtcSdpAndIceCandidates whose sdp is an SDP_OFFER.
 * 1 on success (out->present = 1), 0 if malformed or not an offer. */
int gcs_sdp_parse_offer_bundle(const uint8_t *data, size_t len, GcsSdpOffer *out);

/* DiscoverDisplayRequest: device_id (1) and sdp_offer_bundle (4). The bundle
 * pointer aliases the input. 1 on success, 0 malformed. */
typedef struct {
    char device_id[64];
    const uint8_t *sdp_bundle;
    size_t sdp_bundle_len;
} GcsDiscoverRequest;
int gcs_disc_parse_discover(const uint8_t *data, size_t len, GcsDiscoverRequest *out);

/* Answer bundle: WebRtcSdpAndIceCandidates{ sdp: SDP_ANSWER, ice_candidate:
 * [ one host candidate ip:port ] }. Echoes raw_dtls / delayed_acks /
 * use_rtp_timestamps and the chosen formats; answers without Boreal (the
 * stadiacast `live` preset's --boreal off). fingerprint is "sha-256 AA:BB:..".
 * 1 on success, 0 if it does not fit cap. */
int gcs_sdp_encode_answer_bundle(uint8_t *out, size_t cap, size_t *out_len,
                                 const GcsSdpOffer *offer,
                                 const char *ice_ufrag, const char *ice_password,
                                 const char *fingerprint, const char *build_number,
                                 const char *cand_ip, uint16_t cand_port);

/* A bare serialized RtcSdpOffer (the game session's InitializationRequest.offer).
 * 1 on success (out->present = 1), 0 if malformed or without ICE credentials. */
int gcs_sdp_parse_offer(const uint8_t *data, size_t len, GcsSdpOffer *out);

/* The game session's answer: StreamerResponse{ initialization{ answer:
 * RtcSdpAnswer bytes, candidate: RtcIceCandidate bytes } }, the same answer
 * fields as the display link's bundle. Refuses (0) strings over the
 * controller's limits: ufrag 7, password 31, fingerprint 127, ip 39. */
int gcs_sdp_encode_game_init_response(uint8_t *out, size_t cap, size_t *out_len,
                                      const GcsSdpOffer *offer,
                                      const char *ice_ufrag, const char *ice_password,
                                      const char *fingerprint, const char *build_number,
                                      const char *cand_ip, uint16_t cand_port);

/* GmsgPollRequest {subscription (1), last_message {id (1)} (2), ack (4)}. */
typedef struct {
    char     subscription[64];
    int      has_last_id;
    int64_t  last_id;
    int      ack;
} GcsGmsgPoll;
int gcs_gmsg_parse_poll(const uint8_t *data, size_t len, GcsGmsgPoll *out);

/* GmsgEnvelope{ message: GmsgMessage{ id, type = 42,
 *   [269197544]: ControllerCommand{ payload } } }. 1 on success. */
int gcs_gmsg_encode_command(uint8_t *out, size_t cap, size_t *out_len,
                            int64_t id, const uint8_t *payload, size_t payload_len);

#ifdef __cplusplus
}
#endif
