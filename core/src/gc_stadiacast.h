/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GC_STADIACAST_MAX_CONTROLLERS 4

typedef enum {
    GC_STADIACAST_ASSISTANT_TOUCHPAD = 0,
    GC_STADIACAST_ASSISTANT_MUTE,
    GC_STADIACAST_ASSISTANT_NONE
} GcStadiacastAssistantMap;

typedef struct {
    int enabled;
    uint16_t http_port;
    uint16_t https_port;
    uint16_t ntp_port;
    uint16_t udp_base_port;
    unsigned max_controllers;
    GcStadiacastAssistantMap assistant_map;
    int rumble_enabled;
    unsigned deadzone;
} GcStadiacastConfig;

typedef struct {
    int active;
    char controller_id[64];
    uint16_t pps;
    uint32_t last_seen_ms;
    int state;                /* GcsScSlotState value, mirrored for status/UI */
} GcStadiacastSlotStatus;

typedef struct {
    int enabled;
    int running;
    char lan_ip[64];
    uint16_t http_port;
    uint16_t https_port;
    uint16_t ntp_port;
    uint16_t udp_base_port;
    int bind_errno;
    char bind_errstr[128];
    GcStadiacastSlotStatus slots[GC_STADIACAST_MAX_CONTROLLERS];
} GcStadiacastStatus;

int  gc_stadiacast_init(const GcStadiacastConfig *config);
void gc_stadiacast_close(void);
int  gc_stadiacast_start(void);
void gc_stadiacast_stop(void);
int  gc_stadiacast_is_running(void);

void gc_stadiacast_get_status(GcStadiacastStatus *status);
int  gc_stadiacast_set_enabled(int enabled);
int  gc_stadiacast_disconnect_slot(unsigned slot);
int  gc_stadiacast_test_rumble(unsigned slot);   /* 0 = armed, -1 = not ready */
const char *gc_stadiacast_slot_state_name(int state);  /* never NULL */

void gc_stadiacast_build_status_json(char *buf, size_t size);

#ifdef __cplusplus
}
#endif
