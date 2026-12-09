/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Stadiacast keystone: runtime singleton, recursive runtime lock, log sink, clock and the
 * nine public entry points. No sockets, no OpenSSL, no vpad_* calls: those hide behind the
 * four gcs_sc_* hooks linked here, which keeps this file host-testable. */
#include "gc_stadiacast.h"
#include "gc_stadiacast_internal.h"
#include "gc_log_sink.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static GcsScRuntime g_rt;                      /* zero-initialised static */
GcsScRuntime *gcs_sc_rt(void) { return &g_rt; }

/* Recursive: pad.c may re-enter while holding it (mirrors gc_service_inject.c:110-124);
 * if init fails, lock/unlock degrade to no-ops rather than crashing. */
static pthread_once_t s_mu_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t s_mu;
static int s_mu_ready;
static void s_mu_init(void)
{
    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) return;
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) == 0 &&
        pthread_mutex_init(&s_mu, &attr) == 0) s_mu_ready = 1;
    pthread_mutexattr_destroy(&attr);
}

void gcs_sc_lock(void)
{
    if (pthread_once(&s_mu_once, s_mu_init) != 0) return;
    if (s_mu_ready) pthread_mutex_lock(&s_mu);
}

void gcs_sc_unlock(void) { if (s_mu_ready) pthread_mutex_unlock(&s_mu); }

uint64_t gcs_sc_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
uint64_t gcs_sc_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

/* Plain stderr sink (linking gc_main.c would drag its globals in): prefix "[StadiaCast] ". */
void gcs_sc_log(const char *fmt, ...)
{
    char buf[256];
    char line[300];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    buf[sizeof buf - 1] = '\0';
    (void)snprintf(line, sizeof line, "[StadiaCast] %s", buf);
    (void)fprintf(stderr, "%s\n", line);
    gc_log_sink_emit(line);
}

/* Normalise in place; a zeroed config (the NULL case) becomes 80/443/123/40000, 4 slots. */
static void s_cfg_normalise(GcStadiacastConfig *c)
{
    if (c->http_port == 0) c->http_port = 80;
    if (c->https_port == 0) c->https_port = 443;
    if (c->ntp_port == 0) c->ntp_port = 123;
    if (c->udp_base_port == 0) c->udp_base_port = 40000;
    if (c->max_controllers == 0) c->max_controllers = GCS_SC_MAX_SLOTS;
    if (c->max_controllers > GCS_SC_MAX_SLOTS) c->max_controllers = GCS_SC_MAX_SLOTS;
    if (c->deadzone > 120) c->deadzone = 120;
}

/* Idempotent: re-running resets all slot and conn state. Call before start. */
int gc_stadiacast_init(const GcStadiacastConfig *config)
{
    int i, c;
    if (config != NULL) g_rt.cfg = *config;
    else memset(&g_rt.cfg, 0, sizeof g_rt.cfg);   /* normalise fills defaults */
    s_cfg_normalise(&g_rt.cfg);

    g_rt.initialized = 1;
    g_rt.running = 0;
    g_rt.stopping = 0;
    g_rt.bind_errno = 0;
    g_rt.bind_errstr[0] = '\0';
    g_rt.lan_ip[0] = '\0';
    g_rt.http_fd = g_rt.https_fd = g_rt.ntp_fd = -1;
    g_rt.wake_rd = g_rt.wake_wr = -1;
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        GcsScSlot *sl = &g_rt.slots[i];
        /* memset clears want_remove, vpad_added, controller_state_ok, input_fresh. */
        memset(sl, 0, sizeof *sl);
        sl->slot = i;
        sl->state = GCS_SC_FREE;
        /* MUST be -1 not 0, or link.c aliases slot zero's link for every slot. */
        sl->disp_link = -1;
        sl->game_link = -1;
        g_rt.udp_disp[i] = -1;
        g_rt.udp_game[i] = -1;
    }
    for (c = 0; c < GCS_SC_HTTP_MAX_CONNS; ++c) {
        memset(&g_rt.conns[c], 0, sizeof g_rt.conns[c]);
        g_rt.conns[c].state = GCS_SC_HCL_FREE;
    }
    return 1;
}
int gc_stadiacast_start(void)
{
    if (!g_rt.initialized) {
        gcs_sc_log("stadiacast: start requested before init");
        return 0;
    }
    if (!g_rt.cfg.enabled) {
        gcs_sc_log("stadiacast: start requested while disabled");
        return 0;
    }
    return gcs_sc_loop_start();   /* loop_start sets running itself on success */
}
void gc_stadiacast_stop(void)
{
    if (!g_rt.running) return;
    gcs_sc_loop_stop();        /* joins the thread, closes fds, frees TLS ctx */
    gcs_sc_pad_remove_all();   /* safe now: the poll thread is joined */
    g_rt.running = 0;
}
void gc_stadiacast_close(void)
{
    if (g_rt.running) gc_stadiacast_stop();
    gcs_sc_pad_remove_all();   /* idempotent; covers the not-running case */
    g_rt.initialized = 0;
}

int gc_stadiacast_is_running(void) { return g_rt.running; }
int gc_stadiacast_set_enabled(int enabled)
{
    gcs_sc_lock();
    g_rt.cfg.enabled = enabled ? 1 : 0;
    gcs_sc_unlock();
    if (enabled) {
        if (!g_rt.initialized) return 0;
        return gc_stadiacast_start();
    }
    gc_stadiacast_stop();
    return 1;
}
/* Marks the slot for reaping on the next pad tick, so vpad teardown runs off-thread. */
int gc_stadiacast_disconnect_slot(unsigned slot)
{
    GcsScSlot *sl;
    if (slot >= (unsigned)GCS_SC_MAX_SLOTS) return 0;
    gcs_sc_lock();
    sl = &g_rt.slots[slot];
    if (sl->state == GCS_SC_FREE) {
        gcs_sc_unlock();
        return 0;
    }
    sl->want_remove = 1;
    if (sl->state < GCS_SC_CLOSING) sl->state = GCS_SC_CLOSING;
    gcs_sc_unlock();
    gcs_sc_wake_signal();      /* prompt removal, not the next poll timeout */
    return 1;
}
const char *gc_stadiacast_slot_state_name(int state)
{
    switch (state) {
    case GCS_SC_FREE:      return "EMPTY";
    case GCS_SC_REGISTERED:return "HTTPS_REGISTERED";
    case GCS_SC_DTLS_UP:   return "DTLS_UP";
    case GCS_SC_RPC_READY: return "RPC_READY";
    case GCS_SC_STREAMING: return "STREAMING";
    case GCS_SC_CLOSING:   return "CLOSING";
    case GCS_SC_FAILED:    return "FAILED";
    default:               return "UNKNOWN";
    }
}
int gc_stadiacast_test_rumble(unsigned slot)
{
    if (slot >= GC_STADIACAST_MAX_CONTROLLERS) return -1;
    if (!gcs_sc_rumble_can_test((int)slot)) return -1;
    gcs_sc_rumble_test((int)slot);
    return 0;
}
/* last_seen_ms is an AGE (ms since last datagram), not a timestamp; uint32 caps ~49 days. */
void gc_stadiacast_get_status(GcStadiacastStatus *status)
{
    uint64_t now;
    int i;
    if (status == NULL) return;
    memset(status, 0, sizeof *status);
    gcs_sc_lock();
    status->enabled = g_rt.cfg.enabled ? 1 : 0;
    status->running = g_rt.running ? 1 : 0;
    snprintf(status->lan_ip, sizeof status->lan_ip, "%s", g_rt.lan_ip);
    status->http_port = g_rt.cfg.http_port;
    status->https_port = g_rt.cfg.https_port;
    status->ntp_port = g_rt.cfg.ntp_port;
    status->udp_base_port = g_rt.cfg.udp_base_port;
    status->bind_errno = g_rt.bind_errno;
    snprintf(status->bind_errstr, sizeof status->bind_errstr, "%s", g_rt.bind_errstr);
    now = gcs_sc_now_ms();
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        const GcsScSlot *sl = &g_rt.slots[i];
        GcStadiacastSlotStatus *o = &status->slots[i];
        int live = (sl->state >= GCS_SC_REGISTERED && sl->state < GCS_SC_CLOSING);
        o->active = live;
        o->state = (int)sl->state;
        o->pps = sl->pps;
        snprintf(o->controller_id, sizeof o->controller_id, "%s", sl->device_id);
        o->last_seen_ms = (live && sl->last_rx_ms != 0 && now >= sl->last_rx_ms)
                          ? (uint32_t)(now - sl->last_rx_ms) : 0u;
    }
    gcs_sc_unlock();
}
/* dest-first escape, same rules as gc_notify.c:39. 0 ok (NUL placed), -1 cannot fit. */
static int s_json_esc(char *out, size_t cap, const char *in)
{
    size_t used = 0;
    if (out == NULL || cap == 0) return -1;
    if (in == NULL) in = "";
    for (const unsigned char *p = (const unsigned char *)in; *p; ++p) {
        const char *esc = NULL;
        switch (*p) {
        case '"':  esc = "\\\""; break;
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n";  break;
        case '\r': esc = "\\r";  break;
        case '\t': esc = "\\t";  break;
        default: break;
        }
        if (esc != NULL) {
            size_t n = strlen(esc);
            if (used + n >= cap) return -1;
            memcpy(out + used, esc, n);
            used += n;
        } else if (*p < 0x20) {
            if (used + 6 >= cap) return -1;
            if (snprintf(out + used, cap - used, "\\u%04x", (unsigned)*p) != 6)
                return -1;
            used += 6;
        } else {
            if (used + 1 >= cap) return -1;
            out[used++] = (char)*p;
        }
    }
    out[used] = '\0';
    return 0;
}
/* Bounded append: once ok drops nothing more is written and used pins to cap - 1 (NUL fits). */
typedef struct { char *buf; size_t cap, used; int ok; } ScJson;
static void s_jcat(ScJson *j, const char *fmt, ...)
{
    va_list ap;
    int n;
    if (!j->ok) return;
    va_start(ap, fmt);
    n = vsnprintf(j->buf + j->used, j->cap - j->used, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= j->cap - j->used) {
        j->used = j->cap - 1;
        j->ok = 0;
        return;
    }
    j->used += (size_t)n;
}
/* Appends a "key":"escaped value" pair; esc[800] covers 6 * 127 + NUL. */
static void s_jstr(ScJson *j, const char *key, const char *val)
{
    char esc[800];
    if (!j->ok) return;
    if (s_json_esc(esc, sizeof esc, val) != 0) {
        j->used = j->cap - 1;
        j->ok = 0;
        return;
    }
    s_jcat(j, "\"%s\":\"%s\"", key, esc);
}
/* Step 4 UI contract: key names/order fixed. Snapshot first, format outside the lock. */
void gc_stadiacast_build_status_json(char *buf, size_t size)
{
    GcStadiacastStatus st;
    ScJson j;
    int i;
    if (buf == NULL || size == 0) return;
    gc_stadiacast_get_status(&st);          /* takes the lock for us */
    j.buf = buf;
    j.cap = size;
    j.used = 0;
    j.ok = 1;
    s_jcat(&j, "{\"enabled\":%d,\"running\":%d,", st.enabled, st.running);
    s_jstr(&j, "lan_ip", st.lan_ip);
    s_jcat(&j, ",\"http_port\":%u,\"https_port\":%u,\"ntp_port\":%u,"
               "\"udp_base_port\":%u,\"bind_errno\":%d,",
           (unsigned)st.http_port, (unsigned)st.https_port,
           (unsigned)st.ntp_port, (unsigned)st.udp_base_port, st.bind_errno);
    s_jstr(&j, "bind_errstr", st.bind_errstr);
    s_jcat(&j, ",\"slots\":[");
    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        const GcStadiacastSlotStatus *s = &st.slots[i];
        s_jcat(&j, "%s{\"active\":%d,", i ? "," : "", s->active ? 1 : 0);
        s_jstr(&j, "controller_id", s->controller_id);
        s_jcat(&j, ",\"pps\":%u,\"last_seen_ms\":%lu}",
               (unsigned)s->pps, (unsigned long)s->last_seen_ms);
    }
    s_jcat(&j, "]}");
    buf[j.used] = '\0';   /* always within size: truncation leaves a valid prefix */
}
