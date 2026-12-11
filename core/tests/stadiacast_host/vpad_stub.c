/* SPDX-License-Identifier: GPL-3.0-or-later
 * Host-harness stand-in for bt/ps5_vpad.c: logs every call, always "succeeds". */
#include "bt/ps5_vpad.h"
#include <stdio.h>
#include <string.h>

static int s_live[4];
static uint32_t s_last_buttons[4];
static unsigned long s_updates[4];

#define VLOG(...) do { fprintf(stderr, "[vpad] " __VA_ARGS__); fputc('\n', stderr); } while (0)

int  vpad_init(void) { VLOG("init"); return 1; }
int  vpad_add(int slot) { VLOG("ADD slot=%d", slot); if (slot >= 0 && slot < 4) s_live[slot] = 1; return 1; }
void vpad_poll(long now) { (void)now; }
void vpad_shutdown(void) { VLOG("shutdown"); }
const char *vpad_release_blocker(void) { return NULL; }
int  vpad_shutdown_checked(void) { return 0; }
int  vpad_live(int slot) { return slot >= 0 && slot < 4 && s_live[slot]; }
void vpad_update(int slot, const pad_state *st)
{
    if (slot < 0 || slot >= 4) return;
    s_updates[slot]++;
    if (st->buttons != s_last_buttons[slot] || s_updates[slot] == 1)
        VLOG("UPDATE slot=%d #%lu buttons=0x%08x lx=%u ly=%u rx=%u ry=%u l2=%u r2=%u",
             slot, s_updates[slot], (unsigned)st->buttons, st->lx, st->ly, st->rx, st->ry, st->l2, st->r2);
    s_last_buttons[slot] = st->buttons;
}
void vpad_remove(int slot) { VLOG("REMOVE slot=%d", slot); if (slot >= 0 && slot < 4) s_live[slot] = 0; }
int  vpad_read_physical(uint32_t *b) { (void)b; return 0; }
int32_t vpad_physical_error(void) { return 0; }
void vpad_close_physical(void) {}
int  vpad_creds_restore(void) { return 1; }
int  vpad_creds_raise(void) { return 1; }
void notify(const char *fmt, ...) { (void)fmt; }
int32_t vpad_choose_user(const int32_t l[4], int32_t i, int32_t f, const char *w) { (void)l; (void)i; (void)f; (void)w; return 1; }

/* The receiver's real SNI check (renamed at build time, see Makefile) blocks
 * play.googleapis.com with a TLS alert. The fake controller's boot sequence
 * does not expect that, so the harness lets it through unless
 * HARNESS_BLOCK_CLEARCUT is set. */
#include <stdlib.h>
int gcs_tls_sni_is_blocked_orig(const char *host);
int gcs_tls_sni_is_blocked(const char *host)
{
    return getenv("HARNESS_BLOCK_CLEARCUT") ? gcs_tls_sni_is_blocked_orig(host) : 0;
}

/* The address the receiver puts in its ICE candidate. The fake controller runs
 * on this PC, so loopback unless HARNESS_LAN_IP names another; the real
 * lookup (renamed at build time) is used when HARNESS_LAN_IP=auto. */
#include <stdio.h>
int gcs_sc_lan_ip_orig(char *out, size_t cap);
int gcs_sc_lan_ip(char *out, size_t cap)
{
    const char *ip = getenv("HARNESS_LAN_IP");
    if (ip && strcmp(ip, "auto") == 0) return gcs_sc_lan_ip_orig(out, cap);
    snprintf(out, cap, "%s", ip && ip[0] ? ip : "127.0.0.1");
    return 0;
}
