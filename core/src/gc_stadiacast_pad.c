/* SPDX-License-Identifier: GPL-3.0-or-later */
/* StadiaCast pad: translates Stadia input reports into a pad_state and is the
 * ONLY module of this feature that talks to the virtual DualSense (vpad_*).
 * Every vpad_* call below is made with gcs_sc_lock() held. */

#include "gc_stadiacast_internal.h"

#include "bt/pad.h"
#include "bt/ps5_vpad.h"

/* ------------------------------------------------------------------ */
/* Buttons: Stadia bit -> ScePadData bit. Each bit is mapped on its own   */
/* because the dpad nibble is NOT in ScePadData order (up=0x10,          */
/* right=0x20, down=0x40, left=0x80).                                    */
/* ------------------------------------------------------------------ */

static uint32_t gcs_pad_buttons(uint32_t b)
{
    uint32_t out = 0;

    if (b & (1u << 12)) out |= PAD_CROSS;      /* A */
    if (b & (1u << 13)) out |= PAD_CIRCLE;     /* B */
    if (b & (1u << 14)) out |= PAD_SQUARE;     /* X */
    if (b & (1u << 15)) out |= PAD_TRIANGLE;   /* Y */

    if (b & (1u << 8))  out |= PAD_L1;
    if (b & (1u << 9))  out |= PAD_R1;
    if (b & (1u << 6))  out |= PAD_L3;
    if (b & (1u << 7))  out |= PAD_R3;

    /* Swapped on real hardware: the Stadia left (bit 5) button is the PS5
     * Create position and the right (bit 4) button is Options. */
    if (b & (1u << 5))  out |= PAD_CREATE;     /* left */
    if (b & (1u << 4))  out |= PAD_OPTIONS;    /* right */
    if (b & (1u << 16)) out |= PAD_PS;         /* Stadia button */

    if (b & (1u << 0))  out |= PAD_UP;
    if (b & (1u << 1))  out |= PAD_DOWN;
    if (b & (1u << 2))  out |= PAD_LEFT;
    if (b & (1u << 3))  out |= PAD_RIGHT;

    /* bit 10 (Assistant) is routed by cfg.assistant_map in the caller;
     * bit 11 (Capture) has no PS5 equivalent. */
    return out;
}

/* ------------------------------------------------------------------ */
/* Sticks: int32 -32768..32767 -> uint8 0..255, Y inverted (up is    */
/* negative for the pad, positive for Stadia).                        */
/* ------------------------------------------------------------------ */

static int32_t gcs_axis_clamp(int32_t v)
{
    if (v < -32768) return -32768;
    if (v > 32767) return 32767;
    return v;
}

static uint8_t gcs_axis_x(int32_t v)
{
    uint32_t u = (uint32_t)(gcs_axis_clamp(v) + 32768) >> 8;
    return (uint8_t)(u > 255u ? 255u : u);
}

static uint8_t gcs_axis_y(int32_t v)
{
    uint32_t u = (uint32_t)(32768 - gcs_axis_clamp(v)) >> 8;
    return (uint8_t)(u > 255u ? 255u : u);
}

/* Axis-aligned radial deadzone: if the larger deviation from centre is inside
 * the radius, both axes snap to centre. The remaining range is untouched, so
 * the mapping stays monotonic and simple. */
static void gcs_stick_deadzone(uint8_t *ax, uint8_t *ay, int dz)
{
    int dx = (int)*ax - 128;
    int dy = (int)*ay - 128;
    int ex = dx < 0 ? -dx : dx;
    int ey = dy < 0 ? -dy : dy;
    int mag = ex > ey ? ex : ey;

    if (mag <= dz) {
        *ax = 128;
        *ay = 128;
    }
}

static int gcs_pad_deadzone(void)
{
    int dz = (int)gcs_sc_rt()->cfg.deadzone;

    if (dz > 120) dz = 120;      /* never swallow the whole stick range */
    return dz;
}

void gcs_sc_input_apply(GcsScSlot *sl, const GcsInputReport *rep)
{
    uint32_t buttons;
    int dz;

    if (!sl || !rep) return;

    buttons = gcs_pad_buttons(rep->buttons);
    /* assistant_map: TOUCHPAD -> touchpad click. MUTE: pad_state has no mute
     * bit, so MUTE and NONE both leave the Assistant button unmapped. */
    if ((rep->buttons & (1u << 10)) &&
        gcs_sc_rt()->cfg.assistant_map == GC_STADIACAST_ASSISTANT_TOUCHPAD)
        buttons |= PAD_TOUCHPAD;
    if (rep->l2 > 30u) buttons |= PAD_L2;
    if (rep->r2 > 30u) buttons |= PAD_R2;

    pad_state_reset(&sl->pad);
    sl->pad.buttons = buttons;
    sl->pad.lx = gcs_axis_x(rep->lx);
    sl->pad.ly = gcs_axis_y(rep->ly);
    sl->pad.rx = gcs_axis_x(rep->rx);
    sl->pad.ry = gcs_axis_y(rep->ry);
    sl->pad.l2 = (uint8_t)(rep->l2 > 255u ? 255u : rep->l2);
    sl->pad.r2 = (uint8_t)(rep->r2 > 255u ? 255u : rep->r2);

    dz = gcs_pad_deadzone();
    gcs_stick_deadzone(&sl->pad.lx, &sl->pad.ly, dz);
    gcs_stick_deadzone(&sl->pad.rx, &sl->pad.ry, dz);

    /* A Stadia input report carries no motion, touch or battery state. */
    sl->pad.has_motion = 0;
    sl->pad.has_touch = 0;
    sl->pad.has_battery = 0;

    sl->last_input_ms = gcs_sc_now_ms();
    sl->input_fresh = 1;
}

void gcs_sc_input_neutral(GcsScSlot *sl)
{
    if (!sl) return;

    pad_state_reset(&sl->pad);
    sl->pad.l2 = 0;
    sl->pad.r2 = 0;
    sl->pad.has_motion = 0;
    sl->pad.has_touch = 0;
    sl->pad.has_battery = 0;
    sl->input_fresh = 0;
    /* vpad_update is deliberately not called here: that is the tick's job. */
}

/* ------------------------------------------------------------------ */
/* The vpad bridge state machine.                                     */
/* ------------------------------------------------------------------ */

void gcs_sc_pad_tick(uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    int i;

    if (!rt) return;

    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        GcsScSlot *sl = &rt->slots[i];
        int active;
        int live = 0;

        active = (sl->state >= GCS_SC_RPC_READY) && (sl->state < GCS_SC_CLOSING) &&
                 !sl->want_remove && gcs_sc_link_connected(i);

        if (active) {
            gcs_sc_lock();
            live = vpad_live(i);
            gcs_sc_unlock();
        }

        /* add: only for a slot that may hold a pad, and only once. vpad_add
         * reports whether the request was taken; a failure is retried on the
         * next tick because vpad_added stays 0. */
        if (active && !sl->vpad_added && sl->state >= GCS_SC_RPC_READY) {
            int ok;

            gcs_sc_lock();
            ok = vpad_add(i);
            gcs_sc_unlock();
            if (ok) {
                sl->vpad_added = 1;
                gcs_sc_lock();
                live = vpad_live(i);     /* a pad that is live now gets this tick's input */
                gcs_sc_unlock();
            }
        }

        /* update: a live pad and input, nothing else. The controller reports
         * input only when something changes (a held button or stick is silent),
         * so the last state is held while the peer itself is alive: any
         * traffic from it (its keepalive comes every 1.5 s) refreshes
         * last_rx_ms, and the link watchdog ends a silent peer. */
        if (live && sl->input_fresh) {
            /* now_ms can be a few ms older than last_rx_ms (same loop pass). */
            if (now_ms < sl->last_rx_ms ||
                (now_ms - sl->last_rx_ms) <= GCS_SC_WATCHDOG_MS) {
                gcs_sc_lock();
                vpad_update(i, &sl->pad);
                gcs_sc_unlock();
            } else {
                sl->input_fresh = 0;
            }
        }

        /* remove: only a pad we actually added, only when the slot stopped
         * qualifying (state left the range, or a removal was requested). */
        if (!active && sl->vpad_added) {
            if (sl->want_remove || sl->state <= GCS_SC_REGISTERED ||
                sl->state >= GCS_SC_CLOSING) {
                gcs_sc_lock();
                vpad_remove(i);
                gcs_sc_unlock();
                sl->vpad_added = 0;
            }
        }

        if (now_ms >= sl->pps_ms + 1000u) {
            sl->pps = (uint16_t)sl->pps_count;
            sl->pps_count = 0;
            sl->pps_ms = now_ms;
        }
    }

    gcs_sc_lock();
    vpad_poll((long)now_ms);
    gcs_sc_unlock();
}

void gcs_sc_pad_remove_all(void)
{
    GcsScRuntime *rt = gcs_sc_rt();
    int i;

    if (rt) {
        for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
            GcsScSlot *sl = &rt->slots[i];

            if (!sl->vpad_added) continue;

            gcs_sc_lock();
            vpad_remove(i);
            gcs_sc_unlock();
            sl->vpad_added = 0;
        }
    }

    gcs_sc_lock();
    vpad_poll((long)gcs_sc_now_ms());
    gcs_sc_unlock();
}
