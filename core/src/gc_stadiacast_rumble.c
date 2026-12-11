/* SPDX-License-Identifier: GPL-3.0-or-later */
/* StadiaCast rumble: the console's requested pad_output (strong/weak) becomes a
 * GamepadVibrationMessage_V2 on the GAME link, nested five deep, sent on
 * WireHeader2 id 0x0066 in the framing the controller uses there (RTP or the
 * bare message, mirrored by rpc.c) and handed to link.c for DTLS.
 *
 * All pacing lives here, never in the slot:
 *   - a level change goes out at once,
 *   - an unchanged level is refreshed every GCS_SC_RUMBLE_REFRESH_MS,
 *   - GCS_SC_RUMBLE_WATCHDOG_MS after the console last updated its output the
 *     motors are explicitly zeroed, exactly once per lapse.
 *
 * sl->last_rumble_ms is owned by whoever fills sl->out: it is the arrival time
 * of the last OUTPUT UPDATE, not of our last send, so send pacing uses the
 * file-static s_last_send[] below and leaves that field alone. At most one
 * record per slot per tick; no allocation, no I/O, no vpad_*. */

#include "gc_stadiacast_internal.h"

/* Worst case for this nesting is well under 80 bytes; leave real headroom. */
#define GCS_SC_VIB_MAX 128u
/* 300 ms is long enough to feel, short enough to read as a deliberate test. */
#define GCS_SC_RUMBLE_TEST_MS 300u

static uint64_t s_last_send[GCS_SC_MAX_SLOTS];  /* 0 = never sent */
static uint8_t  s_zeroed[GCS_SC_MAX_SLOTS];     /* watchdog zero already sent */
static uint8_t  s_test_pending[GCS_SC_MAX_SLOTS];
static uint64_t s_test_end[GCS_SC_MAX_SLOTS];

/* A slot can only carry rumble once the RPC layer is up and the game link's
 * DTLS is connected; a slot on its way out is never fed again. */
static int sc_rumble_sendable(const GcsScSlot *sl)
{
    return sl->state >= GCS_SC_RPC_READY && sl->state < GCS_SC_CLOSING &&
           sl->game_link >= 0 && sl->game_state == GCS_SC_GAME_UP &&
           gcs_sc_link_game_connected(sl->slot);
}

void gcs_sc_rumble_test(int slot)
{
    if (slot < 0 || slot >= GCS_SC_MAX_SLOTS) return;
    /* The tick consumes this from the loop thread without the runtime lock. */
    __atomic_store_n(&s_test_pending[slot], 1, __ATOMIC_SEQ_CST);
}

/* True only when the next tick would really put this slot's pulse on the wire. */
int gcs_sc_rumble_can_test(int slot)
{
    GcsScRuntime *rt;
    int ok;

    if (slot < 0 || slot >= GCS_SC_MAX_SLOTS) return 0;
    gcs_sc_lock();
    rt = gcs_sc_rt();
    ok = (rt != NULL && rt->running && sc_rumble_sendable(&rt->slots[slot]));
    gcs_sc_unlock();
    return ok;
}

void gcs_sc_rumble_tick(uint64_t now_ms)
{
    GcsScRuntime *rt = gcs_sc_rt();
    uint8_t payload[GCS_SC_VIB_MAX];
    int i;

    if (rt == NULL) return;

    for (i = 0; i < GCS_SC_MAX_SLOTS; ++i) {
        GcsScSlot *sl = &rt->slots[i];
        uint32_t left, right;
        uint64_t baseline, seq, ts_us;
        size_t plen = 0;
        int force_zero = 0;
        int send = 0;
        int pulse = 0, pulse_end = 0;

        if (!sc_rumble_sendable(sl)) {
            /* A slot that cannot carry rumble must never keep an armed pulse:
             * the next controller to occupy this index would inherit it. */
            __atomic_store_n(&s_test_pending[i], 0, __ATOMIC_SEQ_CST);
            s_test_end[i] = 0;
            continue;
        }

        /* A test pulse overrides only what goes on the wire. sl->out and
         * sl->last_rumble_ms stay owned by the protocol layer, so a console
         * update during the pulse is neither clobbered nor lost and the
         * watchdog keeps measuring real OUTPUT UPDATE arrivals. */
        if (__atomic_exchange_n(&s_test_pending[i], 0, __ATOMIC_SEQ_CST))
            s_test_end[i] = now_ms + GCS_SC_RUMBLE_TEST_MS;
        pulse = (s_test_end[i] != 0);
        if (pulse && now_ms >= s_test_end[i]) {
            s_test_end[i] = 0;
            pulse = 0;
            pulse_end = 1;
        }

        /* 0..255 per motor -> 0..65535 in the wire message. */
        left  = (uint32_t)sl->out.strong * 257u;
        right = (uint32_t)sl->out.weak * 257u;
        if (pulse) { left = 255u * 257u; right = 255u * 257u; }

        if (pulse || pulse_end) {
            /* The pulse and the record that ends it are never silenced by the
             * watchdog, and the end record always reaches the wire. */
            if (pulse_end || (uint64_t)left != sl->rumble_left ||
                (uint64_t)right != sl->rumble_right) {
                send = 1;
                if (pulse_end && left == 0u && right == 0u) force_zero = 1;
            }
        } else if (now_ms >= sl->last_rumble_ms + (uint64_t)GCS_SC_RUMBLE_WATCHDOG_MS) {
            /* The console stopped updating its output: silence the motors
             * once, then stay quiet until a fresh update arrives. */
            if (s_zeroed[i]) continue;
            /* Nothing was ever written on this game link: the motors are
             * still, so there is nothing to silence. (A record now would also
             * go out before the controller's first input has shown which
             * 0x66 framing it uses.) */
            if (s_last_send[i] == 0 && sl->rumble_left == 0u && sl->rumble_right == 0u) {
                s_zeroed[i] = 1;
                continue;
            }
            left = 0;
            right = 0;
            force_zero = 1;      /* write both zero fields explicitly */
            send = 1;
        } else if ((uint64_t)left != sl->rumble_left ||
                   (uint64_t)right != sl->rumble_right) {
            send = 1;            /* the level moved: report it at once */
        } else if (!s_zeroed[i]) {
            /* Unchanged: refresh only so the pad's own timer stays fed. */
            baseline = s_last_send[i] != 0 ? s_last_send[i] : sl->last_rumble_ms;
            if (now_ms >= baseline + (uint64_t)GCS_SC_RUMBLE_REFRESH_MS) send = 1;
        }
        if (!send) continue;

        seq = sl->rumble_seq + 1u;    /* the first record of a slot carries 1 */
        ts_us = now_ms * 1000u;

        if (!gcs_vib_encode(payload, sizeof payload, &plen, sl->gamepad_id,
                            left, right, seq, ts_us, force_zero)) {
            gcs_sc_log("stadiacast slot %d: cannot encode vibration", i);
            continue;
        }
        /* gamepad_id 0 is legal: the reference sends it when the controller
         * never reported one. A failed send keeps the old levels so the next
         * tick retries the very same record. */
        if (!gcs_sc_game_send_input_proto(i, payload, plen)) continue;
        if (left != (uint32_t)sl->rumble_left || right != (uint32_t)sl->rumble_right)
            gcs_sc_log("stadiacast slot %d: rumble left=%u right=%u (series %llu)", i,
                       (unsigned)left, (unsigned)right, (unsigned long long)seq);

        sl->rumble_left  = left;
        sl->rumble_right = right;
        sl->rumble_seq   = seq;
        s_last_send[i]   = now_ms;

        if (force_zero) s_zeroed[i] = 1;          /* one zero per lapse */
        else if (left != 0u || right != 0u) s_zeroed[i] = 0;  /* re-arm */
    }
}

void gcs_sc_rumble_reset_slot(int slot)
{
    GcsScRuntime *rt;

    if (slot < 0 || slot >= GCS_SC_MAX_SLOTS) return;

    s_last_send[slot] = 0;
    s_zeroed[slot] = 0;
    s_test_pending[slot] = 0;
    s_test_end[slot] = 0;

    rt = gcs_sc_rt();
    if (rt == NULL) return;

    rt->slots[slot].rumble_left = 0;
    rt->slots[slot].rumble_right = 0;
    rt->slots[slot].rumble_seq = 0;
}
