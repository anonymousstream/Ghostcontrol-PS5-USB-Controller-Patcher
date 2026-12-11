/* SPDX-License-Identifier: GPL-3.0-or-later
 * Step 1 of STADIACAST-PS5-PLAN.md: does the console accept a virtual DualSense?
 *
 * Standalone ELF. Creates ONE virtual pad through the same vpad_* code the
 * service uses, then for 120 s (or until SIGTERM):
 *   - every 3 s presses Cross for 1 s (and Square 1 s later)
 *   - moves the left stick in a slow circle, right stick left/right
 *   - ramps L2 / R2 up and down
 * Log: /data/ghosttooth/vpad-probe.log (also notifications on screen).
 * Stop the Ghostcontrol service first so two programs do not own pad slots. */
#include "bt/ps5_vpad.h"
#include "bt/log.h"
#include "bt/util.h"

#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define LOG_PATH "/data/ghosttooth/vpad-probe.log"
#define RUN_MS   120000L

static volatile sig_atomic_t g_stop;
static void on_signal(int n) { (void)n; g_stop = 1; }

int main(void)
{
    (void)mkdir("/data/ghosttooth", 0755);
    (void)log_open(LOG_PATH);
    log_line("vpad probe start");
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    if (!vpad_init()) {
        log_line("vpad_init FAILED - virtual pads unavailable");
        notify("vpad probe: vpad_init failed (see %s)", LOG_PATH);
        (void)vpad_creds_restore();
        log_close();
        return 1;
    }
    log_line("vpad_init ok");
    if (!vpad_add(0)) {
        log_line("vpad_add(0) refused");
        notify("vpad probe: vpad_add refused");
        vpad_shutdown();
        (void)vpad_creds_restore();
        log_close();
        return 1;
    }
    notify("vpad probe: creating virtual DualSense. Pick the user / tap PS if asked.");

    long start = now_ms();
    long last_state = 0;
    int was_live = 0;
    while (!g_stop && now_ms() - start < RUN_MS) {
        long now = now_ms();
        vpad_poll(now);
        int live = vpad_live(0);
        if (live != was_live) {
            log_line("slot 0 live=%d at +%ldms", live, now - start);
            notify(live ? "vpad probe: virtual pad is live - watch for input"
                        : "vpad probe: virtual pad no longer live");
            was_live = live;
        }
        if (live && now - last_state >= 8) {
            double t = (double)(now - start) / 1000.0;
            long phase = (now - start) % 3000;
            pad_state st;
            pad_state_reset(&st);
            if (phase < 1000)                 st.buttons |= PAD_CROSS;
            else if (phase >= 1500 && phase < 2000) st.buttons |= PAD_SQUARE;
            st.lx = (uint8_t)(128 + 100 * sin(t * 2.0));
            st.ly = (uint8_t)(128 + 100 * cos(t * 2.0));
            st.rx = (uint8_t)(128 + 100 * sin(t * 0.7));
            st.l2 = (uint8_t)(127 + 127 * sin(t));
            st.r2 = (uint8_t)(127 - 127 * sin(t));
            if (st.l2 > 20) st.buttons |= PAD_L2;
            if (st.r2 > 20) st.buttons |= PAD_R2;
            vpad_update(0, &st);
            last_state = now;
        }
        usleep(4000);
    }
    log_line("vpad probe stopping");
    vpad_shutdown();
    (void)vpad_creds_restore();
    notify("vpad probe finished");
    log_line("vpad probe done");
    log_close();
    return 0;
}
