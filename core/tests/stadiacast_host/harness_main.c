/* SPDX-License-Identifier: GPL-3.0-or-later
 * Host harness: runs the StadiaCast receiver on high ports, logs to stderr.
 * usage: stadiacast_host [http_port https_port ntp_port udp_base] */
#include "gc_stadiacast.h"
#include "gc_log_sink.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop;
static void on_sig(int n) { (void)n; g_stop = 1; }
static void sink(const char *line) { fprintf(stderr, "[sc] %s\n", line); }

int main(int argc, char **argv)
{
    GcStadiacastConfig cfg = { .enabled = 1, .http_port = 8080, .https_port = 8443,
        .ntp_port = 8123, .udp_base_port = 30000, .max_controllers = 4,
        .assistant_map = GC_STADIACAST_ASSISTANT_TOUCHPAD, .rumble_enabled = 1, .deadzone = 0 };
    if (argc >= 5) {
        cfg.http_port = (uint16_t)atoi(argv[1]); cfg.https_port = (uint16_t)atoi(argv[2]);
        cfg.ntp_port = (uint16_t)atoi(argv[3]); cfg.udp_base_port = (uint16_t)atoi(argv[4]);
    }
    signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
    (void)sink; /* the receiver already logs to stderr itself */
    gc_stadiacast_init(&cfg);
    if (!gc_stadiacast_start()) { fprintf(stderr, "start failed\n"); return 1; }
    fprintf(stderr, "[harness] running: http=%u https=%u ntp=%u udp=%u\n",
            cfg.http_port, cfg.https_port, cfg.ntp_port, cfg.udp_base_port);
    /* HARNESS_RUMBLE=1: arm a 300 ms test pulse on slot 0 every 2 s, three in
     * all, once the game link can carry it (gc_stadiacast_test_rumble 0). */
    {
        int pulses = getenv("HARNESS_RUMBLE") ? 3 : 0, ticks = 0;
        while (!g_stop) {
            usleep(100000);
            if (pulses > 0 && ++ticks >= 20 && gc_stadiacast_test_rumble(0) == 0) {
                fprintf(stderr, "[harness] rumble test pulse armed on slot 0\n");
                pulses--;
                ticks = 0;
            }
        }
    }
    gc_stadiacast_stop();
    gc_stadiacast_close();
    return 0;
}
