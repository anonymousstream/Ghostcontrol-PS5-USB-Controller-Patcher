/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Start the DNS sinkhole/forwarder thread. Returns 0 when the listener is
 * active. Returns -1 when it is not: bind failure (e.g. EACCES on port 53) is
 * NOT fatal to the service, callers log and continue with gc_dns_active()==0. */
int  gc_dns_start(const char *lan_ip, const char *upstream);
void gc_dns_stop(void);          /* idempotent; safe when never started */
int  gc_dns_active(void);        /* 1 only while the socket is bound + thread runs */
const char *gc_dns_bind_error(void); /* "" when none; e.g. "bind udp 53 failed: ..." */

#ifdef __cplusplus
}
#endif
