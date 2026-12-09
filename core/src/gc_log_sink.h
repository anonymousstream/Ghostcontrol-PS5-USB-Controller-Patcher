/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*GcLogSinkFn)(const char *line);
void gc_log_sink_set(GcLogSinkFn fn);   /* NULL clears the sink */
void gc_log_sink_emit(const char *line); /* no-op if sink unset or line NULL */

#ifdef __cplusplus
}
#endif
