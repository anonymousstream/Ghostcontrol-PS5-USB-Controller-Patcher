/* SPDX-License-Identifier: GPL-3.0-or-later */

#include "gc_log_sink.h"

#include <stddef.h>

/* The sink itself must be thread-safe; callers may emit from any thread. */
static GcLogSinkFn s_fn;

void gc_log_sink_set(GcLogSinkFn fn)
{
    s_fn = fn;
}

void gc_log_sink_emit(const char *line)
{
    if (line == NULL)
        return;
    if (s_fn == NULL)
        return;
    s_fn(line);
}
