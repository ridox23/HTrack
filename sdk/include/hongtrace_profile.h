/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef HONGTRACE_PROFILE_H
#define HONGTRACE_PROFILE_H

/* A producer-side helper; this is not a new kernel ABI. */
#include <time.h>

#include "hongtrace.h"

struct ht_span {
    ht_u64 started_ns;
    ht_u32 tag;
    ht_u32 active;
};
#define HT_SPAN_INIT { 0, 0, 0 }

static inline int ht_profile_now(ht_u64 *out)
{
    struct timespec ts;
    const ht_u64 ns_per_sec = UINT64_C(1000000000);

    if (!out) {
        errno = EINVAL;
        return -1;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -1;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L ||
        (ht_u64)ts.tv_sec > (UINT64_MAX - (ht_u64)ts.tv_nsec) / ns_per_sec) {
        errno = EOVERFLOW;
        return -1;
    }
    *out = (ht_u64)ts.tv_sec * ns_per_sec + (ht_u64)ts.tv_nsec;
    return 0;
}

/* A span is local to its caller. Use separate objects for overlapping spans. */
static inline int ht_span_begin(struct ht_span *span, ht_u32 tag)
{
    if (!span) {
        errno = EINVAL;
        return -1;
    }
    span->active = 0;
    if (ht_profile_now(&span->started_ns) < 0)
        return -1;
    span->tag = tag;
    span->active = 1;
    return 0;
}

/* Finish into one ordinary marker whose value is the elapsed nanoseconds. */
static inline int ht_span_end(struct ht_span *span, struct ht_marker *out)
{
    ht_u64 finish_ns;

    if (!span || !out || !span->active) {
        errno = EINVAL;
        return -1;
    }
    span->active = 0;
    if (ht_profile_now(&finish_ns) < 0)
        return -1;
    if (finish_ns < span->started_ns) {
        errno = ERANGE;
        return -1;
    }
    out->tag = span->tag;
    out->value = finish_ns - span->started_ns;
    out->reserved = 0;
    return 0;
}

/* Finish and offer one marker. A return of zero does not imply delivery. */
static inline int ht_span_publish(int writer_fd, struct ht_span *span)
{
    struct ht_marker marker;
    ssize_t processed;

    if (ht_span_end(span, &marker) < 0)
        return -1;
    processed = ht_publish(writer_fd, &marker, 1);
    if (processed != 1) {
        if (processed >= 0)
            errno = EIO;
        return -1;
    }
    return 0;
}

#endif
