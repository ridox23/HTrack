/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HONGTRACE_QUEUE_H
#define HONGTRACE_QUEUE_H

#include "hongtrace_uapi.h"
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

/* Internal FIFO. The caller owns storage (nonzero capacity) and serialization. */
struct ht_queue {
    struct ht_event *data;
    ht_u32 capacity;
    ht_u32 read_at;
    ht_u32 write_at;
    struct ht_stats stats;
    struct ht_marker_filter marker_filter;
    ht_u64 filtered;
    ht_u32 high_watermark;
};

static inline void ht_queue_init(struct ht_queue *q, struct ht_event *data,
                                 ht_u32 capacity)
{
    memset(q, 0, sizeof(*q));
    q->data = data;
    q->capacity = capacity;
}

static inline void ht_queue_snapshot(const struct ht_queue *q, ht_u64 now_ns,
                                     struct ht_snapshot *out)
{
    out->monotonic_ns = now_ns;
    out->next_sequence = q->stats.attempted + 1;
    out->attempted = q->stats.attempted;
    out->dropped = q->stats.dropped;
    out->delivered = q->stats.delivered;
    out->filtered = q->filtered;
    out->queued = q->stats.queued;
    out->high_watermark = q->high_watermark;
}

static inline int ht_queue_offer(struct ht_queue *q, const struct ht_event *e)
{
    if (q->marker_filter.mask && e->type == HT_EVENT_MARKER &&
        (e->tag & q->marker_filter.mask) != q->marker_filter.value) {
        ++q->filtered;
        return 0;
    }
    ++q->stats.attempted;
    if (q->stats.queued == q->capacity) {
        ++q->stats.dropped;
        return 0;
    }
    q->data[q->write_at] = *e;
    q->data[q->write_at].sequence = q->stats.attempted;
    if (++q->write_at == q->capacity)
        q->write_at = 0;
    if (++q->stats.queued > q->high_watermark)
        q->high_watermark = q->stats.queued;
    return 1;
}

/* Separate peek/consume keeps records intact if the userspace copy fails. */
static inline ht_u32 ht_queue_peek(const struct ht_queue *q, struct ht_event *out,
                                   ht_u32 limit)
{
    ht_u32 n = q->stats.queued < limit ? q->stats.queued : limit;
    ht_u32 first = q->capacity - q->read_at;

    if (first > n)
        first = n;
    if (first)
        memcpy(out, q->data + q->read_at, first * sizeof(*out));
    if (n > first)
        memcpy(out + first, q->data, (n - first) * sizeof(*out));
    return n;
}

/* n is the previously peeked count; only one consumer may peek/consume. */
static inline void ht_queue_consume(struct ht_queue *q, ht_u32 n)
{
    ht_u32 to_end = q->capacity - q->read_at;

    q->read_at = n < to_end ? q->read_at + n : n - to_end;
    q->stats.queued -= n;
    q->stats.delivered += n;
}

#endif
