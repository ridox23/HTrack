// SPDX-License-Identifier: GPL-2.0-only
/*
 * hongrt: see hongrt.h. This file runs inside somebody else's process, on the
 * hot path of a hooked function, so it is deliberately boring: no allocation,
 * no locks, no formatting, no syscalls. Every entry point is plain C that a
 * compiler cannot turn into something surprising.
 */
#include <stdint.h>

#include "hongrt.h"

#define HONGRT_EXPORT __attribute__((visibility("default"), noinline, used))

/* Written once by hongrt_init before any probe exists, read-only afterwards. */
static struct hong_ring *volatile g_ring;

HONGRT_EXPORT int hongrt_init(struct hong_ring *ring, uint32_t capacity)
{
    if (!ring || capacity == 0 || capacity > HONGRT_MAX_HITS)
        return -1;
    /* Prepare the header before publishing the pointer: a dispatcher that runs
     * between these two steps would otherwise read a half-built ring. */
    ring->magic = HONGRT_MAGIC;
    ring->capacity = capacity;
    __atomic_store_n(&ring->head, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&ring->tail, 0, __ATOMIC_RELAXED);
    ring->total = 0;
    ring->dropped = 0;
    g_ring = ring;
    return 0;
}

HONGRT_EXPORT int hongrt_set(uint32_t probe_id, uint32_t action, uint64_t retval)
{
    struct hong_ring *r = g_ring;

    if (!r || r->magic != HONGRT_MAGIC || probe_id == 0 || probe_id >= HONGRT_MAX_PROBES)
        return -1;
    if (action != HONGRT_ACTION_LOG && action != HONGRT_ACTION_RET)
        return -1;
    r->policy[probe_id].retval = retval;
    r->policy[probe_id].action = action;
    /* enabled last: a half-written policy must never be visible as enabled. */
    __atomic_store_n(&r->policy[probe_id].enabled, 1u, __ATOMIC_RELEASE);
    return 0;
}

HONGRT_EXPORT void hong_dispatch(uint32_t probe_id, struct hong_frame *frame)
{
    struct hong_ring *r = g_ring;
    struct hong_policy *pol;
    uint32_t head, next, tail;
    struct hong_hit *hit;

    if (!r || !frame || probe_id == 0 || probe_id >= HONGRT_MAX_PROBES)
        return;
    pol = &r->policy[probe_id];
    if (!__atomic_load_n(&pol->enabled, __ATOMIC_ACQUIRE))
        return;

    __atomic_add_fetch(&pol->hits, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&r->total, 1, __ATOMIC_RELAXED);

    /* Single producer (this process) and one consumer (the injector). A full
     * ring drops the record and counts it; blocking here would mean blocking
     * the target, which is exactly what this design exists to avoid. */
    head = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
    next = head + 1;
    tail = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    if (next - tail > r->capacity) {
        __atomic_add_fetch(&r->dropped, 1, __ATOMIC_RELAXED);
    } else {
        hit = &r->hits[head % r->capacity];
        hit->probe_id = probe_id;
        hit->action = pol->action;
        hit->seq = next;
        hit->ret_addr = frame->x30;
        hit->frame_ptr = frame->x29;
        /* Record the arguments *before* applying the policy: a ret hook that
         * overwrites x0 first would log its own replacement value as the
         * caller's argument, which is how "x0=1" showed up for calls that
         * passed 0x42. */
        hit->x[0] = frame->x0;
        hit->x[1] = frame->x1;
        hit->x[2] = frame->x2;
        hit->x[3] = frame->x3;
        hit->x[4] = frame->x4;
        hit->x[5] = frame->x5;
        hit->x[6] = frame->x6;
        hit->x[7] = frame->x7;
        __atomic_store_n(&r->head, next, __ATOMIC_RELEASE);
    }

    if (pol->action == HONGRT_ACTION_RET) {
        frame->x0 = pol->retval; /* the stub reloads x0 from here */
        frame->skip = 1;         /* and returns instead of running the body */
    }
}