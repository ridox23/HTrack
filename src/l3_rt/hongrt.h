// SPDX-License-Identifier: GPL-2.0-only
#ifndef HONGRT_H
#define HONGRT_H

/*
 * hongrt: the in-process half of the inline hook engine.
 *
 * The stub emitted by rt/hook_plan.c ends in `blr` to a host function with the
 * signature (probe_id, frame*). That host function lives here, inside the
 * target process, and does exactly three things: apply the per-probe policy,
 * append a hit record to a ring that the injector reads from outside, and
 * return. No allocation, no locking, no libc call on the hot path - it runs
 * between a target function's prologue and its body.
 *
 * The ring lives in memory the injector allocated in the target (one mmap'ed
 * page range) and passed to hongrt_init(), so the injector can read hits with
 * the same primitive it used to write the patch: no socket, no thread, no
 * debugger round-trip per hit.
 */

#include <stdint.h>

#define HONGRT_MAGIC 0x48545231u /* "HTR1" */
#define HONGRT_MAX_HITS 4096u
#define HONGRT_MAX_PROBES 64u

#define HONGRT_ACTION_LOG 0u
#define HONGRT_ACTION_RET 1u

/* The frame the stub hands over. Layout is fixed by rt/hook_plan.h. */
struct hong_frame {
    uint64_t x29, x30;                       /* 0x00 */
    uint64_t x0, x1, x2, x3, x4, x5, x6, x7; /* 0x10 .. 0x48 */
    uint64_t x8;                             /* 0x50 */
    uint64_t skip;                           /* 0x58: non-zero = return now */
};

struct hong_hit {
    uint32_t probe_id;
    uint32_t action;
    uint64_t seq;
    uint64_t ret_addr; /* x30 at entry: who called the hooked function */
    uint64_t frame_ptr;
    uint64_t x[8]; /* x0..x7 as they were at entry */
};

struct hong_policy {
    uint32_t action;
    uint32_t enabled;
    uint64_t retval; /* written to x0 before the stub restores registers */
    uint64_t hits;
};

struct hong_ring {
    uint32_t magic;
    uint32_t capacity;
    uint64_t total;
    uint64_t dropped;
    struct hong_policy policy[HONGRT_MAX_PROBES];
    /* Producer writes head, consumer writes tail; both are plain indices. */
    uint32_t head;
    uint32_t tail;
    uint32_t pad0;
    uint32_t pad1;
    struct hong_hit hits[HONGRT_MAX_HITS];
};

/*
 * Exported entry points, resolved by the injector through dlsym:
 *   hongrt_init  attach the ring, called once after dlopen
 *   hongrt_set   declare what a probe id should do
 *   hong_dispatch  called by the stub, never by a human
 */
int hongrt_init(struct hong_ring *ring, uint32_t capacity);
int hongrt_set(uint32_t probe_id, uint32_t action, uint64_t retval);
void hong_dispatch(uint32_t probe_id, struct hong_frame *frame);

#endif