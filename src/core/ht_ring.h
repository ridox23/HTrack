// SPDX-License-Identifier: GPL-2.0-only
#ifndef HT_RING_H
#define HT_RING_H

/*
 * hongcore: consuming a session ring without caring how it arrives.
 *
 * ABI 2.4 can hand the same ring to the client two ways:
 *
 *   HT_RING_MODE_MMAP  the ring is mapped read-only; events are copied out of
 *                      the mapping and retired with HT_IOC_RING_CONSUME;
 *   HT_RING_MODE_READ  the 2.3 path: read(2) returns at most HT_BATCH_MAX
 *                      records and retires them itself.
 *
 * Both are the same state machine here, because both are peek-then-retire: a
 * short copy must never silently drop records, so the retire step is explicit.
 * The transport (ioctl / read) is a function pointer, which keeps this file
 * free of POSIX and kernel headers and lets the tests drive it with a fake
 * ring, including the wrap-around and the overflow notices.
 *
 * Sequence accounting is deliberately separate from HT_EVENT_LOST accounting:
 * a gap in `sequence` with no LOST notice means the producer lost a record the
 * driver did not admit to, and a LOST notice without a gap means the notification
 * arrived before the hole did. Conflating the two is how "we lost nothing"
 * reports get written.
 */

#include <stddef.h>
#include <stdint.h>

#include "hongtrace_uapi.h"

#define HT_RING_READ_MAX HT_BATCH_MAX

#define HT_RING_MODE_READ 0
#define HT_RING_MODE_MMAP 1

struct ht_ring_stats {
    uint64_t peeked;
    uint64_t committed;
    uint64_t lost_records; /* sum of HT_EVENT_LOST.value */
    uint64_t lost_notices; /* number of HT_EVENT_LOST records seen */
    uint64_t sequence_gaps; /* sequence numbers missing, not counting LOST */
    uint64_t duplicates;
    uint64_t out_of_order;
};

/* Retire `n` records. Returns 0 on success and fills what the kernel did. */
typedef int (*ht_ring_commit_fn)(void *arg, uint32_t n, uint32_t *consumed, uint32_t *queued);

/* Pull up to `max` records into `out`. Returns 0 on success, -1 on error. */
typedef int (*ht_ring_read_fn)(void *arg, struct ht_event *out, uint32_t max, uint32_t *got);

struct ht_ring_reader {
    int mode;
    /* HT_RING_MODE_MMAP */
    const struct ht_ring_view *view;
    const struct ht_event *data;
    uint32_t capacity;
    uint32_t cursor;  /* next slot to copy from the mapping */
    uint32_t pending; /* copied but not yet retired */
    /* transport */
    ht_ring_commit_fn commit;
    void *commit_arg;
    ht_ring_read_fn read;
    void *read_arg;
    /* accounting */
    uint64_t next_seq; /* 0 = not primed */
    uint64_t last_seq;
    struct ht_ring_stats st;
};

void ht_ring_reader_init(struct ht_ring_reader *r);

/* Attach a mapping produced by HT_IOC_RING_MAP + mmap(2). */
int ht_ring_reader_attach_mmap(struct ht_ring_reader *r, const void *mapping,
                               const struct ht_ring_map *map);

/* Attach the read(2) transport (2.3 compatibility path). */
void ht_ring_reader_attach_read(struct ht_ring_reader *r, ht_ring_read_fn read_fn,
                                void *arg);

/* Records the mapping says are queued and not yet taken by this reader. */
uint32_t ht_ring_available(const struct ht_ring_reader *r);

/*
 * Copy up to `max` records into `out`. In mmap mode this reads the mapping
 * (no syscall); in read mode it calls the transport. Returns the count copied,
 * or a negative errno. Copied records stay queued until ht_ring_commit_pending.
 */
int ht_ring_peek(struct ht_ring_reader *r, struct ht_event *out, uint32_t max);

/* Retire everything copied by the last peek(s). Returns records retired. */
uint32_t ht_ring_commit_pending(struct ht_ring_reader *r);

/* Update sequence/loss accounting for `n` records. Returns records examined. */
uint32_t ht_ring_account(struct ht_ring_reader *r, const struct ht_event *evs, uint32_t n);

#endif