// SPDX-License-Identifier: GPL-2.0-only
/*
 * hongcore ring reader: see ht_ring.h for why peek and retire are separate.
 *
 * Sequence accounting note: a record dropped because the ring was full still
 * consumed an "attempted" number, so the sequences that were stored have a
 * hole exactly where the drop happened. HT_EVENT_LOST is a stored record like
 * any other (it has its own sequence) and its `value` says how many records
 * that hole covers. The reader therefore accounts sequences for every record,
 * LOST included, and reports the hole and the explanation separately: equal
 * numbers mean "the driver told us", unequal numbers mean a real mystery.
 */
#include <errno.h>
#include <string.h>

#include "ht_ring.h"

void ht_ring_reader_init(struct ht_ring_reader *r)
{
    if (!r)
        return;
    memset(r, 0, sizeof(*r));
    r->mode = HT_RING_MODE_READ;
}

int ht_ring_reader_attach_mmap(struct ht_ring_reader *r, const void *mapping,
                               const struct ht_ring_map *map)
{
    if (!r || !mapping || !map)
        return -EINVAL;
    if (!map->capacity || !map->event_size)
        return -EINVAL;
    if (map->event_size != sizeof(struct ht_event))
        return -EINVAL; /* built against a different ABI: refuse rather than misread */
    if (map->data_offset < sizeof(struct ht_ring_view))
        return -EINVAL;
    if (map->length < map->data_offset + (uint64_t)map->capacity * map->event_size)
        return -EINVAL;

    r->mode = HT_RING_MODE_MMAP;
    r->view = (const struct ht_ring_view *)((const char *)mapping + map->view_offset);
    r->data = (const struct ht_event *)((const char *)mapping + map->data_offset);
    r->capacity = map->capacity;
    r->cursor = 0;
    r->pending = 0;
    return 0;
}

void ht_ring_reader_attach_read(struct ht_ring_reader *r, ht_ring_read_fn read_fn, void *arg)
{
    if (!r)
        return;
    r->mode = HT_RING_MODE_READ;
    r->view = NULL;
    r->data = NULL;
    r->capacity = 0;
    r->cursor = 0;
    r->pending = 0;
    r->read = read_fn;
    r->read_arg = arg;
}

uint32_t ht_ring_available(const struct ht_ring_reader *r)
{
    uint32_t queued;

    if (!r || r->mode != HT_RING_MODE_MMAP || !r->view)
        return 0;
    /* Acquire the field the window is derived from (published last). */
    queued = __atomic_load_n((uint32_t *)&r->view->queued, __ATOMIC_ACQUIRE);
    if (queued >= r->pending)
        return queued - r->pending;
    return 0; /* consumer and kernel disagree: report nothing, never wrap */
}

int ht_ring_peek(struct ht_ring_reader *r, struct ht_event *out, uint32_t max)
{
    uint32_t n, first;

    if (!r || !out || !max)
        return -EINVAL;
    if (max > HT_RING_READ_MAX)
        max = HT_RING_READ_MAX;

    if (r->mode == HT_RING_MODE_READ) {
        uint32_t got = 0;
        int rc;

        if (!r->read)
            return -EINVAL;
        rc = r->read(r->read_arg, out, max, &got);
        if (rc)
            return rc;
        if (got > max)
            return -EINVAL;
        r->st.peeked += got;
        return (int)got;
    }

    n = ht_ring_available(r);
    if (n > max)
        n = max;
    if (!n)
        return 0;

    first = r->capacity - r->cursor;
    if (first > n)
        first = n;
    memcpy(out, r->data + r->cursor, (size_t)first * sizeof(*out));
    if (n > first)
        memcpy(out + first, r->data, (size_t)(n - first) * sizeof(*out));
    r->cursor = (r->cursor + n) % r->capacity;
    r->pending += n;
    r->st.peeked += n;
    return (int)n;
}

uint32_t ht_ring_commit_pending(struct ht_ring_reader *r)
{
    uint32_t consumed = 0, queued = 0;

    if (!r || !r->pending)
        return 0;
    if (r->mode != HT_RING_MODE_MMAP) {
        r->pending = 0; /* read(2) already retired them */
        return 0;
    }
    if (!r->commit) {
        r->pending = 0;
        return 0;
    }
    if (r->commit(r->commit_arg, r->pending, &consumed, &queued) != 0) {
        /* Keep `pending`: the records are still in the mapping and still ours. */
        return 0;
    }
    if (consumed > r->pending)
        consumed = r->pending;
    r->pending -= consumed;
    r->st.committed += consumed;
    return consumed;
}

uint32_t ht_ring_account(struct ht_ring_reader *r, const struct ht_event *evs, uint32_t n)
{
    uint32_t i;

    if (!r || !evs)
        return 0;
    for (i = 0; i < n; ++i) {
        const struct ht_event *e = &evs[i];

        if (e->type == HT_EVENT_LOST) {
            ++r->st.lost_notices;
            r->st.lost_records += e->value;
        }
        if (!r->next_seq) {
            r->next_seq = e->sequence + 1;
            r->last_seq = e->sequence;
            continue;
        }
        if (e->sequence == r->last_seq) {
            ++r->st.duplicates;
            continue;
        }
        if (e->sequence > r->next_seq)
            r->st.sequence_gaps += e->sequence - r->next_seq;
        else if (e->sequence < r->next_seq)
            ++r->st.out_of_order;
        r->last_seq = e->sequence;
        r->next_seq = e->sequence + 1;
    }
    return n;
}