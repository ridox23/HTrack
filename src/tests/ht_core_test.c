// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tests for hongcore's ring reader: the state machine that turns a mapped ring
 * or a read(2) transport into events plus honest loss accounting.
 *
 * The fake ring below is the same shape the driver hands out in 2.4 (view page
 * followed by the event array), so a change in the layout or in the
 * peek/commit split breaks these tests before it breaks a device run.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ht_ring.h"

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

#define CAP 8u

struct fake_ring {
    struct ht_ring_view view;
    struct ht_event data[CAP];
};

static struct fake_ring ring;
static struct ht_event staged[HT_RING_READ_MAX];

static void producer_add(struct fake_ring *r, uint64_t *seq, uint32_t n, uint32_t type,
                         uint64_t value)
{
    uint32_t i;

    for (i = 0; i < n; ++i) {
        struct ht_event *e = &r->data[r->view.write_at];

        memset(e, 0, sizeof(*e));
        e->sequence = ++*seq;
        e->type = type;
        e->value = value;
        e->tag = 0x1234;
        r->view.write_at = (r->view.write_at + 1) % CAP;
        r->view.queued++;
        r->view.attempted++;
        r->view.dropped += 0; /* not dropped */
    }
}

static void fake_reset(struct fake_ring *r)
{
    memset(r, 0, sizeof(*r));
    r->view.capacity = CAP;
    r->view.event_size = sizeof(struct ht_event);
}

static int fake_commit(void *arg, uint32_t n, uint32_t *consumed, uint32_t *queued)
{
    struct ht_ring_view *v = arg;

    if (n > v->queued)
        n = v->queued;
    v->read_at = (v->read_at + n) % v->capacity;
    v->queued -= n;
    v->delivered += n;
    *consumed = n;
    *queued = v->queued;
    return 0;
}

static int fake_read(void *arg, struct ht_event *out, uint32_t max, uint32_t *got)
{
    struct fake_ring *r = arg;
    uint32_t n = r->view.queued < max ? r->view.queued : max;

    if (!n) {
        *got = 0;
        return 0;
    }
    *got = n;
    memcpy(out, r->data, n * sizeof(*out));
    /* read(2) retires what it returned, exactly like the real driver */
    r->view.read_at = (r->view.read_at + n) % CAP;
    r->view.queued -= n;
    r->view.delivered += n;
    return 0;
}

static struct ht_ring_map fake_map(void)
{
    struct ht_ring_map m;

    memset(&m, 0, sizeof(m));
    m.capacity = CAP;
    m.event_size = sizeof(struct ht_event);
    m.view_offset = 0;
    m.data_offset = sizeof(struct ht_ring_view);
    m.length = sizeof(struct fake_ring);
    m.flags = HT_RING_MAP_CONTIG;
    return m;
}

static void peek_then_commit(void)
{
    struct ht_ring_reader rd;
    struct ht_ring_map m = fake_map();
    uint64_t seq = 0;

    fake_reset(&ring);
    ht_ring_reader_init(&rd);
    CHECK(ht_ring_reader_attach_mmap(&rd, &ring, &m) == 0);
    rd.commit = fake_commit;
    rd.commit_arg = &ring.view;

    producer_add(&ring, &seq, 3, HT_EVENT_MARKER, 0);
    CHECK(ht_ring_available(&rd) == 3);

    /* Peeking must not retire: the caller commits explicitly. */
    CHECK(ht_ring_peek(&rd, staged, 2) == 2);
    CHECK(staged[0].sequence == 1 && staged[1].sequence == 2);
    CHECK(ht_ring_available(&rd) == 1);
    CHECK(ring.view.queued == 3);
    CHECK(ht_ring_commit_pending(&rd) == 2);
    CHECK(ring.view.queued == 1);
    CHECK(rd.st.committed == 2);

    /* Second round sees the record the first round left behind. */
    CHECK(ht_ring_peek(&rd, staged, 4) == 1);
    CHECK(staged[0].sequence == 3);
    CHECK(ht_ring_commit_pending(&rd) == 1);
    CHECK(ring.view.queued == 0);
    CHECK(ht_ring_available(&rd) == 0);
    CHECK(ht_ring_peek(&rd, staged, 4) == 0);
    CHECK(ht_ring_commit_pending(&rd) == 0); /* nothing pending, nothing retired */
}

static void wrap_around_order(void)
{
    struct ht_ring_reader rd;
    struct ht_ring_map m = fake_map();
    uint64_t seq = 0;
    uint32_t i;

    fake_reset(&ring);
    ht_ring_reader_init(&rd);
    CHECK(ht_ring_reader_attach_mmap(&rd, &ring, &m) == 0);
    rd.commit = fake_commit;
    rd.commit_arg = &ring.view;

    producer_add(&ring, &seq, 6, HT_EVENT_MARKER, 0);
    CHECK(ht_ring_peek(&rd, staged, 4) == 4);
    CHECK(ht_ring_commit_pending(&rd) == 4);
    CHECK(ring.view.read_at == 4 && ring.view.write_at == 6);

    producer_add(&ring, &seq, 4, HT_EVENT_PROBE_HIT, 0); /* writes 6,7,0,1 */
    CHECK(ring.view.queued == 6);
    CHECK(ht_ring_peek(&rd, staged, CAP) == 6);
    for (i = 0; i < 6; ++i)
        CHECK(staged[i].sequence == 5 + i); /* 5,6,7,8,9,10 across the wrap */
    CHECK(ht_ring_commit_pending(&rd) == 6);
    CHECK(ring.view.queued == 0);
}

static void read_mode_degrades_cleanly(void)
{
    struct ht_ring_reader rd;
    uint64_t seq = 0;

    fake_reset(&ring);
    ht_ring_reader_init(&rd);
    ht_ring_reader_attach_read(&rd, fake_read, &ring);

    producer_add(&ring, &seq, 3, HT_EVENT_MARKER, 0);
    CHECK(ht_ring_available(&rd) == 0); /* no mapping, no window */
    CHECK(ht_ring_peek(&rd, staged, 4) == 3);
    CHECK(staged[2].sequence == 3);
    CHECK(ht_ring_commit_pending(&rd) == 0); /* the transport retired them */
    CHECK(ring.view.queued == 0);
}

static void sequence_gaps_and_lost_notices(void)
{
    struct ht_ring_reader rd;
    struct ht_event evs[4];

    ht_ring_reader_init(&rd);
    memset(evs, 0, sizeof(evs));
    evs[0].type = HT_EVENT_MARKER;
    evs[0].sequence = 1;
    evs[1].type = HT_EVENT_MARKER;
    evs[1].sequence = 2;
    evs[2].type = HT_EVENT_MARKER;
    evs[2].sequence = 5; /* 3 and 4 were dropped by the producer */
    evs[3].type = HT_EVENT_LOST;
    evs[3].sequence = 6;
    evs[3].value = 2;

    CHECK(ht_ring_account(&rd, evs, 4) == 4);
    CHECK(rd.st.sequence_gaps == 2);
    CHECK(rd.st.lost_notices == 1);
    CHECK(rd.st.lost_records == 2);

    /* A duplicate is not a gap, and an old sequence is not a wrap. */
    memset(evs, 0, sizeof(evs));
    evs[0].sequence = 7;
    evs[1].sequence = 7;
    evs[2].sequence = 6;
    ht_ring_account(&rd, evs, 3);
    CHECK(rd.st.duplicates == 1);
    CHECK(rd.st.out_of_order == 1);
    CHECK(rd.st.sequence_gaps == 2);
}

static void attach_rejects_foreign_abi(void)
{
    struct ht_ring_reader rd;
    struct ht_ring_map m = fake_map();

    ht_ring_reader_init(&rd);
    m.event_size = sizeof(struct ht_event) - 8;
    CHECK(ht_ring_reader_attach_mmap(&rd, &ring, &m) != 0);

    m = fake_map();
    m.length = m.data_offset + (uint64_t)CAP * m.event_size - 1;
    CHECK(ht_ring_reader_attach_mmap(&rd, &ring, &m) != 0);

    m = fake_map();
    m.data_offset = 8; /* overlaps the view */
    CHECK(ht_ring_reader_attach_mmap(&rd, &ring, &m) != 0);

    m = fake_map();
    CHECK(ht_ring_reader_attach_mmap(&rd, &ring, &m) == 0);
}

static void disagreement_reports_nothing(void)
{
    struct ht_ring_reader rd;
    struct ht_ring_map m = fake_map();
    uint64_t seq = 0;

    fake_reset(&ring);
    ht_ring_reader_init(&rd);
    CHECK(ht_ring_reader_attach_mmap(&rd, &ring, &m) == 0);
    rd.commit = fake_commit;
    rd.commit_arg = &ring.view;

    producer_add(&ring, &seq, 4, HT_EVENT_MARKER, 0);
    CHECK(ht_ring_peek(&rd, staged, 4) == 4);
    /* Kernel says fewer are queued than we hold uncommitted (a consumer bug or
     * a ring reset). Report nothing rather than wrap into stale slots. */
    ring.view.queued = 1;
    CHECK(ht_ring_available(&rd) == 0);
    CHECK(ht_ring_peek(&rd, staged, 4) == 0);
}

int main(void)
{
    peek_then_commit();
    wrap_around_order();
    read_mode_degrades_cleanly();
    sequence_gaps_and_lost_notices();
    attach_rejects_foreign_abi();
    disagreement_reports_nothing();
    printf("ht_core_test: all checks passed (ring reader + loss accounting)\n");
    return 0;
}