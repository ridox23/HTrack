// SPDX-License-Identifier: GPL-2.0-only
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include "hongtrace_queue.h"

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

static void exact_overflow_and_wrap(void)
{
    struct ht_event storage[4], staged[4];
    struct ht_event e = { .type = HT_EVENT_MARKER, .tag = 7, .pid = 10, .tid = 11 };
    struct ht_queue queue;
    ht_u32 i;

    ht_queue_init(&queue, storage, 4);
    CHECK(ht_queue_peek(&queue, staged, 4) == 0);
    for (i = 1; i <= 4; ++i) {
        e.value = 100 + i;
        CHECK(ht_queue_offer(&queue, &e) == 1);
    }
    CHECK(!ht_queue_offer(&queue, &e));
    CHECK(ht_queue_peek(&queue, staged, 3) == 3);
    CHECK(staged[0].sequence == 1 && staged[0].value == 101);
    CHECK(staged[2].sequence == 3 && staged[2].tid == 11);
    CHECK(queue.stats.delivered == 0); /* peek is not a commit */
    CHECK(!ht_queue_offer(&queue, &e)); /* concurrent producer cannot overwrite */
    CHECK(ht_queue_peek(&queue, staged, 1) == 1 && staged[0].sequence == 1);
    ht_queue_consume(&queue, 3);

    e.value = 999;
    for (i = 0; i < 3; ++i)
        CHECK(ht_queue_offer(&queue, &e) == 1);
    CHECK(ht_queue_peek(&queue, staged, 4) == 4);
    CHECK(staged[0].sequence == 4 && staged[0].value == 104);
    CHECK(staged[1].sequence == 7 && staged[1].value == 999);
    CHECK(staged[3].sequence == 9 && staged[3].tag == 7);
    ht_queue_consume(&queue, 4);
    CHECK(queue.stats.dropped == 2 && queue.stats.attempted == 9);
    CHECK(queue.stats.delivered == 7 && queue.stats.queued == 0);
}

static void compare_to_fifo(void)
{
    enum { CAP = 67, OPS = 60000 };
    struct ht_event storage[CAP], staged[HT_BATCH_MAX];
    struct ht_event e = { .type = HT_EVENT_MARKER };
    struct ht_queue queue;
    ht_u64 expected[CAP], attempted = 0, dropped = 0, delivered = 0;
    ht_u32 step, used = 0, rng = 42;

    ht_queue_init(&queue, storage, CAP);
    for (step = 0; step < OPS; ++step) {
        ht_u32 i, batch;
        rng = rng * UINT32_C(1664525) + UINT32_C(1013904223);
        batch = (rng >> 21) % HT_BATCH_MAX + 1;
        if (rng & UINT32_C(0x80000000)) {
            for (i = 0; i < batch; ++i) {
                e.value = ++attempted;
                if (used == CAP) {
                    ++dropped;
                    CHECK(ht_queue_offer(&queue, &e) == 0);
                } else {
                    CHECK(ht_queue_offer(&queue, &e) == 1);
                    expected[used++] = attempted;
                }
            }
        } else {
            ht_u32 n = ht_queue_peek(&queue, staged, batch);
            CHECK(n == (used < batch ? used : batch));
            for (i = 0; i < n; ++i) {
                CHECK(staged[i].sequence == expected[i]);
                CHECK(staged[i].value == expected[i]);
            }
            ht_queue_consume(&queue, n);
            used -= n;
            delivered += n;
            memmove(expected, expected + n, used * sizeof(*expected));
        }
        CHECK(queue.stats.attempted == attempted && queue.stats.queued == used);
        CHECK(queue.stats.delivered == delivered && queue.stats.dropped == dropped);
    }
    CHECK(attempted == dropped + delivered + used);
    printf("queue test OK: %" PRIu64 " offers, 60000 operations\n", attempted);
}

static void filter_and_snapshot(void)
{
    struct ht_event storage[2], staged[2];
    struct ht_event e = { .type = HT_EVENT_MARKER, .tag = 0x39 };
    struct ht_snapshot snapshot;
    struct ht_queue q;

    ht_queue_init(&q, storage, 2);
    q.marker_filter.mask = 0xf0;
    q.marker_filter.value = 0x20;
    CHECK(!ht_queue_offer(&q, &e));
    e.tag = 0x23;
    CHECK(ht_queue_offer(&q, &e));
    e.type = HT_EVENT_HEARTBEAT;
    e.tag = 0;
    CHECK(ht_queue_offer(&q, &e));
    CHECK(!ht_queue_offer(&q, &e));
    ht_queue_snapshot(&q, 12345, &snapshot);
    CHECK(snapshot.monotonic_ns == 12345 && snapshot.next_sequence == 4);
    CHECK(snapshot.filtered == 1 && snapshot.attempted == 3 && snapshot.dropped == 1);
    CHECK(snapshot.queued == 2 && snapshot.high_watermark == 2 && snapshot.delivered == 0);
    CHECK(ht_queue_peek(&q, staged, 2) == 2);
    CHECK(staged[0].sequence == 1 && staged[0].tag == 0x23);
    CHECK(staged[1].sequence == 2 && staged[1].type == HT_EVENT_HEARTBEAT);
    ht_queue_consume(&q, 2);
    ht_queue_snapshot(&q, 12346, &snapshot);
    CHECK(snapshot.queued == 0 && snapshot.delivered == 2 && snapshot.high_watermark == 2);
}

int main(void)
{
    exact_overflow_and_wrap();
    filter_and_snapshot();
    compare_to_fifo();
    return 0;
}
