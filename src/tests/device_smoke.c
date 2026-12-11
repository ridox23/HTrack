// SPDX-License-Identifier: GPL-2.0-only
/* On a test device with a matching module and at least two session slots. */
#include <stdio.h>
#include <stdlib.h>

#include "hongtrace.h"

#define REQUIRE(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "device smoke: %s failed (line %d, errno=%d)\n", \
                #expr, __LINE__, errno); \
        goto out; \
    } \
} while (0)

int main(int argc, char **argv)
{
    const struct ht_marker batch[] = { { 11, 23, 0 }, { 12, 23, 0 }, { 13, 42, 0 } };
    const struct ht_marker bad_marker = { 0, 0, 1 };
    const struct ht_marker bulk[HT_BATCH_MAX] = { 0 };
    const char *path = argc == 2 ? argv[1] : HT_DEVICE_PATH;
    struct ht_event events[HT_BATCH_MAX];
    struct ht_info info;
    struct ht_stats stats;
    struct ht_snapshot snapshot;
    int a = -1, alias = -1, b = -1, rc = EXIT_FAILURE;
    ht_u32 capacity, remaining, delivered = 0, lost = 0;
    ht_u64 last_seq = 0;
    ssize_t n, i;

    if (argc > 2) {
        fprintf(stderr, "usage: device_smoke [DEVICE]\n");
        return 2;
    }
    a = ht_open(path, O_RDWR, 1);
    b = ht_open(path, O_RDWR, 1);
    REQUIRE(a >= 0 && b >= 0);
    alias = dup(a);
    REQUIRE(alias >= 0);
    REQUIRE(ht_get_info(a, &info) == 0);
    REQUIRE((info.features & (HT_FEATURE_SESSIONS | HT_FEATURE_LOST_EVENT)) ==
            (HT_FEATURE_SESSIONS | HT_FEATURE_LOST_EVENT));
    capacity = info.ring_capacity;
    REQUIRE(capacity > 0 && capacity <= HT_RING_CAPACITY);

    /* dup shares the session; a second open is independent. */
    REQUIRE(ht_set_tag_filter(a, UINT32_MAX, 23) == 0);
    REQUIRE(ht_publish(alias, &bad_marker, 1) < 0 && errno == EINVAL);
    REQUIRE(ht_publish(alias, batch, 3) == 3);
    REQUIRE(ht_wait(b, 0) == 0);
    REQUIRE(ht_wait(a, 0) == 1);
    REQUIRE(ht_get_snapshot(a, &snapshot) == 0);
    REQUIRE(snapshot.queued == 2 && snapshot.filtered == 1);
    REQUIRE(ht_read_events(a, events, HT_BATCH_MAX) == 2);
    for (i = 0; i < 2; ++i) {
        REQUIRE(events[i].type == HT_EVENT_MARKER && events[i].pid && events[i].tid);
        REQUIRE(events[i].value == batch[i].value && events[i].tag == batch[i].tag);
        REQUIRE(events[i].sequence == (ht_u64)i + 1 && events[i].monotonic_ns > 0);
    }
    REQUIRE(ht_publish(b, &batch[2], 1) == 1);
    REQUIRE(ht_wait(a, 0) == 0);
    REQUIRE(ht_read_events(b, events, 1) == 1 && events[0].tag == 42);

    REQUIRE(ht_set_heartbeat(a, 100) == 0);
    REQUIRE(ht_wait(a, 3000) == 1);
    REQUIRE(ht_set_heartbeat(a, 0) == 0);
    REQUIRE(ht_read_events(a, events, 1) == 1);
    REQUIRE(events[0].type == HT_EVENT_HEARTBEAT && events[0].value == 100 &&
            events[0].pid == 0 && events[0].tid == 0);
    REQUIRE(ht_wait(b, 0) == 0);

    /* Reopen with a fresh ring (no heartbeat or tag filter). */
    close(alias);
    alias = -1;
    close(a);
    a = ht_open(path, O_RDWR, 1);
    REQUIRE(a >= 0);
    REQUIRE(ht_get_snapshot(a, &snapshot) == 0 && snapshot.next_sequence == 1);
    for (remaining = capacity; remaining;) {
        ht_u32 count = remaining < HT_BATCH_MAX ? remaining : HT_BATCH_MAX;

        REQUIRE(ht_publish(a, bulk, count) == (ssize_t)count);
        remaining -= count;
    }
    REQUIRE(ht_publish(a, bulk, 1) == 1);
    /* No producer runs after the overflow. A loss notice must still be readable. */
    while ((n = ht_read_events(a, events, HT_BATCH_MAX)) > 0) {
        for (i = 0; i < n; ++i) {
            REQUIRE(events[i].sequence > last_seq);
            last_seq = events[i].sequence;
            if (events[i].type == HT_EVENT_LOST) {
                REQUIRE(++lost == 1 && delivered == capacity);
                REQUIRE(events[i].value == 1 && events[i].tid == capacity);
                REQUIRE(last_seq == (ht_u64)capacity + 2);
            } else {
                REQUIRE(events[i].type == HT_EVENT_MARKER && ++delivered <= capacity);
            }
        }
    }
    REQUIRE(n < 0 && errno == EAGAIN);
    REQUIRE(delivered == capacity && lost == 1);
    REQUIRE(ht_get_stats(a, &stats) == 0 && stats.dropped == 1 && stats.queued == 0);
    REQUIRE(ht_wait(b, 0) == 0);
    puts("device smoke OK: session isolation, shared fd, tag filter, heartbeat, and loss notice");
    rc = EXIT_SUCCESS;
out:
    if (alias >= 0)
        close(alias);
    if (a >= 0)
        close(a);
    if (b >= 0)
        close(b);
    return rc;
}
