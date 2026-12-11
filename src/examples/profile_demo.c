// SPDX-License-Identifier: GPL-2.0-only
/* An application-owned timing sample. Default mode never opens a device. */
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "hongtrace_profile.h"

int main(int argc, char **argv)
{
    const ht_u32 tag = 7;
    const ht_u32 pid = (ht_u32)getpid();
    bool publish = argc == 2 && !strcmp(argv[1], "--publish");
    int fd = -1, rc = 1;
    unsigned int i;

    if (argc != 1 && !publish) {
        fprintf(stderr, "usage: hong-profile-demo [--publish]\n");
        return 2;
    }
    if (publish) {
        fd = ht_open(NULL, O_RDWR, 1);
        if (fd < 0) {
            perror(HT_DEVICE_PATH);
            return 1;
        }
    }
    for (i = 1; i <= 5; ++i) {
        struct ht_span span = HT_SPAN_INIT;
        struct ht_event event = { .type = HT_EVENT_MARKER, .pid = pid, .tid = pid };
        struct timespec work = { 0, (long)i * 1000000L };
        if (ht_span_begin(&span, tag) < 0) {
            perror("span begin");
            goto out;
        }
        /* A controlled local workload in place of an instrumented function. */
        while (nanosleep(&work, &work) < 0) {
            if (errno != EINTR) {
                perror("sample workload");
                goto out;
            }
        }
        if (publish) {
            if (ht_span_publish(fd, &span) < 0) {
                perror("span publish");
                goto out;
            }
            /* Read from this open session, not a new descriptor with a new ring. */
            if (ht_read_events(fd, &event, 1) != 1 || event.type != HT_EVENT_MARKER) {
                fprintf(stderr, "published marker was not delivered to its session\n");
                goto out;
            }
        } else {
            struct ht_marker marker;

            if (ht_span_end(&span, &marker) < 0 || ht_profile_now(&event.monotonic_ns) < 0) {
                perror("span end");
                goto out;
            }
            event.sequence = i;
            event.value = marker.value;
            event.tag = marker.tag;
        }
        printf("{\"seq\":\"%" PRIu64 "\",\"monotonic_ns\":\"%" PRIu64 "\",\"value\":\"%" PRIu64
               "\",\"kind\":\"marker\",\"tag\":%" PRIu32 ",\"pid\":%" PRIu32
               ",\"tid\":%" PRIu32 "}\n", event.sequence, event.monotonic_ns, event.value,
               event.tag, event.pid, event.tid);
    }
    rc = fflush(stdout) == EOF;
out:
    if (fd >= 0)
        close(fd);
    return rc;
}
