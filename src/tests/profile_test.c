// SPDX-License-Identifier: GPL-2.0-only
/* Producer SDK checks with POSIX pipes; no kernel module is needed. */
#include <stdio.h>
#include <stdlib.h>

#include "hongtrace_profile.h"

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

int main(void)
{
    struct ht_span span = HT_SPAN_INIT;
    struct ht_marker marker = { 0 };
    int p[2];

    CHECK(ht_profile_now(NULL) == -1 && errno == EINVAL);
    CHECK(ht_span_begin(NULL, 7) == -1 && errno == EINVAL);
    CHECK(ht_span_end(&span, &marker) == -1 && errno == EINVAL);
    CHECK(ht_span_begin(&span, 0) == 0);
    CHECK(ht_span_end(&span, NULL) == -1 && errno == EINVAL);
    CHECK(ht_span_end(&span, &marker) == 0 && !marker.tag && !marker.reserved && !span.active);
    CHECK(ht_span_end(&span, &marker) == -1 && errno == EINVAL);
    CHECK(pipe(p) == 0);
    CHECK(ht_span_begin(&span, UINT32_MAX) == 0);
    CHECK(ht_span_publish(p[1], &span) == 0 && !span.active);
    CHECK(read(p[0], &marker, sizeof(marker)) == (ssize_t)sizeof(marker));
    CHECK(marker.tag == UINT32_MAX && marker.reserved == 0);
    CHECK(ht_span_begin(&span, 3) == 0);
    CHECK(ht_span_publish(-1, &span) == -1 && errno == EBADF && !span.active);
    span.started_ns = UINT64_MAX;
    span.active = 1;
    CHECK(ht_span_end(&span, &marker) == -1 && errno == ERANGE && !span.active);
    close(p[0]);
    close(p[1]);
    puts("profile SDK OK: span lifecycle, marker layout, publish and errors");
    return 0;
}
