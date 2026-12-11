// SPDX-License-Identifier: GPL-2.0-only
/*
 * Session isolation test (ABI 2.2 acceptance).
 *
 * Written BEFORE the per-open context refactor so that it fails on ABI 2.1 and
 * proves it can see the two bugs the operator hit:
 *
 *   A) a second control handle cannot open the device at all (global EBUSY),
 *   B) closing one handle tears down the other handle's breakpoints
 *      (global ht_bp_teardown_all()).
 *
 * It also checks that marker filtering / statistics are per session, which the
 * same refactor fixes for free.
 *
 * No tracer is involved: the child only sleeps, so no breakpoint can actually
 * fire. We inspect the probe table and the child's own bytes instead.
 *
 * Run as root on a device with the module loaded:
 *     two_sessions [/dev/hongtrace]
 * Exit code 0 = every assertion passed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "hongtrace.h"

static int failures;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (expr) {                                                              \
            printf("  PASS  %s\n", #expr);                                       \
        } else {                                                                 \
            printf("  FAIL  %s  (errno=%d %s)\n", #expr, errno, strerror(errno)); \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

/* Two distinct 4-byte-aligned targets; never called while probing. */
__attribute__((noinline, used)) static int target_one(int v)
{
    return v + 1;
}

__attribute__((noinline, used)) static int target_two(int v)
{
    return v + 2;
}

static int arm(int fd, pid_t child, const void *addr, const char *what)
{
    struct ht_bp_request req = { 0 };

    req.pid = (ht_u32)child;
    req.addr = (ht_u64)(uintptr_t)addr;
    if (ht_bp_attach(fd, &req) < 0) {
        printf("  ..  arm %s failed: %s\n", what, strerror(errno));
        return -1;
    }
    printf("  ..  armed %s as probe %u (orig 0x%08x)\n", what, req.probe_id,
           req.orig_insn);
    return (int)req.probe_id;
}

static int list_count(int fd, int expect_armed)
{
    struct ht_bp_list list;
    ht_u32 i;
    int n = 0;

    if (ht_bp_list(fd, &list) < 0)
        return -1;
    for (i = 0; i < list.count; ++i)
        if (list.slot[i].probe_id)
            ++n;
    (void)expect_armed;
    return n;
}

static int read_word(int fd, pid_t child, const void *addr, ht_u32 *out)
{
    return ht_read_u32(fd, (ht_u32)child, (ht_u64)(uintptr_t)addr, out);
}

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1] : HT_DEVICE_PATH;
    int a = -1, b = -1, rc = 1;
    pid_t child = -1;
    ht_u32 word_one = 0, word_two = 0, orig_one = 0, orig_two = 0;
    struct ht_stats stats;

    setvbuf(stdout, NULL, _IONBF, 0);
    printf("session test against %s\n", path);

    /*
     * Fork first: a child inheriting the device fds would keep them referenced,
     * so close() in the parent would not run release() and the test would lie.
     */
    child = fork();
    if (child == 0) {
        /*
         * The helper must not hold the inherited stdio: an adb shell would then
         * never see EOF and hang. It must also die with the parent, so a failed
         * assertion cannot leave a stray paused process behind.
         */
        int devnull = open("/dev/null", O_RDWR);

        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                close(devnull);
        }
#ifdef PR_SET_PDEATHSIG
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif
        for (;;)
            pause();
        _exit(0);
    }
    if (child < 0) {
        printf("  FAIL  fork: %s\n", strerror(errno));
        return 1;
    }
    usleep(20000);

    a = ht_open(path, O_RDWR, 1);
    if (a < 0) {
        printf("  FAIL  open handle A: %s\n", strerror(errno));
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }
    printf("  ..  handle A open (fd %d)\n", a);

    /* (A) A second handle must be allowed; controls do not need exclusivity. */
    b = ht_open(path, O_RDWR, 1);
    CHECK(b >= 0);
    if (b < 0) {
        printf("  ..  handle B refused, remaining assertions cannot run\n");
        close(a);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }
    printf("  ..  handle B open (fd %d)\n", b);

    /* Give B a different filter so per-session filtering is observable. */
    CHECK(ht_set_tag_filter(a, 0xffffffffu, 0xaa) == 0);
    CHECK(ht_set_tag_filter(b, 0, 0) == 0);

    CHECK(read_word(a, child, (const void *)target_one, &orig_one) == 0);
    CHECK(read_word(b, child, (const void *)target_two, &orig_two) == 0);
    printf("  ..  originals: one=0x%08x two=0x%08x\n", orig_one, orig_two);

    /* Two probes armed through two different handles. */
    printf("  ..  arming one probe per handle\n");
    CHECK(arm(a, child, (const void *)target_one, "A:target_one") > 0);
    CHECK(arm(b, child, (const void *)target_two, "B:target_two") > 0);
    CHECK(list_count(a, 1) == 1);
    CHECK(list_count(b, 1) == 1);

    /* Markers are per session: A's tag filter must not affect B. */
    {
        struct ht_marker marker = { .value = 0x11, .tag = 0xaa };

        CHECK(ht_publish(a, &marker, 1) == 1);
        marker.tag = 0xbb; /* filtered out on A, but must reach B's ring */
        CHECK(ht_publish(b, &marker, 1) == 1);
    }
    usleep(20000);
    CHECK(ht_get_stats(a, &stats) == 0);
    printf("  ..  A stats: attempted=%llu queued=%u\n",
           (unsigned long long)stats.attempted, stats.queued);
    CHECK(stats.attempted == 1);
    CHECK(ht_get_stats(b, &stats) == 0);
    printf("  ..  B stats: attempted=%llu queued=%u\n",
           (unsigned long long)stats.attempted, stats.queued);
    CHECK(stats.attempted == 1);

    /* (B) Closing A must not touch B's probe or restore its bytes. */
    printf("  ..  closing handle A\n");
    CHECK(close(a) == 0);
    a = -1;
    usleep(50000);

    CHECK(list_count(b, 1) == 1);
    word_one = word_two = 0;
    CHECK(read_word(b, child, (const void *)target_one, &word_one) == 0);
    CHECK(read_word(b, child, (const void *)target_two, &word_two) == 0);
    printf("  ..  after A closed: one=0x%08x (orig 0x%08x) two=0x%08x (orig 0x%08x)\n",
           word_one, orig_one, word_two, orig_two);
    CHECK(word_one == orig_one);            /* A's probe restored its own site */
    CHECK(HT_BRK_IS(word_two));             /* B's probe still in place */

    /* And B's table really is the surviving one. */
    {
        struct ht_bp_list list;
        ht_u32 i;
        int mine = 0;

        CHECK(ht_bp_list(b, &list) == 0);
        for (i = 0; i < list.count; ++i)
            if (list.slot[i].pid == (ht_u32)child)
                ++mine;
        CHECK(mine == 1);
    }

    rc = failures ? 1 : 0;
    printf("%s: %d failure(s)\n", rc ? "SESSION TEST FAILED" : "SESSION TEST PASSED",
           failures);
    if (b >= 0)
        close(b); /* last handle closes: every probe must be gone */
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return rc;
}