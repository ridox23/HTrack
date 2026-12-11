// SPDX-License-Identifier: GPL-2.0-only
/*
 * opt6 (ABI 2.4) device acceptance test.
 *
 * Covers exactly the three driver changes and nothing else, on a real device,
 * with negative controls where a wrong answer would otherwise look like
 * success:
 *
 *   1. GET_INFO reports 2.4 and the new capability bits;
 *   2. HT_IOC_EMIT_EVENTS enqueues a whole batch in one ioctl, keeps register
 *      payloads, and reports how many records it accepted when some are
 *      invalid (a batch that silently dropped records would be worse than one
 *      that failed);
 *   3. HT_IOC_RING_MAP + mmap + HT_IOC_RING_CONSUME: events are visible in the
 *      mapping before any read(), the mapping refuses writes, and consuming
 *      retires exactly what was taken;
 *   4. the <=32-byte transfer path still moves data correctly for both the
 *      data-write and the code-write permission paths, including the negative
 *      control that a code write without HT_MEM_F_ALLOW_CODE is refused.
 *
 * Every check prints PASS/FAIL with the observed numbers; exit code 0 means all
 * checks ran and passed, 2 means the driver was not reachable at all.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "hongtrace.h"

static int failures;
static int checks;

static pid_t my_tid(void)
{
    return (pid_t)syscall(__NR_gettid);
}

static void report(const char *what, int ok, const char *fmt, ...)
{
    va_list ap;

    ++checks;
    if (!ok)
        ++failures;
    printf("%s %s: ", ok ? "PASS" : "FAIL", what);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

static void skip(const char *what, const char *why)
{
    printf("SKIP %s: %s\n", what, why);
}

static volatile uint32_t g_probe = 0xdeadbeefu;

/* A function whose address is a real, executable .text page. Writing the same
 * four bytes back to it is the only code-write check that can never corrupt the
 * test itself. */
__attribute__((noinline, used)) static int code_anchor(int x)
{
    return x + 1;
}

static int test_info(int fd)
{
    struct ht_info info;
    int ok;

    if (ht_get_info(fd, &info) != 0) {
        report("info", 0, "ioctl failed: %s", strerror(errno));
        return -1;
    }
    ok = info.abi_major == 2 && info.abi_minor == 4;
    report("info abi", ok, "abi=%u.%u (want 2.4)", info.abi_major, info.abi_minor);
    report("info events", info.event_size == sizeof(struct ht_event) &&
                          info.marker_size == sizeof(struct ht_marker),
           "event=%u marker=%u batch=%u ring=%u", info.event_size, info.marker_size,
           info.max_batch, info.ring_capacity);
    report("feature emit_batch", (info.features & HT_FEATURE_EMIT_BATCH) != 0,
           "features=0x%x", info.features);
    report("feature xfer_fast", (info.features & HT_FEATURE_XFER_FAST) != 0,
           "features=0x%x", info.features);
    printf("INFO ring_map=%s build_id=0x%llx\n",
           (info.features & HT_FEATURE_RING_MAP) ? "yes" : "no",
           (unsigned long long)info.build_id);
    return info.features & HT_FEATURE_RING_MAP ? 1 : 0;
}

static void fill_hits(struct ht_event *evs, unsigned n, unsigned bad_every)
{
    unsigned i;

    memset(evs, 0, n * sizeof(*evs));
    for (i = 0; i < n; ++i) {
        evs[i].type = HT_EVENT_PROBE_HIT;
        evs[i].probe_id = (bad_every && (i % bad_every) == 0) ? 0 : 1; /* 0 = invalid */
        evs[i].tag = 0x4242;
        evs[i].pid = (ht_u32)getpid();
        evs[i].tid = (ht_u32)my_tid();
        evs[i].value = 0x1000 + i;
        evs[i].u.regs.nregs = HT_REG_COUNT;
        evs[i].u.regs.reg_set = HT_REGSET_GPR0;
        evs[i].u.regs.flags = HT_REGS_F_PROBE;
        evs[i].u.regs.x[0] = 0xA0 + i;
        evs[i].u.regs.x[7] = 0xB0 + i;
    }
}

static int batch_emit(int fd)
{
    struct ht_event evs[HT_BATCH_MAX];
    struct ht_event batch[HT_BATCH_MAX];
    struct ht_stats st;
    unsigned i;
    int got;

    /* Drain anything left over so the counts below are exact. */
    while (ht_read_events(fd, batch, HT_BATCH_MAX) > 0)
        ;
    if (ht_get_stats(fd, &st) == 0)
        report("batch drain", st.queued == 0, "queued=%u before the test", st.queued);

    /* One ioctl, 64 records. */
    fill_hits(evs, HT_BATCH_MAX, 0);
    {
        struct ht_event_batch req = { .n = HT_BATCH_MAX,
                                      .events = (ht_u64)(uintptr_t)evs };
        if (ioctl(fd, HT_IOC_EMIT_EVENTS, &req) != 0) {
            report("batch emit", 0, "ioctl: %s", strerror(errno));
            return -1;
        }
        report("batch emit", req.n == HT_BATCH_MAX, "accepted %u/%u",
               req.n, HT_BATCH_MAX);
    }

    got = 0;
    while (got < (int)HT_BATCH_MAX && ht_wait(fd, 500) == 1) {
        int n = ht_read_events(fd, batch + got, HT_BATCH_MAX - (unsigned)got);

        if (n <= 0)
            break;
        got += n;
    }
    report("batch readback", got == (int)HT_BATCH_MAX, "read %d of %u", got, HT_BATCH_MAX);
    if (got != (int)HT_BATCH_MAX)
        return -1;

    for (i = 0; i < HT_BATCH_MAX; ++i) {
        if (batch[i].type != HT_EVENT_PROBE_HIT || batch[i].probe_id != 1 ||
            batch[i].u.regs.x[0] != 0xA0 + i || batch[i].u.regs.x[7] != 0xB0 + i ||
            batch[i].tag != 0x4242) {
            report("batch payload", 0, "record %u: type=%u probe=%u x0=0x%llx x7=0x%llx",
                   i, batch[i].type, batch[i].probe_id,
                   (unsigned long long)batch[i].u.regs.x[0],
                   (unsigned long long)batch[i].u.regs.x[7]);
            return -1;
        }
    }
    report("batch payload", 1, "%u records kept registers and tag", HT_BATCH_MAX);

    report("batch sequence", batch[0].sequence != 0 &&
                              batch[HT_BATCH_MAX - 1].sequence == batch[0].sequence + HT_BATCH_MAX - 1,
           "seq %llu..%llu", (unsigned long long)batch[0].sequence,
           (unsigned long long)batch[HT_BATCH_MAX - 1].sequence);
    report("batch timestamps", batch[0].monotonic_ns != 0 &&
                               batch[HT_BATCH_MAX - 1].monotonic_ns >= batch[0].monotonic_ns,
           "mono %llu..%llu", (unsigned long long)batch[0].monotonic_ns,
           (unsigned long long)batch[HT_BATCH_MAX - 1].monotonic_ns);

    /* Mixed batch: one record in every 16 has probe_id 0 and must be skipped, so
     * 64 - 4 = 60 land and `n` says so. */
    fill_hits(evs, HT_BATCH_MAX, 16);
    {
        struct ht_event_batch req = { .n = HT_BATCH_MAX,
                                      .events = (ht_u64)(uintptr_t)evs };
        if (ioctl(fd, HT_IOC_EMIT_EVENTS, &req) != 0) {
            report("batch mixed", 0, "ioctl: %s", strerror(errno));
            return -1;
        }
        report("batch mixed", req.n == 60,
               "accepted %u of %u (expected 60: 4 records have probe_id 0)",
               req.n, HT_BATCH_MAX);
    }
    while (ht_read_events(fd, batch, 1) > 0)
        ;

    /* Oversized batch must be refused before it touches the ring. */
    {
        struct ht_event_batch req = { .n = HT_BATCH_MAX + 1,
                                      .events = (ht_u64)(uintptr_t)evs };
        int rc = ioctl(fd, HT_IOC_EMIT_EVENTS, &req);

        report("batch over limit", rc != 0 && errno == EINVAL,
               "rc=%d errno=%d (%s)", rc, errno, strerror(errno));
    }
    return 0;
}

static int ring_map(int fd, int advertised)
{
    struct ht_ring_map map;
    struct ht_marker mk[2] = { { 0x11, 1, 0 }, { 0x22, 2, 0 } };
    struct ht_ring_view *view;
    void *base;
    int rc, i;

    if (!advertised) {
        skip("ring map", "HT_FEATURE_RING_MAP not set (ring fell back to kvmalloc)");
        rc = ioctl(fd, HT_IOC_RING_MAP, &map);
        report("ring map refusal", rc != 0 && errno == EOPNOTSUPP,
               "rc=%d errno=%d (%s)", rc, errno, strerror(errno));
        return 0;
    }

    memset(&map, 0, sizeof(map));
    if (ioctl(fd, HT_IOC_RING_MAP, &map) != 0) {
        report("ring map", 0, "ioctl: %s", strerror(errno));
        return -1;
    }
    report("ring map", map.capacity >= 64 && map.event_size == sizeof(struct ht_event) &&
                       map.length >= map.data_offset,
           "cap=%u event=%u view@%llu data@%llu len=%llu flags=0x%x",
           map.capacity, map.event_size, (unsigned long long)map.view_offset,
           (unsigned long long)map.data_offset, (unsigned long long)map.length,
           map.flags);

    /* A writable mapping must be refused: the ring is produced by the kernel. */
    base = mmap(NULL, map.length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    report("ring map ro only", base == MAP_FAILED && (errno == EPERM || errno == EACCES),
           "mmap(PROT_WRITE) => %s", base == MAP_FAILED ? strerror(errno) : "mapped (!)");
    if (base != MAP_FAILED)
        munmap(base, map.length);

    base = mmap(NULL, map.length, PROT_READ, MAP_SHARED, fd, 0);
    if (base == MAP_FAILED) {
        report("ring mmap", 0, "mmap: %s", strerror(errno));
        return -1;
    }
    view = (struct ht_ring_view *)((char *)base + map.view_offset);
    report("ring mmap", 1, "%p view cap=%u event=%u", base, view->capacity, view->event_size);

    /* Markers are the simplest producer: write(2) them, then look at the
     * mapping without calling read(2) at all. */
    if (ht_publish(fd, mk, 2) != 2) {
        report("ring publish", 0, "write: %s", strerror(errno));
        munmap(base, map.length);
        return -1;
    }
    report("ring visible", view->queued == 2, "queued=%u after publishing 2 markers",
           view->queued);

    {
        struct ht_ring_consume_request req = { .n = 2 };
        uint32_t before = view->queued;

        if (ioctl(fd, HT_IOC_RING_CONSUME, &req) != 0) {
            report("ring consume", 0, "ioctl: %s", strerror(errno));
            munmap(base, map.length);
            return -1;
        }
        report("ring consume", req.consumed == 2 && req.queued == 0 && before == 2,
               "consumed=%u queued=%u (was %u)", req.consumed, req.queued, before);
    }

    /* Over-asking retires only what exists; it must not underflow. */
    {
        struct ht_ring_consume_request req = { .n = map.capacity + 1 };
        rc = ioctl(fd, HT_IOC_RING_CONSUME, &req);
        report("ring consume bounds", rc != 0 || req.consumed == 0,
               "rc=%d consumed=%u queued=%u", rc, req.consumed, req.queued);
    }

    /* Records taken from the mapping must not come back through read(2). */
    {
        struct ht_event ev;

        i = ht_read_events(fd, &ev, 1);
        report("ring consume is authoritative", i <= 0,
               "read after consume returned %d (%s)", i, i < 0 ? strerror(errno) : "record");
    }
    munmap(base, map.length);
    return 0;
}

static int small_xfer(int fd)
{
    uint8_t code[4] = { 0 };
    uint8_t same[4] = { 0 };
    uint32_t v = 0;
    ssize_t n;

    /* Data page: read back a known global through the kernel. */
    if (ht_read_mem(fd, 0, (ht_u64)(uintptr_t)&g_probe, &v, sizeof(v), 1) != sizeof(v) ||
        v != 0xdeadbeefu) {
        report("xfer read32", 0, "got 0x%x (%s)", v, strerror(errno));
        return -1;
    }
    report("xfer read32", 1, "0x%x", v);

    /* Data page: a 4-byte write is journaled, then reverted. */
    v = 0x11223344u;
    n = ht_write_mem(fd, 0, (ht_u64)(uintptr_t)&g_probe, &v, sizeof(v), 1);
    if (n != sizeof(v) || g_probe != 0x11223344u) {
        report("xfer write32", 0, "n=%zd value=0x%x (%s)", n, g_probe, strerror(errno));
        return -1;
    }
    report("xfer write32", 1, "0x%x", g_probe);

    {
        unsigned restored = 0, failed = 0;

        if (ht_write_revert(fd, 0, &restored, &failed) == 0)
            report("xfer journal revert", g_probe == 0xdeadbeefu,
                   "g_probe=0x%x restored=%u failed=%u", g_probe, restored, failed);
        else
            report("xfer journal revert", 0, "ioctl: %s", strerror(errno));
    }

    /* Code page: readable, refused without the explicit opt-in, allowed with
     * it (and re-written with the very same bytes, so nothing changes). */
    memcpy(same, (const void *)(uintptr_t)&code_anchor, sizeof(same));
    n = ht_read_mem(fd, 0, (ht_u64)(uintptr_t)&code_anchor, code, sizeof(code), 1);
    report("xfer code read", n == (ssize_t)sizeof(code) && memcmp(code, same, sizeof(code)) == 0,
           "n=%zd bytes=%02x %02x %02x %02x", n, code[0], code[1], code[2], code[3]);

    errno = 0;
    n = ht_write_mem(fd, 0, (ht_u64)(uintptr_t)&code_anchor, same, sizeof(same), 0);
    report("xfer code write denied", n < 0 && errno == EACCES,
           "n=%zd errno=%d (%s)", n, errno, strerror(errno));

    n = ht_write_mem_flags(fd, 0, (ht_u64)(uintptr_t)&code_anchor, same, sizeof(same),
                           HT_MEM_F_ALLOW_CODE | HT_MEM_F_NO_JOURNAL);
    report("xfer code write allowed", n == (ssize_t)sizeof(same), "n=%zd (%s)", n,
           n < 0 ? strerror(errno) : "same bytes rewritten");
    return 0;
}

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/*
 * What the batch ioctl is actually worth on this device, measured end to end
 * (emit + drain), not derived from a syscall count. Both rounds move the same
 * 200*64 records through the same session; the only difference is one ioctl
 * per batch versus one ioctl per hit.
 */
static void bench_emit(int fd)
{
    struct ht_event evs[HT_BATCH_MAX];
    struct ht_event out[HT_BATCH_MAX];
    const int rounds = 200;
    uint64_t t0, batch_ns, single_ns;
    double records = (double)rounds * HT_BATCH_MAX;
    int iter, guard;

    fill_hits(evs, HT_BATCH_MAX, 0);
    for (guard = 16; guard-- && ht_read_events(fd, out, HT_BATCH_MAX) > 0; )
        ;

    t0 = now_ns();
    for (iter = 0; iter < rounds; ++iter) {
        struct ht_event_batch req = { .n = HT_BATCH_MAX,
                                      .events = (ht_u64)(uintptr_t)evs };

        if (ioctl(fd, HT_IOC_EMIT_EVENTS, &req) != 0) {
            report("bench emit", 0, "batch ioctl: %s", strerror(errno));
            return;
        }
        for (guard = 8; guard-- && ht_read_events(fd, out, HT_BATCH_MAX) > 0; )
            ;
    }
    batch_ns = now_ns() - t0;

    t0 = now_ns();
    for (iter = 0; iter < rounds; ++iter) {
        int i;

        for (i = 0; i < (int)HT_BATCH_MAX; ++i)
            (void)ht_emit_probe_hit(fd, 0x40, (ht_u32)getpid(), (ht_u32)my_tid(), 1,
                                    &evs[i].u.regs, (ht_u64)i);
        for (guard = 8; guard-- && ht_read_events(fd, out, HT_BATCH_MAX) > 0; )
            ;
    }
    single_ns = now_ns() - t0;

    report("bench emit", 1,
           "batch %.0f ns/record vs one-ioctl-per-hit %.0f ns/record (%.2fx, %d records each)",
           (double)batch_ns / records, (double)single_ns / records,
           (double)single_ns / (double)batch_ns, (int)records);
}

int main(void)
{
    struct ht_info info;
    int fd, ring_ok;

    /* Non-blocking: every wait below goes through ht_wait() with a timeout, so a
     * missing event is a failed check rather than a hung test. */
    fd = ht_open(HT_DEVICE_PATH, O_RDWR, 1);
    if (fd < 0) {
        fprintf(stderr, "cannot open %s: %s (module not loaded?)\n", HT_DEVICE_PATH,
                strerror(errno));
        return 2;
    }
    if (ht_get_info(fd, &info) == 0 && info.abi_minor != 4)
        printf("WARN driver reports abi %u.%u, this test targets 2.4\n",
               info.abi_major, info.abi_minor);

    ring_ok = test_info(fd);
    if (ring_ok < 0) {
        close(fd);
        return 1;
    }
    batch_emit(fd);
    ring_map(fd, ring_ok);
    small_xfer(fd);
    bench_emit(fd);

    close(fd);
    printf("\n%s: %d checks, %d failure(s)\n", failures ? "OPT6 DEVICE TEST FAILED"
                                                       : "OPT6 DEVICE TEST PASSED",
           checks, failures);
    return failures ? 1 : 0;
}