// SPDX-License-Identifier: GPL-2.0-only
/*
 * End-to-end tracer test: arm a real breakpoint in a live child process,
 * observe the captured registers, verify the original instruction is put back
 * on detach, then verify that a "ret=" hook actually replaces the result.
 *
 * Runs on any Linux box with the proc-mem backend, so the tracer, the BP dance
 * and the hit pipeline are exercised without a phone or the kernel module.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "hong_backend.h"
#include "hong_tracer.h"
#include "hongtrace_uapi.h"

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

#define SLEEP_MS(ms) do { \
    struct timespec ts_ = { 0, (long)(ms) * 1000L * 1000L }; \
    nanosleep(&ts_, NULL); \
} while (0)

struct shared {
    volatile ht_u32 calls;
    volatile ht_u64 results[64];
    volatile ht_u32 stop;
};

__attribute__((noinline)) static ht_u64 victim(ht_u64 a, ht_u64 b)
{
    return a + b;
}

static ht_u64 (*volatile victim_fn)(ht_u64, ht_u64) = victim;

static void child_loop(struct shared *sh)
{
    ht_u32 i;

    for (i = 0; i < 4000 && !sh->stop; ++i) {
        sh->results[i & 63u] = victim_fn(1, 2);
        __sync_synchronize();
        sh->calls = i + 1;
        SLEEP_MS(2);
    }
    _exit(0);
}

static int wait_calls(struct shared *sh, ht_u32 want)
{
    int i;

    for (i = 0; i < 2000; ++i) {
        if (sh->calls >= want)
            return 0;
        SLEEP_MS(1);
    }
    return -1;
}

static void report_stuck(struct shared *sh, pid_t child)
{
    fprintf(stderr, "  stuck: calls=%u alive=%d (errno %s)\n", sh->calls,
            kill(child, 0) == 0, strerror(errno));
}

int main(void)
{
    struct hk_backend be;
    struct shared *sh;
    struct hk_hook_spec spec;
    struct hk_hook_info info;
    struct hk_hit hits[64];
    ht_u32 orig = 0, after = 0;
    char err[128];
    int pipefd[2];
    pid_t child;
    int n, i;
    ht_u64 addr = (ht_u64)(uintptr_t)victim;

    setvbuf(stdout, NULL, _IONBF, 0);

    sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(sh != MAP_FAILED);
    CHECK(pipe(pipefd) == 0);

    child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        char token;

        close(pipefd[1]);
        /* Detach from the parent's stdio so it cannot stall the loop. */
        if (read(pipefd[0], &token, 1) != 1)
            _exit(3);
        child_loop(sh);
        _exit(0);
    }
    close(pipefd[0]);

    CHECK(hk_backend_open(&be) == 0);
    printf("tracer selftest: backend=%s arch=%s victim=0x%016llx child=%d\n",
           be.name, hk_arch_name(), (unsigned long long)addr, (int)child);

    CHECK(hk_mem_read(&be, (ht_u32)child, addr, &orig, sizeof(orig)) == (ssize_t)sizeof(orig));
    printf("  original instruction: 0x%08x\n", orig);

    CHECK(hk_tracer_start(&be, err, sizeof(err)) == 0);

    memset(&spec, 0, sizeof(spec));
    spec.pid = (ht_u32)child;
    spec.addr = addr;
    spec.action = HK_ACTION_LOG;
    CHECK(hk_hook_add(&spec, &info, err, sizeof(err)) == 0);
    printf("  armed probe %u (orig 0x%08x)\n", info.probe_id, info.orig);
    CHECK(info.orig == orig);

    /* Only now let the child run into the breakpoint. */
    CHECK(write(pipefd[1], "x", 1) == 1);
    close(pipefd[1]);

    CHECK(wait_calls(sh, 3) == 0 || (report_stuck(sh, child), 0));
    n = hk_hits_drain(hits, 64, 500);
    /* The child was released only after arming and has made >=3 calls; a hook
     * that silently stops after one hit must fail this test. */
    CHECK(n >= 3);
    printf("  log phase: %d hit(s)\n", n);
    for (i = 0; i < n; ++i) {
        CHECK(hits[i].probe_id == info.probe_id);
        CHECK(hits[i].pid == (ht_u32)child);
        CHECK(hits[i].regs.pc == addr);
        CHECK(hits[i].regs.x[0] == 1 && hits[i].regs.x[1] == 2);
        CHECK(hits[i].action == HK_ACTION_LOG);
        printf("    hit tid=%u a0=%llu a1=%llu pc=0x%016llx\n", hits[i].tid,
               (unsigned long long)hits[i].regs.x[0],
               (unsigned long long)hits[i].regs.x[1],
               (unsigned long long)hits[i].regs.pc);
    }
    /* The plain hook must not change behaviour: results stay 1 + 2. */
    for (i = 0; i < 8; ++i) {
        if (sh->results[i & 63u])
            CHECK(sh->results[i & 63u] == 3);
    }

    {
        struct hk_hook_info gone;

        CHECK(hk_hook_remove(info.probe_id, &gone, err, sizeof(err)) == 0);
        CHECK(gone.hits >= 1);
        CHECK(hk_hook_list(&info, 1) == 0);
        CHECK(hk_mem_read(&be, (ht_u32)child, addr, &after, sizeof(after)) ==
              (ssize_t)sizeof(after));
        printf("  after detach: 0x%08x (expected 0x%08x)\n", after, orig);
        CHECK(after == orig);
    }

    /* Second phase: skip the function and force the return value. */
    while (hk_hits_drain(hits, 64, 0) > 0)
        ; /* any hit that landed between the last drain and the detach */
    memset(&spec, 0, sizeof(spec));
    spec.pid = (ht_u32)child;
    spec.addr = addr;
    spec.action = HK_ACTION_RET;
    spec.retval = 0xabcdefULL;
    CHECK(hk_hook_add(&spec, &info, err, sizeof(err)) == 0);
    {
        ht_u32 before = sh->calls;

        CHECK(wait_calls(sh, before + 3) == 0 || (report_stuck(sh, child), 0));
    }
    n = hk_hits_drain(hits, 64, 500);
    CHECK(n >= 1);
    printf("  ret phase: %d hit(s), last action=%u\n", n, hits[n - 1].action);
    {
        int rets = 0;

        for (i = 0; i < n; ++i) {
            if (hits[i].action != HK_ACTION_RET)
                continue;
            ++rets;
            CHECK((hits[i].regs.flags & HT_REGS_F_SKIPPED) != 0);
            CHECK(hits[i].regs.pc == addr);
        }
        CHECK(rets >= 1);
        CHECK(hits[n - 1].action == HK_ACTION_RET);
    }
    {
        ht_u32 last = sh->results[(sh->calls - 1) & 63u];

        printf("  forced result observed: 0x%llx\n", (unsigned long long)last);
        CHECK(last == 0xabcdefULL);
    }
    CHECK(hk_hook_remove(info.probe_id, NULL, err, sizeof(err)) == 0);

    sh->stop = 1;
    hk_tracer_stop(); /* detaches; the parent owns the child again */
    /*
     * The tracer's waitpid(-1) may already have reaped the child once it
     * noticed sh->stop, so both calls may legitimately report ESRCH/ECHILD.
     */
    (void)kill(child, SIGKILL);
    (void)waitpid(child, NULL, 0);
    hk_backend_close(&be);
    munmap(sh, sizeof(*sh));

    printf("tracer selftest OK: registers captured, instruction restored, return value forced\n");
    return 0;
}