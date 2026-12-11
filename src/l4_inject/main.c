// SPDX-License-Identifier: GPL-2.0-only
/*
 * hong-inject: put hongrt into a running process and install one inline hook.
 *
 * Two modes, because the interesting failures are different:
 *
 *   --probe   only mmap a scratch page, dlopen the runtime and resolve its
 *             entries. If this fails, the problem is injection, not hooking.
 *   (default) additionally resolve the target symbol, emit the stub, patch the
 *             first instruction of the function, collect hits from the ring,
 *             then restore the original instruction.
 *
 * The hook is removed before exit unless --keep is given, so a failed run
 * leaves the target exactly as it was (the ring and the mapped page stay, which
 * is a documented cost of not being able to free memory in another process
 * safely while its threads are running).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "hong_inject.h"
#include "hongrt.h"
#include "hook_plan.h"

#define SCRATCH_LEN 0x20000u
#define STUB_OFF 0x1000u
#define RING_OFF 0x2000u
#define RING_CAP 256u

static struct inj *g_inj;

/* Never leave a target seized because the CLI took an early exit. The kernel
 * resumes tracees when the tracer dies anyway, but detaching explicitly also
 * restores our own bookkeeping and is what a caller should be able to rely on. */
static void cleanup(void)
{
    if (g_inj)
        inj_close(g_inj);
}

static void die(const char *what)
{
    fprintf(stderr, "hong-inject: %s\n", what);
    cleanup();
    exit(1);
}

static void msleep(unsigned ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };

    nanosleep(&ts, NULL);
}

/* Readable? Used to pin down *when* a mapping stops being there. */
static void probe_word(struct inj *in, uint64_t addr, const char *tag)
{
    uint32_t w = 0;
    ssize_t n = inj_read(in, addr, &w, sizeof(w));

    printf("probe %-14s 0x%llx -> %s", tag, (unsigned long long)addr,
           n == (ssize_t)sizeof(w) ? "ok" : "FAIL");
    if (n == (ssize_t)sizeof(w))
        printf(" (0x%08x)\n", w);
    else
        printf(" (%s)\n", strerror(errno));
}

/* mmap inside the target. PROT_READ|WRITE|EXEC, MAP_PRIVATE|ANONYMOUS; when
 * `fixed` is set the address is forced with MAP_FIXED_NOREPLACE so a failed
 * placement is an error instead of a silent different address. */
static int remote_mmap(struct inj *in, uint64_t hint, int fixed, size_t len, uint64_t *addr,
                       char *err, size_t errlen)
{
    uint64_t fn = 0;
    uint64_t flags = 0x22u | (fixed ? 0x100000u : 0u); /* PRIVATE|ANON [|FIXED_NOREPLACE] */
    uint64_t args[6] = { hint, len, 7 /* rwx */, flags, (uint64_t)-1, 0 };
    uint64_t ret = 0;

    if (inj_symbol_any(in, (const char *const[]){ "libc.so" }, 1, "mmap", &fn, err, errlen) < 0)
        return -1;
    if (inj_call(in, fn, args, &ret, err, errlen) < 0)
        return -1;
    if ((int64_t)ret < 0 || ret == 0) {
        inj_set_err(err, errlen, "target mmap(0x%llx, %zu) returned 0x%llx",
                    (unsigned long long)hint, len, (unsigned long long)ret);
        return -1;
    }
    if (fixed && ret != hint) {
        inj_set_err(err, errlen, "mmap ignored MAP_FIXED_NOREPLACE: asked 0x%llx, got 0x%llx",
                    (unsigned long long)hint, (unsigned long long)ret);
        return -1;
    }
    *addr = ret;
    return 0;
}

/* The ring is statically sized for HONGRT_MAX_HITS, but only `capacity`
 * entries are live: reading sizeof(struct hong_ring) walks off the end of the
 * page range the injector allocated, which reads as EIO several pages later. */
struct ring_hdr {
    uint32_t magic;
    uint32_t capacity;
    uint64_t total;
    uint64_t dropped;
    struct hong_policy policy[HONGRT_MAX_PROBES];
    uint32_t head;
    uint32_t tail;
    uint32_t pad0;
    uint32_t pad1;
};

static int read_ring(struct inj *in, uint64_t ring_addr, uint32_t tail, uint32_t *new_tail,
                     unsigned max_print)
{
    struct ring_hdr hdr;
    uint32_t head, queued, i, printed = 0;

    if (inj_read(in, ring_addr, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) {
        fprintf(stderr, "hong-inject: cannot read ring header at 0x%llx: %s\n",
                (unsigned long long)ring_addr, strerror(errno));
        return -1;
    }
    if (hdr.magic != HONGRT_MAGIC) {
        fprintf(stderr, "hong-inject: ring magic 0x%x, expected 0x%x\n", hdr.magic,
                HONGRT_MAGIC);
        return -1;
    }
    head = __atomic_load_n(&hdr.head, __ATOMIC_ACQUIRE);
    queued = head - tail;
    printf("ring: total=%llu dropped=%llu head=%u tail=%u queued=%u\n",
           (unsigned long long)hdr.total, (unsigned long long)hdr.dropped, head, tail, queued);
    for (i = 0; i < HONGRT_MAX_PROBES; ++i) {
        if (hdr.policy[i].enabled)
            printf("policy[%u]: action=%u retval=0x%llx hits=%llu\n", i,
                   hdr.policy[i].action, (unsigned long long)hdr.policy[i].retval,
                   (unsigned long long)hdr.policy[i].hits);
    }
    if (!queued) {
        *new_tail = tail;
        return 0;
    }
    if (queued > hdr.capacity)
        queued = hdr.capacity;
    for (i = 0; i < queued; ++i) {
        struct hong_hit hit;
        uint32_t idx = (tail + i) % hdr.capacity;

        if (inj_read(in, ring_addr + offsetof(struct hong_ring, hits) +
                             (uint64_t)idx * sizeof(struct hong_hit),
                     &hit, sizeof(hit)) != (ssize_t)sizeof(hit)) {
            fprintf(stderr, "hong-inject: cannot read hit %u\n", idx);
            break;
        }
        if (printed < max_print) {
            printf("hit seq=%llu probe=%u action=%u ret_addr=0x%llx "
                   "x0=0x%llx x1=0x%llx x2=0x%llx x7=0x%llx\n",
                   (unsigned long long)hit.seq, hit.probe_id, hit.action,
                   (unsigned long long)hit.ret_addr, (unsigned long long)hit.x[0],
                   (unsigned long long)hit.x[1], (unsigned long long)hit.x[2],
                   (unsigned long long)hit.x[7]);
            printed++;
        }
    }
    *new_tail = tail + queued;
    return (int)queued;
}

int main(int argc, char **argv)
{
    struct inj in;
    char err[256] = { 0 };
    const char *module = NULL, *symbol = NULL;
    const char *lib = "/data/local/tmp/hong6/libhongrt.so";
    pid_t pid = 0;
    int probe_only = 0, keep = 0, action = HONGRT_ACTION_LOG, window_ms = 1500, opt;
    unsigned max_print = 5;
    uint64_t retval = 1;
    uint64_t scratch = 0, handle = 0, init_fn = 0, set_fn = 0, disp = 0;
    uint64_t hook_addr = 0, ring_addr = 0;
    uint32_t orig_insn = 0;
    struct ht_hook_plan plan;
    unsigned char stub[HT_STUB_LEN];
    uint32_t tail = 0;
    int hits;

    static const struct option opts[] = {
        { "pid", required_argument, NULL, 'p' },
        { "module", required_argument, NULL, 'm' },
        { "symbol", required_argument, NULL, 's' },
        { "lib", required_argument, NULL, 'l' },
        { "ret", required_argument, NULL, 'r' },
        { "hits", required_argument, NULL, 'n' },
        { "window", required_argument, NULL, 'w' },
        { "probe", no_argument, NULL, 'P' },
        { "keep", no_argument, NULL, 'K' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };

    while ((opt = getopt_long(argc, argv, "p:m:s:l:r:n:w:PKh", opts, NULL)) != -1) {
        switch (opt) {
        case 'p':
            pid = (pid_t)atoi(optarg);
            break;
        case 'm':
            module = optarg;
            break;
        case 's':
            symbol = optarg;
            break;
        case 'l':
            lib = optarg;
            break;
        case 'r':
            retval = strtoull(optarg, NULL, 0);
            action = HONGRT_ACTION_RET;
            break;
        case 'n':
            max_print = (unsigned)atoi(optarg);
            break;
        case 'w':
            window_ms = atoi(optarg);
            break;
        case 'P':
            probe_only = 1;
            break;
        case 'K':
            keep = 1;
            break;
        default:
            fprintf(stderr,
                    "usage: %s --pid PID [--module LIB --symbol SYM [--ret VALUE]]\n"
                    "          [--lib PATH] [--hits N] [--window MS] [--probe] [--keep]\n"
                    "  --probe  inject and resolve only, do not patch\n"
                    "  --keep   leave the hook installed on exit\n",
                    argv[0]);
            return 2;
        }
    }
    if (!pid || (!probe_only && (!module || !symbol))) {
        fprintf(stderr, "hong-inject: --pid and (--module, --symbol) are required\n");
        return 2;
    }

    if (inj_open(&in, pid, err, sizeof(err)) < 0)
        die(err);
    g_inj = &in;
    atexit(cleanup);
    printf("target pid=%d driver=%s\n", (int)pid, in.drv >= 0 ? "/dev/hongtrace" : "/proc/PID/mem");

    if (inj_stop_all(&in, err, sizeof(err)) < 0)
        die(err);
    printf("stopped %d thread(s)\n", in.ntids);

    /* The hook address has to be known before allocating the stub page: the
     * 4-byte branch that replaces the first instruction reaches 128 MiB, and a
     * plain mmap lands wherever the kernel likes. */
    if (!probe_only) {
        if (inj_module_symbol(&in, module, symbol, &hook_addr, err, sizeof(err)) < 0)
            die(err);
        printf("hook %s!%s = 0x%llx\n", module, symbol, (unsigned long long)hook_addr);
    }

    {
        uint64_t hint = 0;
        int fixed = 0;

        if (hook_addr) {
            uint64_t span = 0x3C00000ull; /* 60 MiB: inside the 128 MiB reach */
            uint64_t lo = hook_addr > span ? hook_addr - span : 0x10000ull;
            uint64_t hi = hook_addr + span;

            if (inj_find_gap(&in, hook_addr, lo, hi, SCRATCH_LEN, &hint) == 0) {
                fixed = 1;
            } else {
                hint = hook_addr & ~0xFFFFull;
                printf("no free gap near the hook, hinting mmap at 0x%llx\n",
                       (unsigned long long)hint);
            }
        }
        if (remote_mmap(&in, hint, fixed, SCRATCH_LEN, &scratch, err, sizeof(err)) < 0) {
            /* A refused MAP_FIXED_NOREPLACE is not fatal: retry anywhere and let
             * the planner report the range problem honestly. */
            if (!fixed || remote_mmap(&in, 0, 0, SCRATCH_LEN, &scratch, err,
                                      sizeof(err)) < 0)
                die(err);
            fixed = 0;
        }
        printf("scratch=0x%llx (%u bytes%s), hook distance %lld\n",
               (unsigned long long)scratch, SCRATCH_LEN, fixed ? ", forced near hook" : "",
               hook_addr ? (long long)(scratch > hook_addr ? scratch - hook_addr
                                                           : hook_addr - scratch)
                         : 0LL);
    }

    {
        uint64_t dl = 0, start = 0, end = 0;
        char perms[8] = { 0 }, path[128] = { 0 };
        static const char *const mods[] = { "libdl.so", "libc.so", "ld-android.so" };

        if (inj_symbol_any(&in, mods, 3, "dlopen", &dl, err, sizeof(err)) < 0)
            die(err);
        if (inj_map_of(&in, dl, &start, &end, perms, sizeof(perms), path, sizeof(path)) == 0)
            printf("dlopen=0x%llx in [0x%llx,0x%llx) %s %s\n", (unsigned long long)dl,
                   (unsigned long long)start, (unsigned long long)end, perms, path);
    }

    if (inj_remote_dlopen(&in, scratch, SCRATCH_LEN, lib, &handle, err, sizeof(err)) < 0)
        die(err);
    printf("dlopen(\"%s\") = 0x%llx\n", lib, (unsigned long long)handle);
    probe_word(&in, scratch, "after dlopen");

    if (inj_remote_dlsym(&in, scratch, SCRATCH_LEN, handle, "hongrt_init", &init_fn, err,
                         sizeof(err)) < 0 ||
        inj_remote_dlsym(&in, scratch, SCRATCH_LEN, handle, "hongrt_set", &set_fn, err,
                         sizeof(err)) < 0 ||
        inj_remote_dlsym(&in, scratch, SCRATCH_LEN, handle, "hong_dispatch", &disp, err,
                         sizeof(err)) < 0)
        die(err);
    printf("hongrt_init=0x%llx hongrt_set=0x%llx hong_dispatch=0x%llx\n",
           (unsigned long long)init_fn, (unsigned long long)set_fn,
           (unsigned long long)disp);

    ring_addr = scratch + RING_OFF;
    {
        uint64_t args[6] = { ring_addr, RING_CAP, 0, 0, 0, 0 };
        uint64_t rc = ~0ull;

        if (inj_call(&in, init_fn, args, &rc, err, sizeof(err)) < 0)
            die(err);
        if ((int64_t)rc != 0)
            die("hongrt_init refused the ring");
        printf("hongrt_init ok, ring at 0x%llx cap=%u\n", (unsigned long long)ring_addr,
               RING_CAP);
    }
    probe_word(&in, ring_addr, "after init");

    if (probe_only) {
        (void)inj_resume_all(&in, NULL, 0);
        inj_close(&in);
        printf("PROBE OK\n");
        return 0;
    }

    if (inj_read(&in, hook_addr, &orig_insn, sizeof(orig_insn)) != sizeof(orig_insn))
        die("cannot read the instruction under the patch");
    printf("original instruction = 0x%08x\n", orig_insn);

    {
        enum ht_hook_why why = ht_hook_plan_inline(&plan, hook_addr, scratch + STUB_OFF,
                                                   orig_insn, 1, disp);

        if (why != HT_HOOK_OK)
            die(ht_hook_why_str(why));
    }
    if (ht_hook_emit_stub(&plan, stub, sizeof(stub)) != 0)
        die("stub emission failed");
    /* Executable bytes go through ptrace: it is the only path the kernel follows
 * with icache maintenance, and a patch the core keeps executing from cache is
 * indistinguishable from no patch at all. */
    if (inj_poke(&in, scratch + STUB_OFF, stub, sizeof(stub)) != (int)sizeof(stub))
        die("cannot write the stub into the target");
    printf("stub at 0x%llx, patch 0x%08x -> 0x%08x\n", (unsigned long long)(scratch + STUB_OFF),
           orig_insn, plan.patch_insn);

    {
        uint64_t args[6] = { 1, (uint64_t)action, retval, 0, 0, 0 };
        uint64_t rc = ~0ull;

        if (inj_call(&in, set_fn, args, &rc, err, sizeof(err)) < 0)
            die(err);
        if ((int64_t)rc != 0)
            die("hongrt_set refused the policy");
        printf("policy: probe 1 action=%s retval=0x%llx\n",
               action == HONGRT_ACTION_RET ? "ret" : "log", (unsigned long long)retval);
    }

    if (inj_poke(&in, hook_addr, &plan.patch_insn, sizeof(plan.patch_insn)) !=
        (int)sizeof(plan.patch_insn))
        die("cannot patch the target instruction");
    {
        /* Read it back: a "successful" write that did not land is the failure
         * mode this whole path exists to rule out. */
        uint32_t back = 0;

        if (inj_read(&in, hook_addr, &back, sizeof(back)) == (ssize_t)sizeof(back))
            printf("patch readback = 0x%08x (%s)\n", back,
                   back == plan.patch_insn ? "landed" : "DID NOT LAND");
        else
            printf("patch readback failed: %s\n", strerror(errno));
    }
    printf("patched, resuming for %d ms\n", window_ms);

    /*
     * Decisive check before trusting the target's own loop: call the patched
     * function once, from here. If the patch is live this goes through the
     * stub, the dispatcher applies the policy and returns retval; if it is not
     * live we get the original behaviour and know the problem is the write,
     * not the target. Either answer is worth more than watching a log.
     */
    {
        uint64_t args[6] = { 0x42, 0, 0, 0, 0, 0 };
        uint64_t got = ~0ull;

        if (inj_call(&in, hook_addr, args, &got, err, sizeof(err)) == 0)
            printf("direct call after patch: hong_target_check(0x42) = 0x%llx (%s)\n",
                   (unsigned long long)got, got == 1 ? "hook applied" : "hook NOT applied");
        else
            printf("direct call after patch failed: %s\n", err);
    }
    probe_word(&in, ring_addr, "after direct");

    if (inj_resume_all(&in, err, sizeof(err)) < 0)
        die(err);
    msleep((unsigned)window_ms);

    if (inj_stop_all(&in, err, sizeof(err)) < 0)
        die(err);
    probe_word(&in, ring_addr, "after window");
    probe_word(&in, hook_addr, "hook after win");
    hits = read_ring(&in, ring_addr, tail, &tail, max_print);

    if (!keep) {
        if (inj_poke(&in, hook_addr, &orig_insn, sizeof(orig_insn)) !=
            (int)sizeof(orig_insn))
            fprintf(stderr, "hong-inject: FAILED to restore the original instruction\n");
        else
            printf("restored 0x%08x at 0x%llx\n", orig_insn, (unsigned long long)hook_addr);
    } else {
        printf("hook left installed (--keep)\n");
    }

    (void)inj_resume_all(&in, NULL, 0);
    inj_close(&in);
    printf("%s: hits=%d\n", hits > 0 ? "INJECT OK" : "INJECT NO HITS", hits);
    return hits > 0 ? 0 : 1;
}