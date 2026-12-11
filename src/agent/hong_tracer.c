// SPDX-License-Identifier: GPL-2.0-only
/*
 * User-space breakpoint tracer (layer 4 of the four layer model).
 *
 * Lifecycle of one hook:
 *   seize every thread of the target with PTRACE_O_TRACECLONE
 *   arm a BRK #id at the resolved VA through the memory backend
 *   on hit: read NT_PRSTATUS, publish the hit, then either redirect
 *           (x0 = retval; pc = lr) or single-step the original instruction
 *           with the BRK temporarily lifted
 *
 * All ptrace calls happen on one thread. The RPC/front-end thread only enqueues
 * jobs and waits on the condition variable, which is why hk_hook_add() looks
 * synchronous from the outside.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "hong_arch.h"
#include "hong_tracer.h"

#ifndef NT_FPREGSET
#define NT_FPREGSET 2
#endif

#define HK_MAX_HOOKS ((int)HT_PROBE_MAX)
#define HK_MAX_THREADS 1024
#define HK_MAX_HITS 4096
#define HK_STEP_TRIES 500 /* x 2 ms = 1 s ceiling on one single step */

struct hk_hook {
    int used;
    int armed;
    int err;
    ht_u32 probe_id;
    ht_u32 pid;
    ht_u64 addr;
    ht_u32 orig;
    ht_u32 action;
    ht_u32 tag;
    ht_u64 retval;
    ht_u64 hits;
    ht_u32 max_hits;
    ht_u32 predicate;
    ht_u32 pred_idx;
    ht_u64 pred_mask;
    ht_u64 pred_value;
    ht_u32 fp_args;
    ht_u32 filtered;
    ht_u32 rearm_fail;
};

struct hk_thread {
    int used;
    pid_t tid;
    ht_u32 tgid;
};

enum { HK_JOB_NONE = 0, HK_JOB_ATTACH = 1, HK_JOB_DETACH = 2, HK_JOB_SEIZE = 3 };

static struct hk_backend *hk_be;
static pthread_t hk_self;
static pthread_mutex_t hk_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t hk_cond = PTHREAD_COND_INITIALIZER;
static int hk_running;
static int hk_stop;

static struct hk_hook hk_hooks[HK_MAX_HOOKS];
static struct hk_thread hk_threads[HK_MAX_THREADS];

static struct hk_hit hk_ring[HK_MAX_HITS];
static unsigned hk_ring_head, hk_ring_tail, hk_ring_count;
static ht_u64 hk_ring_dropped;

static int hk_job_kind;
static int hk_job_slot;
static ht_u32 hk_job_tgid;
static int hk_job_done;
static int hk_job_err;
static int hk_debug;

static void hk_dbg(const char *fmt, ...)
{
    va_list ap;

    if (!hk_debug)
        return;
    va_start(ap, fmt);
    fputs("hong-tracer: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static void hk_msg(char *err, size_t len, const char *fmt, ...)
{
    va_list ap;

    if (!err || !len)
        return;
    va_start(ap, fmt);
    vsnprintf(err, len, fmt, ap);
    va_end(ap);
}

const char *hk_arch_name(void)
{
    return HK_ARCH_NAME;
}

/* ------------------------------------------------------------ thread table */

static int hk_thread_find(pid_t tid)
{
    int i;

    for (i = 0; i < HK_MAX_THREADS; ++i)
        if (hk_threads[i].used && hk_threads[i].tid == tid)
            return i;
    return -1;
}

static int hk_thread_add(pid_t tid, ht_u32 tgid)
{
    int i;

    if (hk_thread_find(tid) >= 0)
        return 0;
    for (i = 0; i < HK_MAX_THREADS; ++i) {
        if (!hk_threads[i].used) {
            hk_threads[i].used = 1;
            hk_threads[i].tid = tid;
            hk_threads[i].tgid = tgid;
            return 0;
        }
    }
    return -1;
}

static void hk_thread_del(pid_t tid)
{
    int i = hk_thread_find(tid);

    if (i >= 0)
        memset(&hk_threads[i], 0, sizeof(hk_threads[i]));
}

static ht_u32 hk_thread_tgid(pid_t tid)
{
    int i = hk_thread_find(tid);

    return i < 0 ? 0 : hk_threads[i].tgid;
}

/* -------------------------------------------------------------- hook table */

static struct hk_hook *hk_hook_by_id(ht_u32 probe_id)
{
    int i;

    for (i = 0; i < HK_MAX_HOOKS; ++i)
        if (hk_hooks[i].used && hk_hooks[i].probe_id == probe_id)
            return &hk_hooks[i];
    return NULL;
}

/* addr is already normalized by hk_arch_hit_addr(): match it exactly.
 * A len-based fallback used to catch post-trap PCs, but on AArch64 a trap at
 * addr+4 is a different instruction (or a different hook) and must not be
 * attributed to this one. */
static struct hk_hook *hk_hook_by_addr(ht_u32 tgid, ht_u64 addr)
{
    int i;

    for (i = 0; i < HK_MAX_HOOKS; ++i) {
        struct hk_hook *h = &hk_hooks[i];

        if (!h->used || h->pid != tgid)
            continue;
        if (h->addr == addr)
            return h;
    }
    return NULL;
}

/* --------------------------------------------------------------- hit queue */

static void hk_push_hit_locked(const struct hk_hit *hit)
{
    if (hk_ring_count == HK_MAX_HITS) {
        ++hk_ring_dropped;
        return;
    }
    hk_ring[hk_ring_tail] = *hit;
    hk_ring_tail = (hk_ring_tail + 1u) % HK_MAX_HITS;
    ++hk_ring_count;
    pthread_cond_broadcast(&hk_cond);
}

static void hk_record_hit(ht_u32 probe_id, ht_u32 action, ht_u32 tag, ht_u64 retval,
                          ht_u32 pid, ht_u32 tid, const struct ht_regs *regs)
{
    struct hk_hit hit;

    memset(&hit, 0, sizeof(hit));
    hit.probe_id = probe_id;
    hit.pid = pid;
    hit.tid = tid;
    hit.action = action;
    hit.tag = tag;
    hit.retval = retval;
    hit.regs = *regs;
    {
        struct timespec ts;

        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
            hit.mono_ns = (ht_u64)ts.tv_sec * 1000000000ull + (ht_u64)ts.tv_nsec;
    }
    pthread_mutex_lock(&hk_lock);
    hk_push_hit_locked(&hit);
    pthread_mutex_unlock(&hk_lock);
}

/* ------------------------------------------------------------ ptrace helpers */

static void hk_thread_forget(pid_t tid)
{
    pthread_mutex_lock(&hk_lock);
    hk_thread_del(tid);
    pthread_mutex_unlock(&hk_lock);
}

static void hk_cont(pid_t tid)
{
    if (ptrace(PTRACE_CONT, tid, NULL, NULL) < 0) {
        hk_dbg("tid %d: PTRACE_CONT failed: %s", (int)tid, strerror(errno));
        if (errno == ESRCH)
            hk_thread_forget(tid);
    }
}

static void hk_cont_signal(pid_t tid, int sig)
{
    if (ptrace(PTRACE_CONT, tid, NULL, (void *)(long)sig) < 0) {
        hk_dbg("tid %d: PTRACE_CONT(%d) failed: %s", (int)tid, sig, strerror(errno));
        if (errno == ESRCH)
            hk_thread_forget(tid);
    }
}

static void hk_mark_failed(ht_u32 probe_id)
{
    pthread_mutex_lock(&hk_lock);
    {
        struct hk_hook *h = hk_hook_by_id(probe_id);

        if (h) {
            ++h->rearm_fail;
            h->armed = 0;
        }
    }
    pthread_mutex_unlock(&hk_lock);
}

static void hk_mark_disarmed(ht_u32 probe_id)
{
    pthread_mutex_lock(&hk_lock);
    {
        struct hk_hook *h = hk_hook_by_id(probe_id);

        if (h)
            h->armed = 0;
    }
    pthread_mutex_unlock(&hk_lock);
}

static void hk_note_filtered(ht_u32 probe_id)
{
    pthread_mutex_lock(&hk_lock);
    {
        struct hk_hook *h = hk_hook_by_id(probe_id);

        if (h)
            ++h->filtered;
    }
    pthread_mutex_unlock(&hk_lock);
}

/*
 * Put orig back, single-step it, then (optionally) re-arm.
 *
 * The return value of every memory write matters: if restoring fails, leaving
 * the BRK at pc and calling PTRACE_CONT would trap again immediately. In that
 * case the probe is marked dead and pc is advanced past the BRK so the target
 * keeps running instead of spinning in the tracer.
 */
static void hk_step_and_rearm(pid_t tid, ht_u32 tgid, ht_u64 addr, ht_u32 orig, ht_u32 id,
                              int rearm)
{
    int tries;

    if (hk_bp_poke(hk_be, tgid, addr, orig, sizeof(orig)) < 0) {
        unsigned char raw[HK_PRSTATUS_SIZE];
        struct iovec iov = { raw, sizeof(raw) };

        hk_dbg("tid %d: restore poke at 0x%llx failed: %s", (int)tid,
               (unsigned long long)addr, strerror(errno));
        hk_mark_failed(id);
        if (ptrace(PTRACE_GETREGSET, tid, (void *)(long)NT_PRSTATUS, &iov) == 0) {
            struct ht_regs regs;

            hk_arch_capture(raw, &regs);
            hk_arch_set_pc(raw, regs.pc + hk_bp_len());
            iov.iov_len = sizeof(raw);
            (void)ptrace(PTRACE_SETREGSET, tid, (void *)(long)NT_PRSTATUS, &iov);
        }
        hk_cont(tid);
        return;
    }
    if (ptrace(PTRACE_SINGLESTEP, tid, NULL, NULL) < 0) {
        hk_dbg("tid %d: PTRACE_SINGLESTEP failed: %s", (int)tid, strerror(errno));
        if (rearm && hk_bp_poke(hk_be, tgid, addr, hk_bp_insn(id), hk_bp_len()) < 0)
            hk_mark_failed(id);
        hk_cont(tid);
        return;
    }
    for (tries = 0; tries < HK_STEP_TRIES; ++tries) {
        int st;
        pid_t w = waitpid(tid, &st, __WALL | WNOHANG);

        if (w == tid)
            break;
        if (w < 0 && errno != EINTR)
            break;
        {
            struct timespec ts = { 0, 2 * 1000 * 1000 };

            nanosleep(&ts, NULL);
        }
    }
    if (tries == HK_STEP_TRIES)
        hk_dbg("tid %d: single-step wait timed out", (int)tid);
    if (!rearm) {
        hk_cont(tid);
        return;
    }
    /* Re-arm even if the step timed out: a missing BRK is worse than a stray stop. */
    if (hk_bp_poke(hk_be, tgid, addr, hk_bp_insn(id), hk_bp_len()) < 0) {
        hk_dbg("tid %d: rearm poke at 0x%llx failed: %s", (int)tid,
               (unsigned long long)addr, strerror(errno));
        hk_mark_failed(id);
    }
    hk_cont(tid);
}

/* Returns 1 when the stop was consumed (no signal is forwarded). */
static int hk_handle_bp(pid_t tid, ht_u32 tgid)
{
    unsigned char raw[HK_PRSTATUS_SIZE];
    struct iovec iov = { raw, sizeof(raw) };
    struct ht_regs regs;
    struct hk_hook *h;
    ht_u64 addr, retval, hits;
    ht_u32 action, id, tag, orig, max_hits, fp_args, pred_idx;
    ht_u64 pred_mask, pred_value;
    ht_u32 predicate;
    int skipped = 0, emit = 1, retire = 0;

    if (ptrace(PTRACE_GETREGSET, tid, (void *)(long)NT_PRSTATUS, &iov) < 0) {
        hk_dbg("tid %d: GETREGSET failed (%s)", (int)tid, strerror(errno));
        return 0;
    }
    hk_arch_capture(raw, &regs);
    addr = hk_arch_hit_addr(regs.pc);

    pthread_mutex_lock(&hk_lock);
    h = hk_hook_by_addr(tgid, addr);
    if (!h) {
        pthread_mutex_unlock(&hk_lock);
        hk_dbg("tid %d tgid %u: trap at 0x%llx is not ours", (int)tid, tgid,
               (unsigned long long)addr);
        return 0; /* not ours: let the signal through */
    }
    hk_dbg("tid %d tgid %u: hit probe %u at 0x%llx", (int)tid, tgid, h->probe_id,
           (unsigned long long)addr);
    ++h->hits;
    hits = h->hits;
    action = h->action;
    id = h->probe_id;
    tag = h->tag;
    orig = h->orig;
    retval = h->retval;
    max_hits = h->max_hits;
    fp_args = h->fp_args;
    predicate = h->predicate;
    pred_idx = h->pred_idx;
    pred_mask = h->pred_mask;
    pred_value = h->pred_value;
    if (max_hits && hits >= max_hits)
        retire = 1;
    pthread_mutex_unlock(&hk_lock);

    if (fp_args) {
        unsigned char fp_raw[HK_FPREGSET_SIZE];
        struct iovec fiov = { fp_raw, sizeof(fp_raw) };

        if (ptrace(PTRACE_GETREGSET, tid, (void *)(long)NT_FPREGSET, &fiov) == 0)
            hk_arch_capture_fp(fp_raw, &regs);
    }
    if (predicate) {
        if (pred_idx >= HT_REG_COUNT ||
            (regs.x[pred_idx] & pred_mask) != pred_value)
            emit = 0;
    }
    if (!emit)
        hk_note_filtered(id);

    regs.pc = addr;
    regs.flags = HT_REGS_F_PROBE;

    if (action == HK_ACTION_RET) {
        if (hk_arch_skip(hk_be, tgid, raw, retval) == 0) {
            iov.iov_len = sizeof(raw);
            if (ptrace(PTRACE_SETREGSET, tid, (void *)(long)NT_PRSTATUS, &iov) == 0)
                skipped = 1;
        }
    }

    if (skipped) {
        regs.flags |= HT_REGS_F_SKIPPED;
        if (emit) {
            hk_record_hit(id, action, tag, retval, tgid, (ht_u32)tid, &regs);
            (void)hk_emit_hit(hk_be, tag, tgid, (ht_u32)tid, id, &regs, addr);
        }
        hk_dbg("tid %d: ret skip probe %u -> cont", (int)tid, id);
        if (retire) {
            if (hk_bp_poke(hk_be, tgid, addr, orig, hk_bp_len()) < 0)
                hk_mark_failed(id);
            else
                hk_mark_disarmed(id);
        }
        hk_cont(tid);
        return 1;
    }

    /* Log path (or a failed redirect): run the original instruction for real. */
    if (emit) {
        hk_record_hit(id, HK_ACTION_LOG, tag, 0, tgid, (ht_u32)tid, &regs);
        (void)hk_emit_hit(hk_be, tag, tgid, (ht_u32)tid, id, &regs, addr);
    }
    hk_arch_set_pc(raw, addr); /* undo the arch trap advance before the step */
    iov.iov_len = sizeof(raw);
    if (ptrace(PTRACE_SETREGSET, tid, (void *)(long)NT_PRSTATUS, &iov) < 0)
        hk_dbg("tid %d: SETREGSET before step failed: %s", (int)tid, strerror(errno));
    hk_step_and_rearm(tid, tgid, addr, orig, id, !retire);
    if (retire)
        hk_mark_disarmed(id);
    return 1;
}

static void hk_handle_stop(pid_t tid, int status)
{
    unsigned event;
    int sig;

    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        hk_dbg("tid %d: exited/terminated (status 0x%x)", (int)tid, status);
        hk_thread_forget(tid);
        return;
    }
    if (!WIFSTOPPED(status))
        return;

    sig = WSTOPSIG(status);
    event = (unsigned)status >> 16;
    hk_dbg("tid %d: stop sig=%d event=%u", (int)tid, sig, event);

    if (event == PTRACE_EVENT_CLONE) {
        unsigned long new_tid = 0;

        if (ptrace(PTRACE_GETEVENTMSG, tid, NULL, &new_tid) == 0 && new_tid) {
            pthread_mutex_lock(&hk_lock);
            (void)hk_thread_add((pid_t)new_tid, hk_thread_tgid(tid));
            pthread_mutex_unlock(&hk_lock);
        }
        hk_cont(tid);
        return;
    }
    if (event == PTRACE_EVENT_STOP) { /* fresh thread or group stop */
        hk_cont(tid);
        return;
    }
    if (sig == SIGTRAP && event == 0) {
        if (hk_handle_bp(tid, hk_thread_tgid(tid)))
            return;
        hk_dbg("tid %d: unrelated SIGTRAP forwarded", (int)tid);
        hk_cont_signal(tid, SIGTRAP);
        return;
    }
    if (hk_debug) {
        siginfo_t si;

        if (ptrace(PTRACE_GETSIGINFO, tid, NULL, &si) == 0)
            hk_dbg("tid %d: signal %d code %d addr %p", (int)tid, sig, si.si_code, si.si_addr);
    }
    hk_cont_signal(tid, sig);
}

/* -------------------------------------------------------------------- jobs */

static int hk_seize_pid(ht_u32 pid)
{
    char dir[64];
    DIR *d;
    struct dirent *de;
    int added = 0, tracked = 0;

    snprintf(dir, sizeof(dir), "/proc/%u/task", pid);
    d = opendir(dir);
    if (!d)
        return -1;

    while ((de = readdir(d)) != NULL) {
        char *end = NULL;
        long tid = strtol(de->d_name, &end, 10);
        int slot, known;

        if (!end || *end || tid <= 0)
            continue;
        pthread_mutex_lock(&hk_lock);
        known = hk_thread_find((pid_t)tid) >= 0;
        slot = known ? 0 : hk_thread_add((pid_t)tid, pid);
        pthread_mutex_unlock(&hk_lock);
        if (known) {
            ++tracked; /* already seized by an earlier hook on this pid */
            continue;
        }
        if (slot < 0)
            continue;
        if (ptrace(PTRACE_SEIZE, (pid_t)tid, NULL, (void *)(long)PTRACE_O_TRACECLONE) < 0) {
            int e = errno;

            hk_thread_forget((pid_t)tid);
            if (e == EPERM) {
                closedir(d);
                errno = EPERM;
                return -1;
            }
            continue; /* thread disappeared mid-scan */
        }
        ++added;
    }
    closedir(d);
    if (!added && !tracked) {
        errno = ESRCH;
        return -1;
    }
    return 0;
}

static void hk_do_attach(int slot)
{
    struct hk_hook spec;
    ht_u32 id;
    int rc = 0;

    pthread_mutex_lock(&hk_lock);
    spec = hk_hooks[slot];
    pthread_mutex_unlock(&hk_lock);

    if (hk_seize_pid(spec.pid) < 0)
        rc = -errno;
    if (!rc) {
        ht_u32 orig = 0;

        id = (ht_u32)hk_bp_arm(hk_be, spec.pid, spec.addr, spec.probe_id, &orig);
        if ((int)id < 0) {
            rc = -(errno ? errno : EFAULT);
        } else {
            pthread_mutex_lock(&hk_lock);
            hk_hooks[slot].probe_id = id;
            hk_hooks[slot].orig = orig;
            hk_hooks[slot].armed = 1;
            hk_hooks[slot].err = 0;
            pthread_mutex_unlock(&hk_lock);
            return;
        }
    }
    pthread_mutex_lock(&hk_lock);
    hk_hooks[slot].err = -rc;
    pthread_mutex_unlock(&hk_lock);
}

static void hk_do_detach(int slot)
{
    struct hk_hook spec;

    pthread_mutex_lock(&hk_lock);
    spec = hk_hooks[slot];
    pthread_mutex_unlock(&hk_lock);
    if (spec.used)
        (void)hk_bp_restore(hk_be, spec.pid, spec.addr, spec.orig, spec.probe_id);
    pthread_mutex_lock(&hk_lock);
    hk_hooks[slot].armed = 0;
    pthread_mutex_unlock(&hk_lock);
}

static void hk_job_finish(int err)
{
    pthread_mutex_lock(&hk_lock);
    hk_job_err = err;
    hk_job_done = 1;
    pthread_cond_broadcast(&hk_cond);
    pthread_mutex_unlock(&hk_lock);
}

/* Caller holds hk_lock. */
static int hk_wait_job(int timeout_ms)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_REALTIME, &ts) < 0)
        return -1;
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    while (!hk_job_done) {
        if (pthread_cond_timedwait(&hk_cond, &hk_lock, &ts) == ETIMEDOUT)
            return -1;
    }
    return 0;
}

/* Stop every tracee so PTRACE_DETACH cannot fail and strand the target. */
static void hk_detach_all(void)
{
    int i;

    for (i = 0; i < HK_MAX_THREADS; ++i) {
        pid_t tid;
        int tries;

        pthread_mutex_lock(&hk_lock);
        tid = hk_threads[i].used ? hk_threads[i].tid : 0;
        pthread_mutex_unlock(&hk_lock);
        if (tid <= 0)
            continue;

        (void)ptrace(PTRACE_INTERRUPT, tid, NULL, NULL);
        for (tries = 0; tries < 200; ++tries) {
            int st;
            pid_t w = waitpid(tid, &st, __WALL | WNOHANG);

            if (w == tid || (w < 0 && errno != EINTR))
                break;
            {
                struct timespec ts = { 0, 1000 * 1000 };

                nanosleep(&ts, NULL);
            }
        }
        (void)ptrace(PTRACE_DETACH, tid, NULL, NULL);
        hk_thread_forget(tid);
    }
}

static void hk_cleanup(void)
{
    int i;

    pthread_mutex_lock(&hk_lock);
    for (i = 0; i < HK_MAX_HOOKS; ++i) {
        const struct hk_hook *h = &hk_hooks[i];

        if (h->used)
            (void)hk_bp_restore(hk_be, h->pid, h->addr, h->orig, h->probe_id);
    }
    pthread_mutex_unlock(&hk_lock);
    hk_detach_all();
}

static void *hk_loop(void *arg)
{
    (void)arg;

    for (;;) {
        int kind, slot, tgid, did = 0;

        pthread_mutex_lock(&hk_lock);
        if (hk_stop) {
            pthread_mutex_unlock(&hk_lock);
            break;
        }
        kind = hk_job_kind;
        hk_job_kind = HK_JOB_NONE;
        slot = hk_job_slot;
        tgid = (int)hk_job_tgid;
        pthread_mutex_unlock(&hk_lock);

        if (kind == HK_JOB_SEIZE) {
            int rc = hk_seize_pid((ht_u32)tgid);

            hk_job_finish(rc < 0 ? errno : 0);
            did = 1;
        } else if (kind == HK_JOB_ATTACH) {
            hk_do_attach(slot);
            hk_job_finish(0);
            did = 1;
        } else if (kind == HK_JOB_DETACH) {
            hk_do_detach(slot);
            hk_job_finish(0);
            did = 1;
        }

        for (;;) {
            int st;
            pid_t tid = waitpid(-1, &st, __WALL | WNOHANG);

            if (tid <= 0)
                break;
            hk_handle_stop(tid, st);
            did = 1;
        }
        if (!did) {
            struct timespec ts = { 0, 1000 * 1000 };

            nanosleep(&ts, NULL);
        }
    }
    hk_cleanup();
    return NULL;
}

/* ------------------------------------------------------------------ public */

int hk_tracer_start(struct hk_backend *backend, char *err, size_t errlen)
{
    if (hk_running) {
        hk_msg(err, errlen, "tracer already running");
        return -1;
    }
    hk_be = backend;
    hk_stop = 0;
    hk_debug = getenv("HK_TRACE_DEBUG") != NULL;
    if (pthread_create(&hk_self, NULL, hk_loop, NULL) != 0) {
        hk_msg(err, errlen, "pthread_create failed");
        return -1;
    }
    hk_running = 1;
    if (err && errlen)
        err[0] = '\0';
    return 0;
}

void hk_tracer_stop(void)
{
    if (!hk_running)
        return;
    pthread_mutex_lock(&hk_lock);
    hk_stop = 1;
    hk_job_kind = HK_JOB_NONE;
    pthread_cond_broadcast(&hk_cond);
    pthread_mutex_unlock(&hk_lock);
    pthread_join(hk_self, NULL);
    hk_running = 0;
}

int hk_hook_add(const struct hk_hook_spec *spec, struct hk_hook_info *out, char *err,
                size_t errlen)
{
    struct hk_hook *h;
    ht_u32 id = spec->probe_id;
    int slot = -1, i;

    if (!hk_running) {
        hk_msg(err, errlen, "tracer not running");
        return -1;
    }
    if (!spec->pid || !spec->addr) {
        hk_msg(err, errlen, "pid and addr are required");
        return -1;
    }

    pthread_mutex_lock(&hk_lock);
    if (id && hk_hook_by_id(id)) {
        pthread_mutex_unlock(&hk_lock);
        hk_msg(err, errlen, "probe id %u already armed", id);
        return -1;
    }
    for (i = 0; i < HK_MAX_HOOKS; ++i)
        if (!hk_hooks[i].used) {
            slot = i;
            break;
        }
    if (slot < 0) {
        pthread_mutex_unlock(&hk_lock);
        hk_msg(err, errlen, "probe table full");
        return -1;
    }
    if (!id) {
        ht_u32 cand;

        for (cand = 1; cand <= HK_MAX_HOOKS; ++cand) {
            if (!hk_hook_by_id(cand)) {
                id = cand;
                break;
            }
        }
    }
    h = &hk_hooks[slot];
    memset(h, 0, sizeof(*h));
    h->used = 1;
    h->probe_id = id;
    h->pid = spec->pid;
    h->addr = spec->addr;
    h->action = spec->action;
    h->tag = spec->tag;
    h->retval = spec->retval;
    h->max_hits = spec->max_hits;
    h->predicate = spec->predicate;
    h->pred_idx = spec->pred_idx;
    h->pred_mask = spec->pred_mask;
    h->pred_value = spec->pred_value;
    h->fp_args = spec->fp_args;

    hk_job_kind = HK_JOB_ATTACH;
    hk_job_slot = slot;
    hk_job_done = 0;
    pthread_cond_broadcast(&hk_cond);
    if (hk_wait_job(5000) < 0) {
        memset(h, 0, sizeof(*h));
        pthread_mutex_unlock(&hk_lock);
        hk_msg(err, errlen, "tracer did not answer");
        return -1;
    }
    if (!h->armed) {
        int e = h->err ? h->err : EFAULT;

        memset(h, 0, sizeof(*h));
        pthread_mutex_unlock(&hk_lock);
        hk_msg(err, errlen, "arm failed: %s", strerror(e));
        errno = e;
        return -1;
    }
    if (out) {
        out->probe_id = h->probe_id;
        out->pid = h->pid;
        out->addr = h->addr;
        out->orig = h->orig;
        out->action = h->action;
        out->tag = h->tag;
        out->retval = h->retval;
        out->hits = 0;
        out->filtered = 0;
        out->fp_args = h->fp_args;
        out->armed = 1;
        out->max_hits = h->max_hits;
        out->rearm_fail = 0;
    }
    pthread_mutex_unlock(&hk_lock);
    if (err && errlen)
        err[0] = '\0';
    return 0;
}

int hk_hook_remove(ht_u32 probe_id, struct hk_hook_info *out, char *err, size_t errlen)
{
    struct hk_hook *h;
    struct hk_hook snapshot;
    int slot;

    if (!hk_running) {
        hk_msg(err, errlen, "tracer not running");
        return -1;
    }
    pthread_mutex_lock(&hk_lock);
    h = hk_hook_by_id(probe_id);
    if (!h) {
        pthread_mutex_unlock(&hk_lock);
        hk_msg(err, errlen, "probe %u is not armed", probe_id);
        return -1;
    }
    slot = (int)(h - hk_hooks);
    snapshot = *h;
    hk_job_kind = HK_JOB_DETACH;
    hk_job_slot = slot;
    hk_job_done = 0;
    pthread_cond_broadcast(&hk_cond);
    if (hk_wait_job(3000) < 0) {
        /* Do not clear the slot: the DETACH job may still run later and would
         * then skip the restore, leaving an orphan BRK in the target. */
        pthread_mutex_unlock(&hk_lock);
        hk_msg(err, errlen, "tracer did not answer detach for probe %u", probe_id);
        errno = ETIMEDOUT;
        return -1;
    }
    memset(h, 0, sizeof(*h));
    pthread_mutex_unlock(&hk_lock);

    if (out) {
        out->probe_id = snapshot.probe_id;
        out->pid = snapshot.pid;
        out->addr = snapshot.addr;
        out->orig = snapshot.orig;
        out->action = snapshot.action;
        out->tag = snapshot.tag;
        out->retval = snapshot.retval;
        out->hits = snapshot.hits;
        out->filtered = snapshot.filtered;
        out->fp_args = snapshot.fp_args;
        out->armed = snapshot.armed ? 1u : 0u;
        out->max_hits = snapshot.max_hits;
        out->rearm_fail = snapshot.rearm_fail;
    }
    if (err && errlen)
        err[0] = '\0';
    return 0;
}

int hk_hook_list(struct hk_hook_info *out, int max)
{
    int i, n = 0;

    if (!out || max <= 0)
        return 0;
    pthread_mutex_lock(&hk_lock);
    for (i = 0; i < HK_MAX_HOOKS && n < max; ++i) {
        const struct hk_hook *h = &hk_hooks[i];

        if (!h->used)
            continue;
        out[n].probe_id = h->probe_id;
        out[n].pid = h->pid;
        out[n].addr = h->addr;
        out[n].orig = h->orig;
        out[n].action = h->action;
        out[n].tag = h->tag;
        out[n].retval = h->retval;
        out[n].hits = h->hits;
        out[n].filtered = h->filtered;
        out[n].fp_args = h->fp_args;
        out[n].armed = h->armed ? 1u : 0u;
        out[n].max_hits = h->max_hits;
        out[n].rearm_fail = h->rearm_fail;
        ++n;
    }
    pthread_mutex_unlock(&hk_lock);
    return n;
}

int hk_hits_drain(struct hk_hit *out, int max, int wait_ms)
{
    int n = 0;

    if (!out || max <= 0)
        return 0;
    pthread_mutex_lock(&hk_lock);
    if (!hk_ring_count && wait_ms > 0) {
        struct timespec ts;

        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += wait_ms / 1000;
        ts.tv_nsec += (long)(wait_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        while (!hk_ring_count) {
            if (pthread_cond_timedwait(&hk_cond, &hk_lock, &ts) == ETIMEDOUT)
                break;
        }
    }
    while (hk_ring_count && n < max) {
        out[n++] = hk_ring[hk_ring_head];
        hk_ring_head = (hk_ring_head + 1u) % HK_MAX_HITS;
        --hk_ring_count;
    }
    pthread_mutex_unlock(&hk_lock);
    return n;
}

ht_u64 hk_hits_dropped(void)
{
    ht_u64 n;

    pthread_mutex_lock(&hk_lock);
    n = hk_ring_dropped;
    pthread_mutex_unlock(&hk_lock);
    return n;
}

int hk_attach_pid(ht_u32 pid, char *err, size_t errlen)
{
    int rc;

    if (!hk_running) {
        hk_msg(err, errlen, "tracer not running");
        return -1;
    }
    pthread_mutex_lock(&hk_lock);
    hk_job_kind = HK_JOB_SEIZE;
    hk_job_tgid = pid;
    hk_job_done = 0;
    pthread_cond_broadcast(&hk_cond);
    rc = hk_wait_job(5000);
    if (rc == 0 && hk_job_err) {
        int e = hk_job_err;

        pthread_mutex_unlock(&hk_lock);
        hk_msg(err, errlen, "attach failed: %s", strerror(e));
        errno = e;
        return -1;
    }
    pthread_mutex_unlock(&hk_lock);
    if (rc < 0) {
        hk_msg(err, errlen, "tracer did not answer");
        return -1;
    }
    if (err && errlen)
        err[0] = '\0';
    return 0;
}