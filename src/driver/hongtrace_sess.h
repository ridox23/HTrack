/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HONGTRACE_SESS_H
#define HONGTRACE_SESS_H

#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include "hongtrace_queue.h"
#include "hongtrace_uapi.h"

#if IS_ENABLED(CONFIG_KPROBES)
#include <linux/kprobes.h>
#define HT_HAS_KPROBES 1
#else
#define HT_HAS_KPROBES 0
#endif

#define HT_CTX_MAX 8u
#define HT_RING_CAP_DEF 2048u
#define HT_KPROBE_CAP HT_PROBE_MAX

struct ht_ctx;

/* One user-space breakpoint, owned by exactly one session. */
struct ht_bp {
    bool used;
    bool armed;
    ht_u32 probe_id;
    ht_u32 pid;
    u32 orig_insn;
    u32 flags;
    u32 max_hits; /* 0 = unlimited; retire the probe once this many hits landed */
    unsigned long addr;
    atomic64_t hits;
    atomic64_t filtered;
    atomic64_t dropped;
};

#if HT_HAS_KPROBES
struct ht_kp {
    bool used;
    bool is_ret; /* kretprobe instead of kprobe */
    ht_u32 probe_id;
    ht_u32 pid;
    u32 reg_set;
    u32 sample_n;
    u32 max_hits;
    u32 predicate;
    u32 pred_idx;
    u32 pred_mask;
    u64 pred_value;
    unsigned long kaddr;
    char symbol[HT_SYMBOL_MAX];
    struct kprobe kp;
    struct kretprobe krp;
    struct ht_ctx *owner;
    atomic64_t hits;
    atomic64_t filtered;
    atomic64_t dropped;
    atomic64_t misses;
};
#endif

/*
 * Per-open session: its own ring, probes, heartbeat, filter and counters.
 * No global reader slot - every event source belongs to exactly one session.
 * Stealth deliberately stays global (it changes kernel-visible state).
 */
enum ht_ctx_state {
    HT_CTX_FREE = 0,
    HT_CTX_ACTIVE,
    HT_CTX_CLOSING,
};

struct ht_ctx {
    enum ht_ctx_state state; /* transitions under ht_ctx_lock */
    u32 index;
    struct file *owner;
    ht_u32 owner_pid;

    struct ht_queue ring;
    spinlock_t ring_lock;
    struct ht_event staged[HT_BATCH_MAX];
    struct mutex read_lock;
    wait_queue_head_t read_wait;

    struct ht_bp bps[HT_PROBE_MAX];
#if HT_HAS_KPROBES
    struct ht_kp kps[HT_KPROBE_CAP];
#endif

    struct ht_marker_filter filter;
    struct mutex heartbeat_lock;
    u32 period_ms;
    struct delayed_work heartbeat;

    u64 pending_lost; /* overflow notice waiting for ring space */
    u64 lost;
    u32 ring_peak;
    u64 ioctl_max_ns;
    u64 journaled;

    /*
     * ABI 2.4: read-only mapping of this session's ring. `view` is page 0 of a
     * physically contiguous allocation whose remainder is the event array, so
     * both are NULL/false when the allocation fell back to kvmalloc.
     */
    struct ht_ring_view *view;
    size_t ring_bytes;
    bool ring_contig;
};

extern struct ht_ctx ht_ctxs[HT_CTX_MAX];

static inline u32 ht_ctx_ring_cap(const struct ht_ctx *ctx)
{
    return ctx->ring.capacity;
}

struct ht_ctx *ht_ctx_alloc(struct file *file);
void ht_ctx_free(struct ht_ctx *ctx);
bool ht_ctx_emit_locked(struct ht_ctx *ctx, struct ht_event *e);
void ht_ctx_emit(struct ht_ctx *ctx, struct ht_event *e);

static inline void ht_ctx_note_latency(struct ht_ctx *ctx, u64 started_ns)
{
    u64 delta = ktime_get_ns() - started_ns;

    if (delta > READ_ONCE(ctx->ioctl_max_ns))
        WRITE_ONCE(ctx->ioctl_max_ns, delta);
}

/* ------------------------------------------------- hongtrace_mem.c (2.2) */

struct task_struct *ht_mem_task(ht_u32 pid);
int ht_mem_vma_flags(struct task_struct *task, u64 addr, u32 *perms, u8 *anon);
int ht_mem_check_data_write(struct task_struct *task, u64 addr, u32 len);
long ht_mem_xfer_task(struct task_struct *task, struct ht_mem_request *req, bool write);
long ht_enum_vma_ioctl(unsigned long arg);
int ht_enum_vma_kernel(ht_u32 pid, u64 start, struct ht_vma *out,
                       u32 capacity, u32 *count_out, u64 *next_out,
                       u64 *total_out);
int ht_mem_read_kbuf(struct task_struct *task, u64 addr, void *dst, u32 len);
long ht_scan_ioctl(unsigned long arg);
long ht_readv_ioctl(unsigned long arg);
void ht_clocks_ioctl(struct ht_clocks *out);
int ht_journal_put(struct file *owner, ht_u32 pid, u64 addr, const u8 *orig, u32 len);
int ht_journal_revert(struct file *owner, ht_u32 pid, u32 *count, u32 *failed);
void ht_journal_forget(struct file *owner);
void ht_journal_stats(u64 *total);

#endif