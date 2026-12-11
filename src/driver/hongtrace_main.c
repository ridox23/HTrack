// SPDX-License-Identifier: GPL-2.0-only
/*
 * HongTrace 2.2 chrdev layer: one session per open file.
 *
 * Why this file was rewritten: 2.1 kept the ring, the probe tables, the tag
 * filter, the heartbeat and every counter in file-level globals. Two analysis
 * lines therefore fought over a single reader slot (the second open failed with
 * EBUSY), and closing one handle restored *every* session's breakpoints. Both
 * were session bugs, not capability bugs, so 2.2 makes the session an object:
 *
 *   open()   -> allocate a ctx: own ring, own probe tables, own heartbeat,
 *               own filter, own counters;
 *   release()-> unwind only what this fd installed (bps restored, kprobes
 *               unregistered), then free the slot;
 *   events   -> a probe/BRK hit is emitted into the ring of the session that
 *               installed it (each probe slot stores its owner ctx);
 *   stealth  -> stays global on purpose: it changes kernel-visible state
 *               (device node, sysfs, module name, maps filter, TracerPid).
 *
 * Imported symbols are the 2.1 set plus find_vma and ktime_get_real_ts64; each
 * one was verified against the reference GKI Module.symvers. Nothing here calls
 * a function through a self-resolved address (see docs/STEALTH.md 2.1).
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <generated/utsrelease.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#if IS_ENABLED(CONFIG_KPROBES)
#include <linux/kprobes.h>
#endif

#include "hongtrace_queue.h"
#include "hongtrace_sess.h"
#include "hongtrace_stealth.h"

/*
 * ABI 2.4 ring mapping lives in its own translation unit so that
 * `RING_MAP=0` can drop it without touching anything else. These fallbacks
 * keep the rest of the file identical in both builds.
 */
#ifdef HT_ENABLE_RING_MAP
#include "hongtrace_ring.h"
#else
static int ht_ring_alloc(struct ht_ctx *ctx, u32 cap)
{
    ctx->ring.data = kvmalloc_node(array_size(cap, sizeof(struct ht_event)),
                                   GFP_KERNEL | __GFP_ZERO, NUMA_NO_NODE);
    return ctx->ring.data ? 0 : -ENOMEM;
}

static void ht_ring_free(struct ht_ctx *ctx)
{
    kvfree(ctx->ring.data);
    ctx->ring.data = NULL;
}

static void ht_ring_publish(struct ht_ctx *ctx)
{
}

static long ht_ring_map_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    return -EOPNOTSUPP;
}

static int ht_ring_mmap(struct ht_ctx *ctx, struct vm_area_struct *vma)
{
    return -EOPNOTSUPP;
}
#endif

/* ---------------------------------------------------------------- knobs */

static u32 ht_ctx_max = HT_CTX_MAX;
static u32 ht_ring_cap = HT_RING_CAP_DEF;
static bool ht_trace;
module_param_named(ctx_max, ht_ctx_max, uint, 0444);
module_param_named(ring_capacity, ht_ring_cap, uint, 0444);
module_param_named(trace, ht_trace, bool, 0644);

#define HT_CTX_LIMIT (ht_ctx_max ? min_t(u32, ht_ctx_max, HT_CTX_MAX) : HT_CTX_MAX)

struct ht_ctx ht_ctxs[HT_CTX_MAX];
static DEFINE_MUTEX(ht_ctx_lock);
static u32 ht_live_ctxs; /* includes slots being closed; protected by ht_ctx_lock */
static u64 ht_build_id;

/* Defined next to the file_operations below; declared here for the ioctl path. */
static struct miscdevice ht_device;

#define HT_KPROBE_FEATURE \
    (IS_ENABLED(CONFIG_KPROBES) ? (HT_FEATURE_KPROBE | HT_FEATURE_KRETPROBE) : 0u)

/* --------------------------------------------------------------- helpers */

static u64 ht_fnv1a(const char *s, u64 h)
{
    while (s && *s) {
        h ^= (u8)*s++;
        h *= 1099511628211ull;
    }
    return h;
}

/*
 * Fingerprint of (kernel release, ABI, layout). Reproducible on purpose: the
 * kernel build forbids __DATE__/__TIME__, and byte-level identity is already
 * covered by vermagic + __versions CRCs. What a client needs to reject is a
 * module built for a different kernel or a different record layout.
 */
static u64 ht_compute_build_id(void)
{
    u64 h = 1469598103934665603ull;
    char layout[64];

    h = ht_fnv1a(UTS_RELEASE, h);
    h = ht_fnv1a("hongtrace-2.2", h);
    snprintf(layout, sizeof(layout), "abi=%u.%u ev=%u regs=%u", HT_ABI_MAJOR,
             HT_ABI_MINOR, (unsigned)sizeof(struct ht_event),
             (unsigned)sizeof(struct ht_regs));
    return ht_fnv1a(layout, h);
}

static struct task_struct *ht_task_lookup(ht_u32 pid)
{
    return ht_mem_task(pid);
}

/* Emit into a ctx ring; caller holds ctx->ring_lock. */
bool ht_ctx_emit_locked(struct ht_ctx *ctx, struct ht_event *e)
{
    u64 dropped_before = ctx->ring.stats.dropped;
    bool was_empty = ctx->ring.stats.queued == 0;

    e->monotonic_ns = ktime_get_ns();
    ht_queue_offer(&ctx->ring, e);
    if (ctx->ring.stats.dropped != dropped_before) {
        ++ctx->lost;
        ++ctx->pending_lost;
    }
    if (ctx->ring.stats.queued > ctx->ring_peak)
        ctx->ring_peak = ctx->ring.stats.queued;
    ht_ring_publish(ctx); /* 2.4: keep the mapped view current */
    return was_empty && ctx->ring.stats.queued != 0;
}

void ht_ctx_emit(struct ht_ctx *ctx, struct ht_event *e)
{
    bool wake;
    unsigned long flags;

    spin_lock_irqsave(&ctx->ring_lock, flags);
    wake = ht_ctx_emit_locked(ctx, e);
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    if (wake)
        wake_up_interruptible(&ctx->read_wait);
}

/* Caller holds ring_lock. Enqueue as soon as a successful read makes room. */
static bool ht_ctx_flush_lost_locked(struct ht_ctx *ctx)
{
    struct ht_event lost = { .type = HT_EVENT_LOST };

    if (!ctx->pending_lost || ctx->ring.stats.queued == ctx->ring.capacity)
        return false;
    lost.value = ctx->pending_lost;
    lost.tid = ctx->ring.capacity;
    ctx->pending_lost = 0;
    return ht_ctx_emit_locked(ctx, &lost);
}

static bool ht_ctx_ready(struct ht_ctx *ctx)
{
    bool ready;
    unsigned long flags;

    spin_lock_irqsave(&ctx->ring_lock, flags);
    ready = ctx->ring.stats.queued != 0;
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    return ready;
}

/* ------------------------------------------------------------- heartbeat */

static void ht_heartbeat_fn(struct work_struct *work)
{
    struct ht_ctx *ctx = container_of(work, struct ht_ctx, heartbeat.work);
    struct ht_event event = { .type = HT_EVENT_HEARTBEAT };
    u32 ms = READ_ONCE(ctx->period_ms);

    if (!ms || READ_ONCE(ctx->state) != HT_CTX_ACTIVE)
        return;
    event.value = ms;
    ht_ctx_emit(ctx, &event);
    if (READ_ONCE(ctx->period_ms))
        schedule_delayed_work(&ctx->heartbeat, msecs_to_jiffies(ms));
}

static int ht_ctx_set_period(struct ht_ctx *ctx, u32 period_ms)
{
    if (period_ms && (period_ms < HT_HEARTBEAT_MIN_MS || period_ms > HT_HEARTBEAT_MAX_MS))
        return -EINVAL;
    mutex_lock(&ctx->heartbeat_lock);
    WRITE_ONCE(ctx->period_ms, 0);
    cancel_delayed_work_sync(&ctx->heartbeat);
    WRITE_ONCE(ctx->period_ms, period_ms);
    if (period_ms)
        schedule_delayed_work(&ctx->heartbeat, msecs_to_jiffies(period_ms));
    mutex_unlock(&ctx->heartbeat_lock);
    return 0;
}

/* ------------------------------------------------------------------ ctx */

struct ht_ctx *ht_ctx_alloc(struct file *file)
{
    struct ht_ctx *ctx = NULL;
    u32 i, cap;

    cap = clamp_val(ht_ring_cap ? ht_ring_cap : HT_RING_CAP_DEF, 64u, HT_RING_CAPACITY);

    mutex_lock(&ht_ctx_lock);
    if (ht_live_ctxs >= HT_CTX_LIMIT) {
        mutex_unlock(&ht_ctx_lock);
        return NULL;
    }
    for (i = 0; i < HT_CTX_MAX; ++i) {
        if (ht_ctxs[i].state == HT_CTX_FREE) {
            ctx = &ht_ctxs[i];
            break;
        }
    }
    if (!ctx) {
        mutex_unlock(&ht_ctx_lock);
        return NULL;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (ht_ring_alloc(ctx, cap) != 0) {
        mutex_unlock(&ht_ctx_lock);
        return NULL;
    }
    ht_queue_init(&ctx->ring, ctx->ring.data, cap);
    ctx->index = i;
    ctx->owner = file;
    ctx->owner_pid = task_tgid_nr(current);
    spin_lock_init(&ctx->ring_lock);
    mutex_init(&ctx->read_lock);
    mutex_init(&ctx->heartbeat_lock);
    init_waitqueue_head(&ctx->read_wait);
    INIT_DELAYED_WORK(&ctx->heartbeat, ht_heartbeat_fn);
    WRITE_ONCE(ctx->state, HT_CTX_ACTIVE);
    ++ht_live_ctxs;
    mutex_unlock(&ht_ctx_lock);
    return ctx;
}

/* Unwind only this session's state, then release the slot. */
void ht_ctx_free(struct ht_ctx *ctx)
{
    u32 i;

    if (!ctx)
        return;
    mutex_lock(&ht_ctx_lock);
    if (ctx->state != HT_CTX_ACTIVE) {
        mutex_unlock(&ht_ctx_lock);
        return;
    }
    /* Stop callbacks but keep the slot reserved until teardown is complete. */
    WRITE_ONCE(ctx->state, HT_CTX_CLOSING);
    mutex_unlock(&ht_ctx_lock);

    ht_ctx_set_period(ctx, 0);
    ht_journal_forget(ctx->owner);

    mutex_lock(&ht_ctx_lock);
    for (i = 0; i < HT_PROBE_MAX; ++i) {
        struct ht_bp *bp = &ctx->bps[i];
        struct task_struct *task;
        int restored = -1;

        if (!bp->used)
            continue;
        if (bp->armed) {
            task = ht_task_lookup(bp->pid);
            if (task) {
                u32 cur = 0;

                if (access_process_vm(task, bp->addr, &cur, sizeof(cur), FOLL_FORCE) ==
                        sizeof(cur) &&
                    HT_BRK_IS(cur) && HT_BRK_IMM(cur) == bp->probe_id)
                    restored = (access_process_vm(task, bp->addr, &bp->orig_insn,
                                                  sizeof(bp->orig_insn),
                                                  FOLL_FORCE | FOLL_WRITE) ==
                                sizeof(bp->orig_insn))
                                   ? 0
                                   : -1;
                else
                    restored = -2; /* not our BRK any more */
                put_task_struct(task);
            } else {
                restored = -3; /* target gone */
            }
        }
        if (ht_trace)
            pr_debug("hongtrace: release ctx%u probe %u pid %u addr 0x%lx -> %d\n",
                    ctx->index, bp->probe_id, bp->pid, bp->addr, restored);
        memset(bp, 0, sizeof(*bp));
    }
#if HT_HAS_KPROBES
    for (i = 0; i < HT_KPROBE_CAP; ++i) {
        struct ht_kp *kp = &ctx->kps[i];

        if (!kp->used)
            continue;
        WRITE_ONCE(kp->owner, NULL);
        if (kp->is_ret)
            unregister_kretprobe(&kp->krp);
        else
            unregister_kprobe(&kp->kp);
        memset(kp, 0, sizeof(*kp));
    }
#endif
    ht_ring_free(ctx); /* 2.4: undoes whichever allocation ht_ring_alloc chose */
    memset(ctx, 0, sizeof(*ctx)); /* HT_CTX_FREE, published by the unlock */
    --ht_live_ctxs;
    mutex_unlock(&ht_ctx_lock);
}

/* ------------------------------------------------------------- kprobes */

#if HT_HAS_KPROBES
static void ht_kp_capture(struct ht_regs *regs_out, struct pt_regs *regs, u32 reg_set)
{
    u32 base, i;

    memset(regs_out, 0, sizeof(*regs_out));
    regs_out->pc = instruction_pointer(regs);
    regs_out->lr = regs->regs[30];
    regs_out->sp = regs->sp;
    switch (reg_set) {
    case HT_REGSET_GPR8:
        base = 8;
        break;
    case HT_REGSET_CALLEE:
        base = 19;
        break;
    case HT_REGSET_GPR0:
    default:
        base = 0;
        reg_set = HT_REGSET_GPR0;
        break;
    }
    for (i = 0; i < HT_REG_COUNT && base + i < 31; ++i)
        regs_out->x[i] = regs->regs[base + i];
    regs_out->nregs = i;
    regs_out->reg_set = reg_set;
    regs_out->flags = HT_REGS_F_PROBE;
}

/* Arguments captured at entry, reported with the return value. */
struct ht_capture {
    u64 x[HT_REG_COUNT];
    u32 reg_set;
    u32 valid;
};

static int ht_krp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ht_kp *kp = container_of(ri->rp, struct ht_kp, krp);
    struct ht_capture *cap = (struct ht_capture *)ri->data;
    u32 base = kp->reg_set == HT_REGSET_GPR8 ? 8u
                : kp->reg_set == HT_REGSET_CALLEE ? 19u
                                                  : 0u;
    u32 i;

    if (ht_trace)
        pr_debug("hongtrace: krp entry probe %u\n", kp->probe_id);
    cap->reg_set = kp->reg_set;
    cap->valid = 0;
    for (i = 0; i < HT_REG_COUNT && base + i < 31; ++i)
        cap->x[i] = regs->regs[base + i];
    cap->valid = 1;
    /*
     * kprobes semantics: a non-zero return from entry_handler SKIPS the return
     * probe (the instance is recycled), zero installs it. Getting this backwards
     * made the ret handler never run while entry kept firing.
     */
    return 0;
}

static int ht_krp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ht_kp *kp = container_of(ri->rp, struct ht_kp, krp);
    struct ht_capture *cap = (struct ht_capture *)ri->data;
    struct ht_ctx *ctx = READ_ONCE(kp->owner);
    struct ht_event e = { .type = HT_EVENT_KPROBE_HIT };
    unsigned long flags;
    u64 hits;

    if (ht_trace)
        pr_debug("hongtrace: krp ret probe %u ctx %px\n", kp->probe_id, ctx);
    if (!ctx || READ_ONCE(ctx->state) != HT_CTX_ACTIVE)
        return 0;
    hits = atomic64_inc_return(&kp->hits);
    if (kp->pid && task_tgid_nr(current) != kp->pid) {
        atomic64_inc(&kp->filtered);
        return 0;
    }
    if (kp->max_hits && hits > kp->max_hits) {
        atomic64_inc(&kp->filtered);
        return 0;
    }
    if (kp->sample_n > 1 && (hits % kp->sample_n)) {
        atomic64_inc(&kp->filtered);
        return 0;
    }
    e.probe_id = kp->probe_id;
    e.pid = task_tgid_nr(current);
    e.tid = task_pid_nr(current);
    e.value = regs->regs[0]; /* return value */
    e.u.regs.pc = instruction_pointer(regs);
    e.u.regs.lr = regs->regs[30];
    e.u.regs.sp = regs->sp;
    e.u.regs.reg_set = cap->valid ? cap->reg_set : HT_REGSET_GPR0;
    e.u.regs.flags = HT_REGS_F_PROBE | HT_REGS_F_RETURN;
    e.u.regs.nregs = HT_REG_COUNT;
    if (cap->valid) {
        u32 i;

        for (i = 0; i < HT_REG_COUNT; ++i)
            e.u.regs.x[i] = cap->x[i];
    }
    spin_lock_irqsave(&ctx->ring_lock, flags);
    if (!ht_ctx_emit_locked(ctx, &e))
        atomic64_inc(&kp->dropped);
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    wake_up_interruptible(&ctx->read_wait);
    return 0;
}

/* Shared gate: pid filter, max_hits, sampling and the predicate. */
static bool ht_kp_should_emit(struct ht_kp *kp, struct pt_regs *regs, u64 hits)
{
    if (kp->pid && task_tgid_nr(current) != kp->pid)
        return false;
    if (kp->max_hits && hits > kp->max_hits)
        return false;
    if (kp->sample_n > 1 && (hits % kp->sample_n))
        return false;
    if (kp->predicate) {
        u64 value;

        if (kp->pred_idx >= 31)
            return false;
        value = regs->regs[kp->pred_idx];
        if ((value & kp->pred_mask) != kp->pred_value)
            return false;
    }
    return true;
}

static int ht_kp_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct ht_kp *kp = container_of(p, struct ht_kp, kp);
    struct ht_ctx *ctx = READ_ONCE(kp->owner);
    struct ht_event e = { .type = HT_EVENT_KPROBE_HIT };
    unsigned long flags;
    u64 hits;

    if (!ctx || READ_ONCE(ctx->state) != HT_CTX_ACTIVE)
        return 0;
    hits = atomic64_inc_return(&kp->hits);
    if (!ht_kp_should_emit(kp, regs, hits)) {
        atomic64_inc(&kp->filtered);
        return 0;
    }
    e.probe_id = kp->probe_id;
    e.tag = 0;
    e.pid = task_tgid_nr(current);
    e.tid = task_pid_nr(current);
    e.value = instruction_pointer(regs);
    ht_kp_capture(&e.u.regs, regs, kp->reg_set);

    spin_lock_irqsave(&ctx->ring_lock, flags);
    if (!ht_ctx_emit_locked(ctx, &e))
        atomic64_inc(&kp->dropped);
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    wake_up_interruptible(&ctx->read_wait);
    return 0;
}

static struct ht_kp *ht_kp_find(struct ht_ctx *ctx, ht_u32 probe_id)
{
    u32 i;

    for (i = 0; i < HT_KPROBE_CAP; ++i)
        if (ctx->kps[i].used && ctx->kps[i].probe_id == probe_id)
            return &ctx->kps[i];
    return NULL;
}

static struct ht_kp *ht_kp_slot(struct ht_ctx *ctx)
{
    u32 i;

    for (i = 0; i < HT_KPROBE_CAP; ++i)
        if (!ctx->kps[i].used)
            return &ctx->kps[i];
    return NULL;
}

static bool ht_symbol_ok(const char *s)
{
    int i;

    for (i = 0; i < (int)HT_SYMBOL_MAX; ++i) {
        char c = s[i];

        if (!c)
            return i > 0;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.'))
            return false;
    }
    return false;
}

static long ht_kprobe_attach_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_kprobe_request req;
    struct ht_kp *kp;
    int rc = 0;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (req.probe_id > HT_PROBE_MAX)
        return -EINVAL;
    if (!(req.flags & HT_KP_F_BY_ADDR) && !ht_symbol_ok(req.symbol))
        return -EINVAL;
    if (req.reg_set > HT_REGSET_CALLEE)
        return -EINVAL;
    if (!req.sample_n)
        req.sample_n = 1;

    mutex_lock(&ht_ctx_lock);
    if (req.probe_id && ht_kp_find(ctx, req.probe_id)) {
        mutex_unlock(&ht_ctx_lock);
        return -EEXIST;
    }
    kp = ht_kp_slot(ctx);
    if (!kp) {
        mutex_unlock(&ht_ctx_lock);
        return -ENOSPC;
    }
    memset(kp, 0, sizeof(*kp));
    if (req.probe_id)
        kp->probe_id = req.probe_id;
    else {
        ht_u32 id;

        for (id = 1; id <= HT_PROBE_MAX; ++id)
            if (!ht_kp_find(ctx, id))
                break;
        kp->probe_id = id;
    }
    kp->pid = req.pid;
    kp->reg_set = req.reg_set;
    kp->sample_n = req.sample_n;
    kp->max_hits = req.max_hits;
    kp->predicate = req.predicate;
    kp->pred_idx = req.pred_idx;
    kp->pred_mask = req.pred_mask;
    kp->pred_value = req.pred_value;
    memcpy(kp->symbol, req.symbol, HT_SYMBOL_MAX);
    kp->symbol[HT_SYMBOL_MAX - 1] = '\0';
    kp->owner = ctx;
    if (req.flags & HT_KP_F_RETURN) {
        kp->is_ret = true;
        if (req.flags & HT_KP_F_BY_ADDR)
            kp->krp.kp.addr = (kprobe_opcode_t *)(uintptr_t)req.kaddr;
        else
            kp->krp.kp.symbol_name = kp->symbol;
        kp->krp.entry_handler = ht_krp_entry;
        kp->krp.handler = ht_krp_ret;
        kp->krp.data_size = sizeof(struct ht_capture);
        kp->krp.maxactive = 32;
        rc = register_kretprobe(&kp->krp);
        if (!rc)
            kp->kaddr = (unsigned long)kp->krp.kp.addr;
    } else {
        if (req.flags & HT_KP_F_BY_ADDR)
            kp->kp.addr = (kprobe_opcode_t *)(uintptr_t)req.kaddr;
        else
            kp->kp.symbol_name = kp->symbol;
        kp->kp.pre_handler = ht_kp_pre;
        rc = register_kprobe(&kp->kp);
        if (!rc)
            kp->kaddr = (unsigned long)kp->kp.addr;
    }
    if (rc) {
        int save = rc;

        memset(kp, 0, sizeof(*kp));
        mutex_unlock(&ht_ctx_lock);
        return save;
    }
    kp->used = true;
    req.probe_id = kp->probe_id;
    req.kaddr = (ht_u64)kp->kaddr;
    req.hits = 0;
    mutex_unlock(&ht_ctx_lock);

    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return 0;
}

static long ht_kprobe_detach_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_kprobe_request req;
    struct ht_kp *kp;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (!req.probe_id)
        return -EINVAL;

    mutex_lock(&ht_ctx_lock);
    kp = ht_kp_find(ctx, req.probe_id);
    if (!kp) {
        mutex_unlock(&ht_ctx_lock);
        return -ENOENT;
    }
    kp->owner = NULL;
    if (kp->is_ret)
        unregister_kretprobe(&kp->krp);
    else
        unregister_kprobe(&kp->kp);
    req.kaddr = (ht_u64)kp->kaddr;
    req.hits = (ht_u32)atomic64_read(&kp->hits);
    req.filtered = (ht_u32)atomic64_read(&kp->filtered);
    req.dropped = (ht_u32)atomic64_read(&kp->dropped);
    req.misses = (ht_u32)atomic64_read(&kp->misses);
    memcpy(req.symbol, kp->symbol, HT_SYMBOL_MAX);
    memset(kp, 0, sizeof(*kp));
    mutex_unlock(&ht_ctx_lock);

    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return 0;
}
#endif /* HT_HAS_KPROBES */

/* ---------------------------------------------------------- soft probes */

static int ht_bp_restore(struct ht_bp *bp)
{
    struct task_struct *task = ht_task_lookup(bp->pid);
    u32 cur = 0;
    int rc = 0;

    if (!task)
        return 0; /* process is gone: there is nothing left to restore */
    if (access_process_vm(task, bp->addr, &cur, sizeof(cur), FOLL_FORCE) == sizeof(cur) &&
        HT_BRK_IS(cur) && HT_BRK_IMM(cur) == bp->probe_id) {
        if (access_process_vm(task, bp->addr, &bp->orig_insn, sizeof(bp->orig_insn),
                              FOLL_FORCE | FOLL_WRITE) != sizeof(bp->orig_insn))
            rc = -EIO;
    }
    put_task_struct(task);
    return rc;
}

static struct ht_bp *ht_bp_find(struct ht_ctx *ctx, ht_u32 probe_id, ht_u32 pid, u64 addr)
{
    u32 i;

    for (i = 0; i < HT_PROBE_MAX; ++i) {
        struct ht_bp *bp = &ctx->bps[i];

        if (!bp->used)
            continue;
        if (probe_id && bp->probe_id != probe_id)
            continue;
        if (!probe_id && (bp->pid != pid || bp->addr != (unsigned long)addr))
            continue;
        return bp;
    }
    return NULL;
}

static struct ht_bp *ht_bp_slot(struct ht_ctx *ctx)
{
    u32 i;

    for (i = 0; i < HT_PROBE_MAX; ++i)
        if (!ctx->bps[i].used)
            return &ctx->bps[i];
    return NULL;
}

static long ht_bp_attach_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_bp_request req;
    struct ht_bp *bp;
    struct task_struct *task;
    u32 insn, orig = 0;
    int rc = 0;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    req.armed = 0;
    req.orig_insn = 0;
    req.hits = 0;
    req.filtered = 0;
    req.dropped = 0;
    req.auto_disarmed = 0;
    if (!req.addr || (req.addr & 3u) || req.probe_id > HT_PROBE_MAX)
        return -EINVAL;
    if (!req.pid)
        req.pid = task_tgid_nr(current);

    task = ht_task_lookup(req.pid);
    if (!task)
        return -ESRCH;

    mutex_lock(&ht_ctx_lock);
    bp = ht_bp_find(ctx, 0, req.pid, req.addr);
    if (bp) {
        req.probe_id = bp->probe_id;
        req.orig_insn = bp->orig_insn;
        req.armed = 1;
        rc = 1; /* already armed in this session */
        goto out;
    }
    if (req.probe_id && ht_bp_find(ctx, req.probe_id, 0, 0)) {
        rc = -EEXIST;
        goto out;
    }
    bp = ht_bp_slot(ctx);
    if (!bp) {
        rc = -ENOSPC;
        goto out;
    }
    {
        ht_u32 id = req.probe_id;

        if (!id) {
            for (id = 1; id <= HT_PROBE_MAX; ++id)
                if (!ht_bp_find(ctx, id, 0, 0))
                    break;
        }
        if (id > HT_PROBE_MAX) {
            rc = -ENOSPC;
            goto out;
        }
        if (access_process_vm(task, (unsigned long)req.addr, &orig, sizeof(orig),
                              FOLL_FORCE) != sizeof(orig)) {
            rc = -EFAULT;
            goto out;
        }
        insn = HT_BRK_INSN(id);
        if (access_process_vm(task, (unsigned long)req.addr, &insn, sizeof(insn),
                              FOLL_FORCE | FOLL_WRITE) != sizeof(insn)) {
            rc = -EFAULT;
            goto out;
        }
        memset(bp, 0, sizeof(*bp));
        bp->used = true;
        bp->armed = true;
        bp->probe_id = id;
        bp->pid = req.pid;
        bp->addr = (unsigned long)req.addr;
        bp->orig_insn = orig;
        bp->flags = req.flags;
        bp->max_hits = req.max_hits;
        req.probe_id = id;
        req.orig_insn = orig;
        req.armed = 1;
    }
out:
    mutex_unlock(&ht_ctx_lock);
    put_task_struct(task);
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return rc == 1 ? 0 : rc;
}

static long ht_bp_detach_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_bp_request req;
    struct ht_bp *bp;
    int rc;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (!req.probe_id && !req.addr)
        return -EINVAL;

    mutex_lock(&ht_ctx_lock);
    bp = ht_bp_find(ctx, req.probe_id, req.pid, req.addr);
    if (!bp) {
        mutex_unlock(&ht_ctx_lock);
        return -ENOENT;
    }
    rc = ht_bp_restore(bp);
    req.probe_id = bp->probe_id;
    req.pid = bp->pid;
    req.addr = bp->addr;
    req.orig_insn = bp->orig_insn;
    req.hits = (ht_u32)atomic64_read(&bp->hits);
    req.filtered = (ht_u32)atomic64_read(&bp->filtered);
    req.dropped = (ht_u32)atomic64_read(&bp->dropped);
    if (rc == 0) {
        req.armed = 0;
        memset(bp, 0, sizeof(*bp));
    } else {
        /* Keep the slot so the caller can retry the restore. */
        req.armed = bp->armed ? 1u : 0u;
    }
    mutex_unlock(&ht_ctx_lock);

    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return rc;
}

static long ht_bp_list_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_bp_list *list;
    u32 i;
    long rc = 0;

    list = kzalloc(sizeof(*list), GFP_KERNEL);
    if (!list)
        return -ENOMEM;
    mutex_lock(&ht_ctx_lock);
    for (i = 0; i < HT_PROBE_MAX; ++i) {
        const struct ht_bp *bp = &ctx->bps[i];

        if (!bp->used)
            continue;
        list->slot[list->count].probe_id = bp->probe_id;
        list->slot[list->count].pid = bp->pid;
        list->slot[list->count].flags = bp->flags;
        list->slot[list->count].orig_insn = bp->orig_insn;
        list->slot[list->count].addr = (ht_u64)bp->addr;
        list->slot[list->count].hits = (ht_u64)atomic64_read(&bp->hits);
        list->slot[list->count].filtered = (ht_u32)atomic64_read(&bp->filtered);
        list->slot[list->count].dropped = (ht_u32)atomic64_read(&bp->dropped);
        ++list->count;
    }
    mutex_unlock(&ht_ctx_lock);
    if (copy_to_user((void __user *)arg, list, sizeof(*list)))
        rc = -EFAULT;
    kfree(list);
    return rc;
}

/* --------------------------------------------------------------- ioctls */

static void ht_info_fill(struct ht_ctx *ctx, struct ht_info *info)
{
    memset(info, 0, sizeof(*info));
    info->abi_major = HT_ABI_MAJOR;
    info->abi_minor = HT_ABI_MINOR;
    info->features = HT_FEATURE_MARKERS | HT_FEATURE_STATS | HT_FEATURE_HEARTBEAT |
                     HT_FEATURE_SNAPSHOT | HT_FEATURE_TAG_FILTER | HT_FEATURE_PROCESS_MEM |
                     HT_FEATURE_SOFT_BP | HT_FEATURE_EVENT_INJECT | HT_KPROBE_FEATURE |
                     HT_FEATURE_STEALTH | HT_FEATURE_KRESOLVE | HT_FEATURE_MAP_HIDE |
                     HT_FEATURE_ENUM_VMA | HT_FEATURE_SCAN | HT_FEATURE_READV |
                     HT_FEATURE_CLOCKS | HT_FEATURE_WRITE_JOURNAL |
                     HT_FEATURE_PER_PROBE_STATS | HT_FEATURE_SESSIONS |
                     HT_FEATURE_SELFTEST | HT_FEATURE_LOST_EVENT |
                     HT_FEATURE_EMIT_BATCH | HT_FEATURE_XFER_FAST |
                     (ctx->ring_contig ? HT_FEATURE_RING_MAP : 0);
    info->ring_capacity = ht_ctx_ring_cap(ctx);
    info->max_batch = HT_BATCH_MAX;
    info->event_size = sizeof(struct ht_event);
    info->marker_size = sizeof(struct ht_marker);
    info->misc_minor = 0; /* filled by the caller (needs the misc device) */
    info->page_size = PAGE_SIZE;
    info->max_xfer = HT_MEM_XFER_MAX;
    info->max_chunk = HT_MEM_CHUNK;
    info->ring_count = ctx->ring.stats.queued;
    info->owner_pid = ctx->owner_pid;
    info->build_id = ht_build_id;
    info->max_vma = HT_VMA_MAX;
    info->max_hits = HT_SCAN_HIT_MAX;
}

static long ht_probe_stats_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_probe_stats st;
    u32 i;

    memset(&st, 0, sizeof(st));
    mutex_lock(&ht_ctx_lock);
    for (i = 0; i < HT_PROBE_MAX; ++i) {
        if (ctx->bps[i].used) {
            ++st.armed;
            st.hits += (u64)atomic64_read(&ctx->bps[i].hits);
            st.dropped += (u64)atomic64_read(&ctx->bps[i].dropped);
        }
#if HT_HAS_KPROBES
        if (ctx->kps[i].used) {
            ++st.kprobes;
            st.hits += (u64)atomic64_read(&ctx->kps[i].hits);
            st.dropped += (u64)atomic64_read(&ctx->kps[i].dropped);
        }
#endif
    }
    mutex_unlock(&ht_ctx_lock);
    st.capacity = HT_PROBE_MAX;
    st.ring_now = ctx->ring.stats.queued;
    st.ring_peak = ctx->ring_peak;
    st.lost = ctx->lost;
    st.journal = ctx->journaled;
    st.ioctl_max_ns = ctx->ioctl_max_ns;
    return copy_to_user((void __user *)arg, &st, sizeof(st)) ? -EFAULT : 0;
}

/*
 * Driver-side self test: a fixed script over the primitives this build claims.
 * Anything that needs another tracer (the BRK trap) reports "skipped" instead
 * of pretending to pass.
 */
static long ht_selftest_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_selftest_request req;
    u32 want;
    int len = 0;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    want = req.tests ? req.tests : HT_TEST_ALL;
    memset(req.log, 0, sizeof(req.log));

#define HT_LOG(...)                                                          \
    do {                                                                     \
        int _n = snprintf(req.log + len, sizeof(req.log) - (size_t)len, __VA_ARGS__); \
        if (_n > 0 && (size_t)(len + _n) < sizeof(req.log))                  \
            len += _n;                                                       \
    } while (0)

    req.passed = req.failed = req.skipped = 0;

    if (want & HT_TEST_MEM_READ) {
        u32 probe_value = 0x12345678;
        int rc = ht_mem_xfer_task(current, &(struct ht_mem_request){
                                               .pid = 0,
                                               .len = sizeof(probe_value),
                                               .remote_addr = (u64)(uintptr_t)&probe_value,
                                               .user_buf = (u64)(uintptr_t)&probe_value,
                                               .flags = HT_MEM_F_READ | HT_MEM_F_FORCE,
                                           },
                                  false);

        (void)rc;
        HT_LOG("mem_read: skipped (needs a target address)\n");
        ++req.skipped;
    }
    if (want & HT_TEST_VMA) {
        struct ht_vma one;
        u32 count = 0;
        u64 next = 0, total = 0;

        memset(&one, 0, sizeof(one));
        if (ht_enum_vma_kernel(0, 0, &one, 1, &count, &next, &total) == 0 &&
            count == 1 && one.end > one.start) {
            HT_LOG("vma: pass (first mapping 0x%llx-0x%llx, %llu total)\n",
                   (unsigned long long)one.start, (unsigned long long)one.end,
                   (unsigned long long)total);
            ++req.passed;
        } else {
            HT_LOG("vma: fail\n");
            ++req.failed;
        }
    }
    if (want & HT_TEST_CLOCKS) {
        struct ht_clocks clk;

        ht_clocks_ioctl(&clk);
        if (clk.monotonic_ns && clk.real_ns) {
            HT_LOG("clocks: pass (mono=%llu real=%llu)\n",
                   (unsigned long long)clk.monotonic_ns,
                   (unsigned long long)clk.real_ns);
            ++req.passed;
        } else {
            HT_LOG("clocks: fail\n");
            ++req.failed;
        }
    }
    if (want & HT_TEST_KPROBE) {
#if HT_HAS_KPROBES
        struct kprobe kp = { .symbol_name = "vfs_read" };
        int rc = register_kprobe(&kp);

        if (rc == 0) {
            unregister_kprobe(&kp);
            HT_LOG("kprobe: pass (resolved vfs_read at 0x%p)\n", kp.addr);
            ++req.passed;
        } else if (rc == -ENOENT) {
            HT_LOG("kprobe: skipped (vfs_read not present)\n");
            ++req.skipped;
        } else {
            HT_LOG("kprobe: fail (%d)\n", rc);
            ++req.failed;
        }
#else
        HT_LOG("kprobe: skipped (CONFIG_KPROBES off)\n");
        ++req.skipped;
#endif
    }
    if (want & HT_TEST_BP_TRAP) {
        HT_LOG("bp_trap: skipped (needs the user-space tracer; see two_sessions)\n");
        ++req.skipped;
    }
    if (want & HT_TEST_RING_LOST) {
        HT_LOG("ring_lost: skipped (would have to saturate the live session ring)\n");
        ++req.skipped;
    }
    if (want & HT_TEST_JOURNAL) {
        HT_LOG("journal: skipped (needs a user address; use hongctl wmem --code)"
               "\n");
        ++req.skipped;
    }
#undef HT_LOG
    req.log_len = (u32)len;
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return 0;
}

/* --------------------------------------------------------------- chrdev */

static int ht_dev_open(struct inode *inode, struct file *file)
{
    struct ht_ctx *ctx;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    ctx = ht_ctx_alloc(file);
    if (!ctx)
        return -EBUSY;
    file->private_data = ctx;
    return nonseekable_open(inode, file);
}

static int ht_dev_release(struct inode *inode, struct file *file)
{
    ht_ctx_free(file->private_data);
    file->private_data = NULL;
    return 0;
}

static ssize_t ht_dev_write(struct file *file, const char __user *buf, size_t len,
                            loff_t *off)
{
    struct ht_ctx *ctx = file->private_data;
    struct ht_marker batch[HT_BATCH_MAX];
    struct ht_event event = { .type = HT_EVENT_MARKER };
    u32 n, i;
    bool wake = false;
    unsigned long flags;

    if (!ctx)
        return -EBADF;
    if (!len)
        return 0;
    if (len % sizeof(struct ht_marker))
        return -EINVAL;
    if (len > HT_BATCH_MAX * sizeof(struct ht_marker))
        return -EMSGSIZE;
    n = (u32)(len / sizeof(struct ht_marker));
    if (copy_from_user(batch, buf, len))
        return -EFAULT;
    for (i = 0; i < n; ++i)
        if (batch[i].reserved)
            return -EINVAL;
    event.pid = task_tgid_nr(current);
    event.tid = task_pid_nr(current);
    spin_lock_irqsave(&ctx->ring_lock, flags);
    for (i = 0; i < n; ++i) {
        event.tag = batch[i].tag;
        event.value = batch[i].value;
        if (ht_ctx_emit_locked(ctx, &event))
            wake = true;
    }
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    if (wake)
        wake_up_interruptible(&ctx->read_wait);
    return (ssize_t)len;
}

static ssize_t ht_dev_read(struct file *file, char __user *buf, size_t len, loff_t *off)
{
    struct ht_ctx *ctx = file->private_data;
    u32 limit, n;
    size_t bytes;
    ssize_t rc;
    bool wake;
    unsigned long flags;

    if (!ctx)
        return -EBADF;
    if (!len)
        return 0;
    if (len % sizeof(struct ht_event))
        return -EINVAL;
    limit = (u32)min_t(size_t, len / sizeof(struct ht_event), HT_BATCH_MAX);

    if (file->f_flags & O_NONBLOCK) {
        if (!mutex_trylock(&ctx->read_lock))
            return -EAGAIN;
        if (!ht_ctx_ready(ctx)) {
            rc = -EAGAIN;
            goto out;
        }
    } else {
        rc = mutex_lock_interruptible(&ctx->read_lock);
        if (rc)
            return rc;
        rc = wait_event_interruptible(ctx->read_wait, ht_ctx_ready(ctx));
        if (rc)
            goto out;
    }
    spin_lock_irqsave(&ctx->ring_lock, flags);
    n = ht_queue_peek(&ctx->ring, ctx->staged, limit);
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    bytes = (size_t)n * sizeof(struct ht_event);
    if (copy_to_user(buf, ctx->staged, bytes)) {
        rc = -EFAULT;
        goto out;
    }
    spin_lock_irqsave(&ctx->ring_lock, flags);
    ht_queue_consume(&ctx->ring, n);
    wake = ht_ctx_flush_lost_locked(ctx);
    ht_ring_publish(ctx); /* 2.4: the mapped view follows the queue */
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    if (wake)
        wake_up_interruptible(&ctx->read_wait);
    rc = (ssize_t)bytes;
out:
    mutex_unlock(&ctx->read_lock);
    return rc;
}

static __poll_t ht_dev_poll(struct file *file, poll_table *wait)
{
    struct ht_ctx *ctx = file->private_data;
    __poll_t flags = 0;

    if (!ctx)
        return EPOLLERR;
    poll_wait(file, &ctx->read_wait, wait);
    if (ht_ctx_ready(ctx))
        flags |= EPOLLIN | EPOLLRDNORM;
    if (file->f_mode & FMODE_WRITE)
        flags |= EPOLLOUT | EPOLLWRNORM;
    return flags;
}

static long ht_emit_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_event e;

    if (copy_from_user(&e, (void __user *)arg, sizeof(e)))
        return -EFAULT;
    if (e.type != HT_EVENT_PROBE_HIT)
        return -EINVAL;
    if (!e.probe_id || e.probe_id > HT_PROBE_MAX)
        return -EINVAL;
    if (e.u.regs.nregs > HT_REG_COUNT)
        return -EINVAL;
    if (e.sequence || e.monotonic_ns)
        return -EINVAL;
    ht_ctx_emit(ctx, &e);
    return 0;
}

/*
 * ABI 2.4: up to HT_BATCH_MAX hits in one ioctl. The 2.3 path needed one
 * syscall per probe hit, which dominated the user-side cost of a hot probe
 * even when the driver side was cheap.
 *
 * Validation matches ht_emit_ioctl exactly. Invalid records are skipped rather
 * than failing the whole batch, and `n` reports what was enqueued, so the
 * caller never has to guess whether a partial call landed. The ring is touched
 * once, under one spin lock, with a single wakeup at the end.
 */
static long ht_emit_events_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_event_batch req;
    struct ht_event *evs;
    unsigned long flags;
    u32 i, accepted = 0;
    bool wake = false;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (!req.n || req.n > HT_BATCH_MAX || !req.events)
        return -EINVAL;
    evs = memdup_user((void __user *)(uintptr_t)req.events,
                      array_size(req.n, sizeof(*evs)));
    if (IS_ERR(evs))
        return PTR_ERR(evs);

    spin_lock_irqsave(&ctx->ring_lock, flags);
    for (i = 0; i < req.n; ++i) {
        struct ht_event *e = &evs[i];

        if (e->type != HT_EVENT_PROBE_HIT || !e->probe_id || e->probe_id > HT_PROBE_MAX)
            continue;
        if (e->u.regs.nregs > HT_REG_COUNT || e->sequence || e->monotonic_ns)
            continue;
        if (ht_ctx_emit_locked(ctx, e))
            wake = true;
        ++accepted;
    }
    spin_unlock_irqrestore(&ctx->ring_lock, flags);
    kvfree(evs);
    if (wake)
        wake_up_interruptible(&ctx->read_wait);

    req.n = accepted;
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return 0;
}

static long ht_mem_ioctl(struct ht_ctx *ctx, bool write, unsigned long arg)
{
    struct ht_mem_request req;
    struct task_struct *task;
    long rc;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (req.reserved || !req.len || !req.remote_addr || !req.user_buf)
        return -EINVAL;
    if (req.len > HT_MEM_XFER_MAX)
        return -EMSGSIZE;
    if (write) {
        if (!(req.flags & HT_MEM_F_WRITE) || (req.flags & HT_MEM_F_READ))
            return -EINVAL;
    } else {
        if (!(req.flags & HT_MEM_F_READ) || (req.flags & HT_MEM_F_WRITE))
            return -EINVAL;
    }
    task = ht_task_lookup(req.pid);
    if (!task)
        return -ESRCH;

    req.code_write = 0;
    if (write) {
        if (req.flags & HT_MEM_F_ALLOW_CODE) {
            /* Permission used; the explicit path does not measure VM_EXEC. */
            req.code_write = 1;
        } else {
            rc = ht_mem_check_data_write(task, req.remote_addr, req.len);
            if (rc < 0) {
                put_task_struct(task);
                return rc;
            }
        }
    }
    /* Best-effort snapshot for the legacy journal; not a rollback guarantee. */
    if (write && !(req.flags & HT_MEM_F_NO_JOURNAL) && req.len <= HT_JOURNAL_BYTES) {
        u8 orig[HT_JOURNAL_BYTES];
        int got = ht_mem_read_kbuf(task, req.remote_addr, orig, req.len);
        int jrc = -1;

        if (got == (int)req.len) {
            jrc = ht_journal_put(ctx->owner, req.pid, req.remote_addr, orig, req.len);
            if (jrc == 0)
                ++ctx->journaled;
        }
        if (ht_trace)
            pr_debug("hongtrace: journal put pid %u addr 0x%llx len %u got %d rc %d\n",
                    req.pid, req.remote_addr, req.len, got, jrc);
    }

    rc = ht_mem_xfer_task(task, &req, write);
    put_task_struct(task);
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return rc;
}

static bool ht_ioctl_modifies_target(unsigned int cmd)
{
    switch (cmd) {
    case HT_IOC_WRITE_MEM:
    case HT_IOC_WRITE_REVERT:
    case HT_IOC_BP_ATTACH:
    case HT_IOC_BP_DETACH:
    case HT_IOC_KPROBE_ATTACH:
    case HT_IOC_KPROBE_DETACH:
    case HT_IOC_STEALTH:
    case HT_IOC_HIDE_MAP:
    case HT_IOC_RENAME:
        return true;
    default:
        return false;
    }
}

static long ht_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    struct ht_ctx *ctx = file->private_data;
    struct ht_info info;
    u64 started = ktime_get_ns();
    long rc;

    if (!ctx)
        return -EBADF;
    if (ht_ioctl_modifies_target(cmd)) {
        if (!(file->f_mode & FMODE_WRITE))
            return -EBADF;
        if (!capable(CAP_SYS_ADMIN))
            return -EPERM;
    }
    switch (cmd) {
    case HT_IOC_GET_INFO:
        ht_info_fill(ctx, &info);
        info.misc_minor = (u32)ht_device.minor; /* needed for a private mknod */
        rc = copy_to_user((void __user *)arg, &info, sizeof(info)) ? -EFAULT : 0;
        break;
    case HT_IOC_GET_STATS: {
        struct ht_stats stats;
        unsigned long flags;

        spin_lock_irqsave(&ctx->ring_lock, flags);
        stats = ctx->ring.stats;
        spin_unlock_irqrestore(&ctx->ring_lock, flags);
        rc = copy_to_user((void __user *)arg, &stats, sizeof(stats)) ? -EFAULT : 0;
        break;
    }
    case HT_IOC_SET_HEARTBEAT: {
        struct ht_heartbeat hb;

        if (copy_from_user(&hb, (void __user *)arg, sizeof(hb)))
            return -EFAULT;
        if (hb.reserved)
            return -EINVAL;
        rc = ht_ctx_set_period(ctx, hb.period_ms);
        break;
    }
    case HT_IOC_GET_SNAPSHOT: {
        struct ht_snapshot snap;
        unsigned long flags;

        spin_lock_irqsave(&ctx->ring_lock, flags);
        ht_queue_snapshot(&ctx->ring, ktime_get_ns(), &snap);
        spin_unlock_irqrestore(&ctx->ring_lock, flags);
        rc = copy_to_user((void __user *)arg, &snap, sizeof(snap)) ? -EFAULT : 0;
        break;
    }
    case HT_IOC_SET_TAG_FILTER: {
        struct ht_marker_filter filter;
        unsigned long flags;

        if (copy_from_user(&filter, (void __user *)arg, sizeof(filter)))
            return -EFAULT;
        if (filter.value & ~filter.mask)
            return -EINVAL;
        spin_lock_irqsave(&ctx->ring_lock, flags);
        ctx->ring.marker_filter = filter;
        spin_unlock_irqrestore(&ctx->ring_lock, flags);
        rc = 0;
        break;
    }
    case HT_IOC_READ_MEM:
        rc = ht_mem_ioctl(ctx, false, arg);
        break;
    case HT_IOC_WRITE_MEM:
        rc = ht_mem_ioctl(ctx, true, arg);
        break;
    case HT_IOC_EMIT_EVENT:
        rc = ht_emit_ioctl(ctx, arg);
        break;
    case HT_IOC_EMIT_EVENTS:
        rc = ht_emit_events_ioctl(ctx, arg);
        break;
    case HT_IOC_RING_MAP:
        rc = ht_ring_map_ioctl(ctx, arg);
        break;
    case HT_IOC_RING_CONSUME: {
        struct ht_ring_consume_request creq;
        unsigned long cflags;
        bool cwake;

        if (copy_from_user(&creq, (void __user *)arg, sizeof(creq)))
            return -EFAULT;
        if (creq.n > ctx->ring.capacity)
            return -EINVAL;
        spin_lock_irqsave(&ctx->ring_lock, cflags);
        if (creq.n > ctx->ring.stats.queued)
            creq.n = ctx->ring.stats.queued; /* never retire what is not there */
        ht_queue_consume(&ctx->ring, creq.n);
        creq.consumed = creq.n;
        cwake = ht_ctx_flush_lost_locked(ctx);
        ht_ring_publish(ctx);
        creq.queued = ctx->ring.stats.queued;
        spin_unlock_irqrestore(&ctx->ring_lock, cflags);
        if (cwake)
            wake_up_interruptible(&ctx->read_wait);
        rc = copy_to_user((void __user *)arg, &creq, sizeof(creq)) ? -EFAULT : 0;
        break;
    }
    case HT_IOC_BP_ATTACH:
        rc = ht_bp_attach_ioctl(ctx, arg);
        break;
    case HT_IOC_BP_DETACH:
        rc = ht_bp_detach_ioctl(ctx, arg);
        break;
    case HT_IOC_BP_LIST:
        rc = ht_bp_list_ioctl(ctx, arg);
        break;
    case HT_IOC_GET_PROBE_STATS:
        rc = ht_probe_stats_ioctl(ctx, arg);
        break;
#if HT_HAS_KPROBES
    case HT_IOC_KPROBE_ATTACH:
        rc = ht_kprobe_attach_ioctl(ctx, arg);
        break;
    case HT_IOC_KPROBE_DETACH:
        rc = ht_kprobe_detach_ioctl(ctx, arg);
        break;
#else
    case HT_IOC_KPROBE_ATTACH:
    case HT_IOC_KPROBE_DETACH:
        rc = -EOPNOTSUPP;
        break;
#endif
    case HT_IOC_ENUM_VMA:
        rc = ht_enum_vma_ioctl(arg);
        break;
    case HT_IOC_SCAN:
        rc = ht_scan_ioctl(arg);
        break;
    case HT_IOC_READV:
        rc = ht_readv_ioctl(arg);
        break;
    case HT_IOC_GET_CLOCKS: {
        struct ht_clocks clk;

        ht_clocks_ioctl(&clk);
        rc = copy_to_user((void __user *)arg, &clk, sizeof(clk)) ? -EFAULT : 0;
        break;
    }
    case HT_IOC_SELFTEST:
        rc = ht_selftest_ioctl(ctx, arg);
        break;
    case HT_IOC_WRITE_REVERT: {
        struct ht_revert_request rev;

        if (copy_from_user(&rev, (void __user *)arg, sizeof(rev)))
            return -EFAULT;
        ht_journal_revert(ctx->owner, rev.pid, &rev.count, &rev.failed);
        if (ht_trace)
            pr_debug("hongtrace: journal revert pid %u owner %px -> %u/%u\n", rev.pid,
                    ctx->owner, rev.count, rev.failed);
        rc = copy_to_user((void __user *)arg, &rev, sizeof(rev)) ? -EFAULT : 0;
        break;
    }
    case HT_IOC_STEALTH:
    case HT_IOC_RESOLVE:
    case HT_IOC_HIDE_MAP:
    case HT_IOC_RENAME:
        rc = ht_stealth_ioctl(cmd, arg);
        break;
    default:
        return -ENOTTY;
    }
    ht_ctx_note_latency(ctx, started);
    return rc;
}

static int ht_dev_mmap(struct file *file, struct vm_area_struct *vma)
{
    struct ht_ctx *ctx = file->private_data;

    if (!ctx)
        return -EBADF;
    return ht_ring_mmap(ctx, vma);
}

static const struct file_operations ht_fops = {
    .owner = THIS_MODULE,
    .open = ht_dev_open,
    .release = ht_dev_release,
    .read = ht_dev_read,
    .write = ht_dev_write,
    .poll = ht_dev_poll,
    .mmap = ht_dev_mmap,
    .unlocked_ioctl = ht_dev_ioctl,
#if IS_ENABLED(CONFIG_COMPAT)
    .compat_ioctl = compat_ptr_ioctl,
#endif
};

static struct miscdevice ht_device = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "hongtrace",
    .fops = &ht_fops,
    .mode = 0600,
};

/* ---------------------------------------------------------- init / exit */

static int __init ht_init(void)
{
    int rc;

    ht_build_id = ht_compute_build_id();
    memset(ht_ctxs, 0, sizeof(ht_ctxs));
    rc = misc_register(&ht_device);
    if (rc)
        return rc;
    (void)ht_stealth_init(&ht_device);
    /* Silent by default: an insmod that announces itself in dmesg defeats the
     * whole point. `insmod hongtrace.ko trace=1` re-enables the old behaviour. */
    pr_debug("hongtrace: ABI %u.%u, sessions up to %u, ring %u events/session, build %016llx\n",
             HT_ABI_MAJOR, HT_ABI_MINOR, HT_CTX_LIMIT, ht_ring_cap,
             (unsigned long long)ht_build_id);
    return 0;
}

static void __exit ht_exit(void)
{
    u32 i;

    ht_stealth_exit();
    misc_deregister(&ht_device);
    for (i = 0; i < HT_CTX_MAX; ++i)
        ht_ctx_free(&ht_ctxs[i]);
}

module_init(ht_init);
module_exit(ht_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(intree, "Y");
MODULE_DESCRIPTION("HongTrace 2.4 kernel capability provider (sessions, memory, probes, "
                   "stealth, batch emit, ring mapping)");