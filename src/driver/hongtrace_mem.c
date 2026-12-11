// SPDX-License-Identifier: GPL-2.0-only
/*
 * HongTrace 2.2 memory primitives.
 *
 * Export-safe only (verified against the reference Module.symvers):
 *   access_process_vm, find_vma, find_vpid, get_pid_task, get_task_mm, mmput,
 *   ktime_get_real_ts64, kvmalloc_node.
 *
 * There is no DUMP_RANGE-to-fd here on purpose: kernel_write/__kernel_write/
 * vfs_write/ksys_write are not exported by GKI, and calling them through a
 * self-resolved address is the CFI panic recorded in docs/STEALTH.md 2.1.
 * READV covers the same workload (several ranges per ioctl).
 */
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "hongtrace_sess.h"

/* --------------------------------------------------------------- helpers */

struct task_struct *ht_mem_task(ht_u32 pid)
{
    struct pid *p;

    if (!pid) {
        get_task_struct(current);
        return current;
    }
    p = find_vpid(pid);
    if (!p)
        return NULL;
    return get_pid_task(p, PIDTYPE_PID);
}

/* Permissions and anonymity of the mapping that contains addr. */
int ht_mem_vma_flags(struct task_struct *task, u64 addr, u32 *perms, u8 *anon)
{
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    u32 flags = 0;

    if (!task)
        return -EINVAL;
    mm = get_task_mm(task);
    if (!mm)
        return -ESRCH;
    mmap_read_lock(mm);
    vma = find_vma(mm, (unsigned long)addr);
    if (!vma || (unsigned long)addr < vma->vm_start) {
        mmap_read_unlock(mm);
        mmput(mm);
        return -EFAULT;
    }
    if (vma->vm_flags & VM_READ)
        flags |= 1u;
    if (vma->vm_flags & VM_WRITE)
        flags |= 2u;
    if (vma->vm_flags & VM_EXEC)
        flags |= 4u;
    if (perms)
        *perms = flags;
    if (anon)
        *anon = vma->vm_file ? 0u : 1u;
    mmap_read_unlock(mm);
    mmput(mm);
    return 0;
}

/* Conservative preflight for a data-only write. The transfer can still race
 * with a concurrent remap: this is additional validation, not authorization. */
int ht_mem_check_data_write(struct task_struct *task, u64 addr, u32 len)
{
    unsigned long start = (unsigned long)addr, end;
    struct vm_area_struct *vma;
    struct mm_struct *mm;
    int rc = 0;

    if (!len || (u64)start != addr || check_add_overflow(start, (unsigned long)len, &end))
        return -EINVAL;
    mm = get_task_mm(task);
    if (!mm)
        return -ESRCH;
    mmap_read_lock(mm);
    vma = find_vma(mm, start);
    if (!vma || start < vma->vm_start || end > vma->vm_end)
        rc = -EFAULT;
    else if ((vma->vm_flags & VM_EXEC) || !(vma->vm_flags & VM_WRITE))
        rc = -EACCES;
    mmap_read_unlock(mm);
    mmput(mm);
    return rc;
}

/*
 * One transfer with explicit stop semantics, so a short read is never silently
 * mistaken for "nothing there":
 *   COMPLETE / HOLE (unmapped inside the range) / VMA_END / USER (copy fault)
 */
long ht_mem_xfer_task(struct task_struct *task, struct ht_mem_request *req, bool write)
{
    u8 on_stack[HT_XFER_FAST];
    void *bounce;
    bool heap = false;
    u32 done = 0, stop = HT_STOP_COMPLETE;
    u64 fault = 0;
    long rc = 0;

    if (!task || !req->len || req->len > HT_MEM_XFER_MAX)
        return -EINVAL;
    /*
     * ABI 2.4 fast path. Every breakpoint rearm is a 4-byte write, and the
     * 2.3 code spent a kmalloc(4096) + kfree on each one: measurable on a
     * probe that fires thousands of times per second, and pure waste for
     * anything that fits in a cache line. Small transfers now go through a
     * stack buffer; larger ones allocate only what one chunk can use.
     */
    if (req->len <= HT_XFER_FAST) {
        bounce = on_stack;
    } else {
        bounce = kmalloc(min_t(u32, req->len, HT_MEM_CHUNK), GFP_KERNEL);
        if (!bounce)
            return -ENOMEM;
        heap = true;
    }

    while (done < req->len) {
        u32 chunk = min_t(u32, req->len - done, HT_MEM_CHUNK);
        unsigned int gup = write ? FOLL_WRITE : FOLL_FORCE;
        int n;

        if (write && (req->flags & HT_MEM_F_ALLOW_CODE))
            gup |= FOLL_FORCE;
        if (write &&
            copy_from_user(bounce, (char __user *)(uintptr_t)(req->user_buf + done), chunk)) {
            stop = HT_STOP_USER;
            fault = req->remote_addr + done;
            rc = -EFAULT;
            break;
        }
        n = access_process_vm(task, (unsigned long)(req->remote_addr + done), bounce,
                              (int)chunk, gup);
        if (n <= 0) {
            u32 p2 = 0;
            u8 a2 = 0;

            stop = ht_mem_vma_flags(task, req->remote_addr + done, &p2, &a2) == 0
                       ? HT_STOP_HOLE
                       : HT_STOP_VMA_END;
            fault = req->remote_addr + done;
            break;
        }
        if (!write &&
            copy_to_user((char __user *)(uintptr_t)(req->user_buf + done), bounce, (u32)n)) {
            stop = HT_STOP_USER;
            fault = req->remote_addr + done;
            rc = -EFAULT;
            break;
        }
        done += (u32)n;
        if ((u32)n < chunk) {
            stop = HT_STOP_VMA_END;
            fault = req->remote_addr + done;
            break;
        }
    }
    if (heap)
        kfree(bounce);
    req->granted = done;
    req->stop = stop;
    req->fault_addr = fault;
    return rc;
}

/* Read into a kernel buffer (self test path, no copy_to_user involved). */
int ht_mem_read_kbuf(struct task_struct *task, u64 addr, void *dst, u32 len)
{
    u32 done = 0;

    while (done < len) {
        u32 chunk = min_t(u32, len - done, HT_MEM_CHUNK);
        int n = access_process_vm(task, (unsigned long)(addr + done),
                                  (char *)dst + done, (int)chunk, FOLL_FORCE);

        if (n <= 0)
            return done ? (int)done : -EFAULT;
        done += (u32)n;
        if ((u32)n < chunk)
            break;
    }
    return (int)done;
}

/* --------------------------------------------------------------- journal */

struct ht_jentry {
    bool used;
    ht_u32 pid;
    ht_u32 len;
    ht_u64 addr;
    ht_u64 tag; /* struct file * of the owning session */
    u8 orig[HT_JOURNAL_BYTES];
};

static DEFINE_MUTEX(ht_journal_lock);
static struct ht_jentry ht_journal[HT_JOURNAL_MAX];
static u32 ht_journal_head;
static u64 ht_journal_total;

int ht_journal_put(struct file *owner, ht_u32 pid, u64 addr, const u8 *orig, u32 len)
{
    struct ht_jentry *e;

    if (!owner || !len || len > HT_JOURNAL_BYTES || (addr & 3))
        return -EINVAL;
    mutex_lock(&ht_journal_lock);
    e = &ht_journal[ht_journal_head % HT_JOURNAL_MAX];
    e->used = true;
    e->pid = pid;
    e->len = len;
    e->addr = addr;
    e->tag = (u64)(uintptr_t)owner;
    memcpy(e->orig, orig, len);
    ht_journal_head = (ht_journal_head + 1) % HT_JOURNAL_MAX;
    ++ht_journal_total;
    mutex_unlock(&ht_journal_lock);
    return 0;
}

/* Newest first, so overlapping writes unwind in the right order. */
int ht_journal_revert(struct file *owner, ht_u32 pid, u32 *count, u32 *failed)
{
    u64 tag = (u64)(uintptr_t)owner;
    u32 i, restored = 0, bad = 0;

    mutex_lock(&ht_journal_lock);
    for (i = 0; i < HT_JOURNAL_MAX; ++i) {
        u32 index = (ht_journal_head + HT_JOURNAL_MAX - 1 - i) % HT_JOURNAL_MAX;
        struct ht_jentry *e = &ht_journal[index];
        struct task_struct *task;

        if (!e->used || e->tag != tag)
            continue;
        if (pid && e->pid != pid)
            continue;
        task = ht_mem_task(e->pid);
        if (!task) {
            ++bad;
            e->used = false;
            continue;
        }
        if (access_process_vm(task, (unsigned long)e->addr, e->orig, (int)e->len,
                              FOLL_FORCE | FOLL_WRITE) == (int)e->len) {
            ++restored;
            e->used = false;
        } else {
            /* Keep the entry so a later revert can retry. */
            ++bad;
        }
        put_task_struct(task);
    }
    mutex_unlock(&ht_journal_lock);
    if (count)
        *count = restored;
    if (failed)
        *failed = bad;
    return 0;
}

void ht_journal_forget(struct file *owner)
{
    u64 tag = (u64)(uintptr_t)owner;
    u32 i;

    mutex_lock(&ht_journal_lock);
    for (i = 0; i < HT_JOURNAL_MAX; ++i)
        if (ht_journal[i].used && ht_journal[i].tag == tag)
            ht_journal[i].used = false;
    mutex_unlock(&ht_journal_lock);
}

void ht_journal_stats(u64 *total)
{
    if (total)
        *total = ht_journal_total;
}

/* -------------------------------------------------------------- ENUM_VMA */

static u32 ht_vma_perms(const struct vm_area_struct *vma)
{
    u32 perms = 0;

    if (vma->vm_flags & VM_READ)
        perms |= 1u;
    if (vma->vm_flags & VM_WRITE)
        perms |= 2u;
    if (vma->vm_flags & VM_EXEC)
        perms |= 4u;
    return perms;
}

/* Enumerate into a kernel array; the ioctl below only adds copy_to_user. */
int ht_enum_vma_kernel(ht_u32 pid, u64 start, struct ht_vma *out, u32 capacity,
                       u32 *count_out, u64 *next_out, u64 *total_out)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    u32 count = 0, total = 0;
    u64 next = 0;

    task = ht_mem_task(pid);
    if (!task)
        return -ESRCH;
    mm = get_task_mm(task);
    if (!mm) {
        put_task_struct(task);
        return -ESRCH;
    }
    mmap_read_lock(mm);
    for (vma = find_vma(mm, (unsigned long)start); vma;
         vma = find_vma(mm, vma->vm_end + 1)) {
        ++total;
        if ((u64)vma->vm_start < start)
            continue;
        if (count == capacity) {
            next = (u64)vma->vm_start;
            break;
        }
        out[count].start = (u64)vma->vm_start;
        out[count].end = (u64)vma->vm_end;
        out[count].offset = (u64)vma->vm_pgoff * PAGE_SIZE;
        out[count].perms = ht_vma_perms(vma);
        out[count].anon = vma->vm_file ? 0u : 1u;
        if (vma->vm_file) {
            struct inode *ino = file_inode(vma->vm_file);
            struct super_block *sb = ino->i_sb;

            out[count].inode = (u64)ino->i_ino;
            /* /proc/PID/maps reports the filesystem device, not inode->i_rdev
             * (which is zero for regular files). */
            out[count].dev_major = MAJOR(sb->s_dev);
            out[count].dev_minor = MINOR(sb->s_dev);
        }
        ++count;
    }
    mmap_read_unlock(mm);
    mmput(mm);
    put_task_struct(task);
    *count_out = count;
    *next_out = next;
    *total_out = total;
    return 0;
}

long ht_enum_vma_ioctl(unsigned long arg)
{
    struct ht_enum_vma_request req;
    struct ht_vma *out;
    u32 capacity;
    long rc = 0;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (!req.entries || !req.max)
        return -EINVAL;
    capacity = min_t(u32, req.max, HT_VMA_MAX);
    out = kvmalloc_node(array_size(capacity, sizeof(*out)), GFP_KERNEL | __GFP_ZERO,
                        NUMA_NO_NODE);
    if (!out)
        return -ENOMEM;
    rc = ht_enum_vma_kernel(req.pid, req.start, out, capacity, &req.count, &req.next,
                            &req.total);
    if (rc)
        goto out;
    if (req.count && copy_to_user((void __user *)(uintptr_t)req.entries, out,
                                  (size_t)req.count * sizeof(*out)))
        rc = -EFAULT;
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        rc = -EFAULT;
out:
    kvfree(out);
    return rc;
}

/* ------------------------------------------------------------------ SCAN */

static bool ht_scan_match(const u8 *buf, size_t len, const u8 *pat, const u8 *mask,
                          size_t plen, size_t *at)
{
    size_t i, j;

    if (len < plen)
        return false;
    for (i = 0; i + plen <= len; ++i) {
        for (j = 0; j < plen; ++j)
            if ((pat[j] ^ buf[i + j]) & mask[j])
                break;
        if (j == plen) {
            *at = i;
            return true;
        }
    }
    return false;
}

long ht_scan_ioctl(unsigned long arg)
{
    struct ht_scan_request req;
    struct task_struct *task;
    struct mm_struct *mm;
    struct ht_scan_hit *hits;
    u8 *buf, *pat, *mask;
    u32 hit_count = 0, regions = 0, max_hits, budget_ms;
    u64 scanned = 0, deadline, off;
    long rc = 0;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (!req.pattern_len || req.pattern_len > HT_SCAN_PATTERN_MAX || !req.pattern)
        return -EINVAL;

    pat = kmalloc(req.pattern_len, GFP_KERNEL);
    mask = kmalloc(req.pattern_len, GFP_KERNEL);
    buf = kvmalloc_node(HT_MEM_XFER_MAX + req.pattern_len, GFP_KERNEL, NUMA_NO_NODE);
    /*
     * Field report K-1: an unbounded sweep over a 3 GB address space ran for
     * minutes, blocked the adb channel and had to be killed. A scan now always
     * returns: the caller sets a budget (default 2 s, hard cap 60 s) and gets
     * `truncated` back when the budget, not the address space, ended it.
     */
    budget_ms = req.timeout_ms ? req.timeout_ms : 2000u;
    if (budget_ms > 60000u)
        budget_ms = 60000u;
    deadline = ktime_get_ns() + (u64)budget_ms * 1000000ull;
    req.truncated = 0;
    max_hits = req.max_hits ? min_t(u32, req.max_hits, HT_SCAN_HIT_MAX) : HT_SCAN_HIT_MAX;
    hits = kvmalloc_node(array_size(max_hits, sizeof(*hits)), GFP_KERNEL | __GFP_ZERO,
                         NUMA_NO_NODE);
    if (!pat || !mask || !buf || !hits) {
        rc = -ENOMEM;
        goto free_all;
    }
    if (copy_from_user(pat, (void __user *)(uintptr_t)req.pattern, req.pattern_len)) {
        rc = -EFAULT;
        goto free_all;
    }
    if (req.mask) {
        if (copy_from_user(mask, (void __user *)(uintptr_t)req.mask, req.pattern_len)) {
            rc = -EFAULT;
            goto free_all;
        }
    } else {
        memset(mask, 0xff, req.pattern_len);
    }

    task = ht_mem_task(req.pid);
    if (!task) {
        rc = -ESRCH;
        goto free_all;
    }
    mm = get_task_mm(task);
    if (!mm) {
        put_task_struct(task);
        rc = -ESRCH;
        goto free_all;
    }

    /*
     * Take mmap_read_lock only to snapshot one VMA, then release it before
     * access_process_vm() (which takes the same lock internally). Holding the
     * lock across the read is both recursive (a queued writer can deadlock)
     * and blocks every mmap/munmap of the target for the whole scan.
     */
    off = req.start;
    while (hit_count < max_hits) {
        struct vm_area_struct *vma;
        u64 vstart, vend, next, vma_start, vma_end;
        u32 vperms;
        bool vanon, vexec, vread;

        if (ktime_get_ns() >= deadline) {
            req.truncated = 1;
            break;
        }
        mmap_read_lock(mm);
        vma = find_vma(mm, (unsigned long)off);
        if (!vma) {
            mmap_read_unlock(mm);
            break;
        }
        vma_start = (u64)vma->vm_start;
        vma_end = (u64)vma->vm_end;
        vstart = max_t(u64, vma_start, off);
        vend = vma_end;
        next = vma_end;
        vperms = ht_vma_perms(vma);
        vanon = vma->vm_file == NULL;
        vexec = (vma->vm_flags & VM_EXEC) != 0;
        vread = (vma->vm_flags & VM_READ) != 0;
        mmap_read_unlock(mm);

        /* find_vma() returns vma_end > off; the guard only prevents a loop if a
         * broken mapping ever reports otherwise. */
        if (next <= off)
            break;
        off = next;

        if (!vread)
            continue;
        if (req.anon_only && !vanon)
            continue;
        if (req.skip_code && vexec)
            continue;
        if (req.end && vstart >= req.end)
            break;
        if (req.end && vend > req.end)
            vend = req.end;
        if (req.max_mb) {
            u64 cap = vstart + (u64)req.max_mb * 1024ull * 1024ull;

            if (vend > cap)
                vend = cap;
        }
        if (vend <= vstart)
            continue;
        ++regions;

        {
            u64 cur = vstart;
            u32 have = 0; /* bytes currently valid in buf: tail prefix + chunk */

            while (cur + req.pattern_len <= vend) {
                u32 want, keep;
                int n;
                size_t at = 0, base = 0;

                if (ktime_get_ns() >= deadline) {
                    req.truncated = 1;
                    break;
                }
                want = (u32)min_t(u64, HT_MEM_XFER_MAX, vend - cur);
                keep = (u32)min_t(u64, req.pattern_len - 1, cur - vstart);
                /* Move the real last `keep` bytes of the previous window to the
                 * front; reading at buf+keep alone would keep stale bytes. */
                if (keep) {
                    if (have < keep)
                        break;
                    memmove(buf, buf + have - keep, keep);
                }
                n = access_process_vm(task, (unsigned long)cur, buf + keep, (int)want,
                                      FOLL_FORCE);
                if (n <= 0)
                    break;
                have = keep + (u32)n;
                scanned += (u64)n;
                while (hit_count < max_hits &&
                       ht_scan_match(buf + base, have - base, pat, mask,
                                     req.pattern_len, &at)) {
                    hits[hit_count].addr = (cur - keep) + base + at;
                    hits[hit_count].vma_start = vma_start;
                    hits[hit_count].vma_end = vma_end;
                    hits[hit_count].perms = vperms;
                    ++hit_count;
                    base += at + 1;
                }
                if (hit_count == max_hits) {
                    req.truncated = 1;
                    break;
                }
                if ((u32)n < want)
                    break;
                cur += (u64)n;
            }
        }
        if (req.truncated)
            break;
    }
    mmput(mm);
    put_task_struct(task);

    req.hits = hit_count;
    req.scanned = scanned;
    req.scanned_kb = (u32)(scanned / 1024u);
    req.regions = regions;
    if (hit_count && copy_to_user((void __user *)(uintptr_t)req.hits_ptr, hits,
                                  (size_t)hit_count * sizeof(*hits)))
        rc = -EFAULT;
free_all:
    kvfree(hits);
    kvfree(buf);
    kfree(pat);
    kfree(mask);
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return rc;
}

/* ----------------------------------------------------------------- READV */

long ht_readv_ioctl(unsigned long arg)
{
    struct ht_readv_request req;
    struct ht_readv_range *vec;
    struct task_struct *task;
    u32 i, done = 0;
    long rc = 0;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (!req.nvec || req.nvec > HT_READV_MAX || !req.vec)
        return -EINVAL;
    vec = kcalloc(req.nvec, sizeof(*vec), GFP_KERNEL);
    if (!vec)
        return -ENOMEM;
    if (copy_from_user(vec, (void __user *)(uintptr_t)req.vec,
                       (size_t)req.nvec * sizeof(*vec))) {
        kfree(vec);
        return -EFAULT;
    }
    task = ht_mem_task(req.pid);
    if (!task) {
        kfree(vec);
        return -ESRCH;
    }
    for (i = 0; i < req.nvec; ++i) {
        struct ht_mem_request one = {
            .pid = req.pid,
            .len = vec[i].len,
            .remote_addr = vec[i].remote_addr,
            .user_buf = vec[i].user_buf,
            .flags = HT_MEM_F_READ | HT_MEM_F_FORCE,
        };
        long r;

        if (!vec[i].len || vec[i].len > HT_MEM_XFER_MAX) {
            rc = -EINVAL;
            break;
        }
        r = ht_mem_xfer_task(task, &one, false);
        vec[i].granted = one.granted;
        vec[i].stop = one.stop;
        if (r < 0) {
            rc = r;
            break;
        }
        if (one.granted == vec[i].len)
            ++done;
    }
    put_task_struct(task);
    req.done = done;
    if (copy_to_user((void __user *)(uintptr_t)req.vec, vec,
                     (size_t)req.nvec * sizeof(*vec)))
        rc = -EFAULT;
    kfree(vec);
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return rc;
}

/* ---------------------------------------------------------------- clocks */

void ht_clocks_ioctl(struct ht_clocks *out)
{
    struct timespec64 real;

    out->monotonic_ns = ktime_get_ns();
    ktime_get_real_ts64(&real);
    out->real_ns = (u64)real.tv_sec * 1000000000ull + (u64)real.tv_nsec;
    out->sequence = 0;
    out->reserved = 0;
}