// SPDX-License-Identifier: GPL-2.0-only
/*
 * HongTrace 2.4: ring mapping (see hongtrace_ring.h for the contract).
 *
 * Why contiguous allocation: remap_pfn_range() walks one physical run, so the
 * ring has to live in one. alloc_pages_exact() gives that up to the buddy
 * allocator's largest order; when it fails we do not try to be clever, we fall
 * back to the 2.3 kvmalloc ring and clear the capability bit. A device session
 * that cannot be mapped is a slower session, never a wrong one.
 *
 * Lifetime: a mapping keeps a reference to the struct file, so ->release (and
 * therefore ht_ctx_free) cannot run while a VMA exists. The pages are normal
 * pages from the direct map, which is why virt_to_page()/page_to_pfn() are
 * enough and no vmalloc fault handler is needed.
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "hongtrace_ring.h"
#include "hongtrace_sess.h" /* struct ht_ctx lives here; ring.h only forward-declares */

static bool ht_ring_map_enabled = true;
module_param_named(ring_mmap, ht_ring_map_enabled, bool, 0644);
MODULE_PARM_DESC(ring_mmap,
                 "place each session ring in one contiguous run so it can be mmap()ed (default 1)");

int ht_ring_alloc(struct ht_ctx *ctx, u32 cap)
{
    size_t events;
    size_t total;

    if (!ctx || !cap)
        return -EINVAL;
    if (check_mul_overflow((size_t)cap, sizeof(struct ht_event), &events))
        return -EOVERFLOW;
    if (check_add_overflow((size_t)PAGE_SIZE, (size_t)PAGE_ALIGN(events), &total))
        return -EOVERFLOW;

    ctx->view = NULL;
    ctx->ring_contig = false;
    ctx->ring_bytes = events;

    if (ht_ring_map_enabled) {
        void *mem = alloc_pages_exact(total, GFP_KERNEL | __GFP_ZERO | __GFP_NOWARN);

        if (mem) {
            ctx->view = (struct ht_ring_view *)mem;
            ctx->view->capacity = cap;
            ctx->view->event_size = (u32)sizeof(struct ht_event);
            ctx->ring.data = (struct ht_event *)((char *)mem + PAGE_SIZE);
            ctx->ring_bytes = total;
            ctx->ring_contig = true;
            return 0;
        }
        pr_debug("hongtrace: contiguous ring of %zu bytes unavailable, mapping disabled\n",
                 total);
    }

    ctx->ring.data = kvmalloc_node(events, GFP_KERNEL | __GFP_ZERO, NUMA_NO_NODE);
    if (!ctx->ring.data)
        return -ENOMEM;
    return 0;
}

void ht_ring_free(struct ht_ctx *ctx)
{
    if (!ctx)
        return;
    if (ctx->ring_contig && ctx->view)
        free_pages_exact(ctx->view, ctx->ring_bytes);
    else if (ctx->ring.data)
        kvfree(ctx->ring.data);
    ctx->ring.data = NULL;
    ctx->view = NULL;
    ctx->ring_contig = false;
    ctx->ring_bytes = 0;
}

void ht_ring_publish(struct ht_ctx *ctx)
{
    struct ht_ring_view *v = ctx->view;

    if (!v)
        return;
    v->attempted = ctx->ring.stats.attempted;
    v->dropped = ctx->ring.stats.dropped;
    v->delivered = ctx->ring.stats.delivered;
    v->read_at = ctx->ring.read_at;
    /*
     * write_at and queued define the consumer's window, so they are stored
     * last and with release ordering: a reader that observes the new queued
     * value also observes the counters written before it.
     */
    smp_store_release(&v->write_at, ctx->ring.write_at);
    smp_store_release(&v->queued, ctx->ring.stats.queued);
}

long ht_ring_map_ioctl(struct ht_ctx *ctx, unsigned long arg)
{
    struct ht_ring_map req;
    unsigned long flags;

    memset(&req, 0, sizeof(req));
    if (!ctx->ring_contig || !ctx->view)
        return -EOPNOTSUPP;
    spin_lock_irqsave(&ctx->ring_lock, flags);
    ht_ring_publish(ctx);
    spin_unlock_irqrestore(&ctx->ring_lock, flags);

    req.capacity = ctx->ring.capacity;
    req.event_size = (u32)sizeof(struct ht_event);
    req.view_offset = 0;
    req.data_offset = PAGE_SIZE;
    req.length = ctx->ring_bytes;
    req.flags = HT_RING_MAP_CONTIG | HT_RING_MAP_ENABLED;
    return copy_to_user((void __user *)arg, &req, sizeof(req)) ? -EFAULT : 0;
}

int ht_ring_mmap(struct ht_ctx *ctx, struct vm_area_struct *vma)
{
    unsigned long len;
    unsigned long pfn;
    int rc;

    if (!ctx)
        return -EBADF;
    if (!ctx->ring_contig || !ctx->view)
        return -EOPNOTSUPP;

    len = vma->vm_end - vma->vm_start;
    if (vma->vm_pgoff)
        return -EINVAL; /* the whole view is mapped from offset 0, nothing else */
    if (len > ctx->ring_bytes)
        return -EINVAL;
    if (vma->vm_flags & VM_WRITE)
        return -EPERM; /* events are produced by the kernel only */

    pfn = page_to_pfn(virt_to_page(ctx->view));
    /*
     * Do not preset VM_DONTEXPAND here: remap_pfn_range() warns about it and
     * fails. It sets VM_IO|VM_PFNMAP|VM_DONTEXPAND|VM_DONTDUMP itself.
     */
    rc = remap_pfn_range(vma, vma->vm_start, pfn, len, PAGE_READONLY);
    if (rc) {
        pr_debug("hongtrace: ring remap failed: %d\n", rc);
        return rc;
    }
    return 0;
}