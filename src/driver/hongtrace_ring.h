/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HONGTRACE_RING_H
#define HONGTRACE_RING_H

/*
 * ABI 2.4 optional ring mapping.
 *
 * The 2.3 way to consume events is read(2), which copies at most HT_BATCH_MAX
 * records (64) per call and therefore costs one syscall plus one copy per 64
 * events. That is fine for a marker stream and wasteful for a probe firing
 * 10^5 times per second.
 *
 * 2.4 can place the ring in one physically contiguous run so the same memory
 * can be mapped read-only into the owning process. What stays unchanged is
 * ownership: the kernel still owns read_at/write_at and advances them, user
 * space can only read events that are already queued and then say how many it
 * took. A consumer that lies about `n` cannot desynchronise the queue; it can
 * only retire records it never looked at.
 *
 * Degradation is explicit: if the contiguous allocation fails (fragmented
 * device, large ring) the session silently falls back to the 2.3 kvmalloc ring
 * and HT_FEATURE_RING_MAP stays clear, so no client can map what is not there.
 */

struct ht_ctx;
struct vm_area_struct;

/* 0 on success. Fills ctx->ring/ring_bytes/ring_contig/view. */
int ht_ring_alloc(struct ht_ctx *ctx, u32 cap);
void ht_ring_free(struct ht_ctx *ctx);

/* Republish the read-only view. Caller holds ctx->ring_lock. */
void ht_ring_publish(struct ht_ctx *ctx);

/* HT_IOC_RING_MAP. */
long ht_ring_map_ioctl(struct ht_ctx *ctx, unsigned long arg);

/* file_operations.mmap. */
int ht_ring_mmap(struct ht_ctx *ctx, struct vm_area_struct *vma);

#endif