// SPDX-License-Identifier: GPL-2.0-only
#ifndef HONG_TRACER_H
#define HONG_TRACER_H

#include <stddef.h>

#include "hong_backend.h"
#include "hongtrace_uapi.h"

#define HK_ACTION_LOG 0u /* record the hit, then run the original instruction */
#define HK_ACTION_RET 1u /* record the hit, then return instead of running it */

struct hk_hook_spec {
    ht_u32 pid;
    ht_u64 addr;
    ht_u32 probe_id; /* 0 = allocate */
    ht_u32 action;
    ht_u32 tag;
    ht_u64 retval;
    /* Predicate: emit only when (x[idx] & mask) == value. predicate = 0 disables.
     * This is what keeps a hot probe from flooding the ring. */
    ht_u32 predicate;
    ht_u32 pred_idx;
    ht_u64 pred_mask;
    ht_u64 pred_value;
    /* Capture v0..v7 (low 64 bits each) instead of the integer arguments. */
    ht_u32 fp_args;
    /* Restore the original bytes once this many hits landed (0 = keep armed).
     * A BRK in the target is the one artefact a self-check can see, so the
     * exposure window should be as short as the analysis allows. */
    ht_u32 max_hits;
    ht_u32 filtered; /* out: hits suppressed by the predicate */
};

struct hk_hook_info {
    ht_u32 probe_id;
    ht_u32 pid;
    ht_u64 addr;
    ht_u32 orig;
    ht_u32 action;
    ht_u32 tag;
    ht_u64 retval;
    ht_u64 hits;
    ht_u64 filtered;
    ht_u32 fp_args;
    ht_u32 armed; /* 0 once max_hits retired the probe */
    ht_u32 max_hits;
    ht_u32 rearm_fail; /* re-arm/restore failures; nonzero means the probe died */
};

struct hk_hit {
    ht_u32 probe_id;
    ht_u32 pid;
    ht_u32 tid;
    ht_u32 action;
    ht_u32 tag;
    ht_u64 mono_ns;
    ht_u64 retval;
    struct ht_regs regs;
};

int hk_tracer_start(struct hk_backend *backend, char *err, size_t errlen);
void hk_tracer_stop(void);

int hk_hook_add(const struct hk_hook_spec *spec, struct hk_hook_info *out, char *err,
                size_t errlen);
int hk_hook_remove(ht_u32 probe_id, struct hk_hook_info *out, char *err, size_t errlen);
int hk_hook_list(struct hk_hook_info *out, int max);

/* Returns the number of hits copied; waits up to wait_ms for at least one. */
int hk_hits_drain(struct hk_hit *out, int max, int wait_ms);

/* Cumulative hits dropped because the local hit ring was full. */
ht_u64 hk_hits_dropped(void);

/* Attach without arming anything (used by the RPC surface and by tests). */
int hk_attach_pid(ht_u32 pid, char *err, size_t errlen);
const char *hk_arch_name(void);

#endif