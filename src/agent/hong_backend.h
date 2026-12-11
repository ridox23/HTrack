// SPDX-License-Identifier: GPL-2.0-only
#ifndef HONG_BACKEND_H
#define HONG_BACKEND_H

/*
 * Memory and breakpoint backend.
 *
 * Two interchangeable providers with identical semantics:
 *   driver   - /dev/hongtrace open: access_process_vm() inside the kernel
 *   proc-mem - /proc/PID/mem: the same access_remote_vm(FOLL_FORCE) path
 *
 * The fallback exists so the SDK consumer (and its test suite) runs on a plain
 * Linux box without the module loaded; it is not a weaker code path for the
 * operations it covers.
 */
#include <stddef.h>

#include "hongtrace_uapi.h"

struct hk_backend {
    int drv;          /* driver fd, or -1 */
    int bp_via_driver; /* 1 when the kernel owns the BRK encoding (AArch64) */
    const char *name;  /* "driver" or "proc-mem" */
};

int hk_backend_open(struct hk_backend *b);
void hk_backend_close(struct hk_backend *b);

ssize_t hk_mem_read(struct hk_backend *b, ht_u32 pid, ht_u64 addr, void *dst, size_t len);
ssize_t hk_mem_write(struct hk_backend *b, ht_u32 pid, ht_u64 addr, const void *src,
                     size_t len);

/* Write BRK #probe_id at addr; *orig receives the previous instruction. */
int hk_bp_arm(struct hk_backend *b, ht_u32 pid, ht_u64 addr, ht_u32 probe_id, ht_u32 *orig);
/* Put *orig back when the slot still owns the address. */
int hk_bp_restore(struct hk_backend *b, ht_u32 pid, ht_u64 addr, ht_u32 orig, ht_u32 probe_id);
/*
 * Raw instruction write that leaves the probe table alone. The tracer needs it
 * for the single-step dance: restore, step, re-arm. len is hk_bp_len() for a
 * breakpoint pattern and 4 for putting the original instruction back.
 */
int hk_bp_poke(struct hk_backend *b, ht_u32 pid, ht_u64 addr, ht_u32 insn, size_t len);

/* Arch breakpoint pattern: BRK #id on AArch64, INT3 on x86_64. */
ht_u32 hk_bp_insn(ht_u32 probe_id);
size_t hk_bp_len(void);
int hk_bp_insn_match(ht_u32 insn, ht_u32 probe_id);

/* Ring emission is best effort: no driver means the hit is only in JSON. */
int hk_emit_hit(struct hk_backend *b, ht_u32 tag, ht_u32 pid, ht_u32 tid, ht_u32 probe_id,
                const struct ht_regs *regs, ht_u64 value);

#endif