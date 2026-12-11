// SPDX-License-Identifier: GPL-2.0-only
#ifndef HT_HOOK_PLAN_H
#define HT_HOOK_PLAN_H

/*
 * Inline hook v1: one 4-byte patch, one 0x50-byte stub, no trampoline page.
 *
 * Why this shape and not "copy 16 bytes and branch":
 *   - the instruction at the hook address is the only thing that has to keep
 *     its meaning, so relocating exactly one instruction is enough and the
 *     failure modes stay enumerable;
 *   - a 4-byte patch fits anywhere a function can start, and the rendezvous in
 *     front of the write (all threads stopped, see docs/ARCH-OPT6.md) is what
 *     makes a non-atomic store safe - not luck with alignment;
 *   - the stub keeps the integer argument set and x8 in a frame the dispatcher
 *     can read and rewrite, which is what turns "--ret 0x1" from a ptrace trick
 *     into a store into that frame.
 *
 * What the frame must contain, and why exactly this much:
 *   x0..x7  arguments; x0 is the return value on the way out
 *   x8      indirect result location - live at entry for any function that
 *           returns a large struct, so clobbering it (which a blr does) would
 *           corrupt the caller's expectation
 *   x29/x30 frame pointer and return address of the hooked function
 *   x9..x15 are caller-saved temporaries with no live value at entry, so they
 *           are deliberately not saved: four more stores on every hit buy
 *           nothing.
 *
 * Not saved either: v0..v7 (SIMD/FP arguments). A dispatcher cannot see FP
 * arguments through this stub; that is a documented v1 limit, not an oversight.
 */

#include <stddef.h>
#include <stdint.h>

/* Stub layout, in bytes from the stub address. */
#define HT_STUB_STP_FRAME 0x00 /* stp x29, x30, [sp, #-0x70]! */
#define HT_STUB_STP_ARGS0 0x04 /* stp x0, x1, [sp, #0x10]      */
#define HT_STUB_STP_ARGS1 0x08 /* stp x2, x3, [sp, #0x20]      */
#define HT_STUB_STP_ARGS2 0x0C /* stp x4, x5, [sp, #0x30]      */
#define HT_STUB_STP_ARGS3 0x10 /* stp x6, x7, [sp, #0x40]      */
#define HT_STUB_STR_X8 0x14    /* str x8, [sp, #0x50]          */
#define HT_STUB_MOV_ID 0x18    /* movz x0, #probe_id           */
#define HT_STUB_FRAME 0x1C     /* add x1, sp, #0               */
#define HT_STUB_LDR_FN 0x20    /* ldr x2, <literal>            */
#define HT_STUB_BLR 0x24       /* blr x2                       */
#define HT_STUB_LDP_ARGS0 0x28 /* ldp x0, x1, [sp, #0x10]      */
#define HT_STUB_LDP_ARGS1 0x2C /* ldp x2, x3, [sp, #0x20]      */
#define HT_STUB_LDP_ARGS2 0x30 /* ldp x4, x5, [sp, #0x30]      */
#define HT_STUB_LDP_ARGS3 0x34 /* ldp x6, x7, [sp, #0x40]      */
#define HT_STUB_LDR_X8 0x38    /* ldr x8, [sp, #0x50]          */
#define HT_STUB_LDR_SKIP 0x3C  /* ldr x9, [sp, #0x58]          */
#define HT_STUB_LDP_FRAME 0x40 /* ldp x29, x30, [sp], #0x70    */
#define HT_STUB_CBNZ_SKIP 0x44 /* cbnz x9, <return now>        */
#define HT_STUB_ORIG 0x48      /* relocated copy of the patched instruction */
#define HT_STUB_BACK 0x4C      /* b hook+4                     */
#define HT_STUB_RET 0x50       /* ret                          */
#define HT_STUB_NOP 0x54
#define HT_STUB_LITERAL 0x58   /* .quad dispatcher             */
#define HT_STUB_LEN 0x60

/* The frame the dispatcher receives in x1. Layout must match the stub. */
struct ht_hook_frame {
    uint64_t x29, x30;                       /* 0x00 */
    uint64_t x0, x1, x2, x3, x4, x5, x6, x7; /* 0x10 .. 0x48 */
    uint64_t x8;                             /* 0x50 */
    /*
     * Set by the dispatcher to return from the hooked function instead of
     * running it: the stub pops the frame and executes `ret` with the x0 the
     * dispatcher chose. Without this, "ret 0x1" would only rewrite an argument
     * register and the function body would overwrite it again.
     */
    uint64_t skip; /* 0x58 */
};

enum ht_hook_why {
    HT_HOOK_OK = 0,
    HT_HOOK_E_ARGS,
    HT_HOOK_E_ALIGN,
    HT_HOOK_E_BRK,
    HT_HOOK_E_RANGE, /* stub too far for the 4-byte patch to reach */
    HT_HOOK_E_RELOC  /* the instruction under the patch cannot move into the stub */
};

struct ht_hook_plan {
    uint64_t hook_addr;
    uint64_t stub_addr;
    uint64_t dispatcher;
    uint32_t probe_id;
    uint32_t orig_insn;
    uint32_t patch_insn;     /* b stub, written at hook_addr */
    uint32_t relocated_insn; /* original instruction, moved to stub+0x40 */
};

/* Validate and pre-compute every instruction the install will write. */
enum ht_hook_why ht_hook_plan_inline(struct ht_hook_plan *p, uint64_t hook, uint64_t stub,
                                     uint32_t orig_insn, uint32_t probe_id,
                                     uint64_t dispatcher);

/* Emit HT_STUB_LEN bytes. Returns 0 or -EINVAL for a bad plan/length. */
int ht_hook_emit_stub(const struct ht_hook_plan *p, void *out, size_t len);

/* True when a stub placed at `stub` can be reached by the patch at `hook`. */
int ht_hook_stub_reachable(uint64_t hook, uint64_t stub);

const char *ht_hook_why_str(enum ht_hook_why why);

#endif