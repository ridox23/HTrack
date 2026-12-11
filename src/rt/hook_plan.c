// SPDX-License-Identifier: GPL-2.0-only
/*
 * Inline hook planner and stub emitter. See hook_plan.h for the design.
 *
 * The emitted stub is verified instruction by instruction in tests/rt_test.c:
 * every offset here is a constant the test re-derives from the bytes, so a
 * change in the layout cannot silently disagree with the frame the dispatcher
 * is promised.
 */
#include <errno.h>
#include <string.h>

#include "a64.h"
#include "hook_plan.h"

/* --- encoders private to the stub (only the forms the stub actually uses) --- */

/* STP {Rt, Rt2}, [Rn, #imm]!  (64-bit, pre-index) */
static uint32_t enc_stp_pre(unsigned rt, unsigned rt2, unsigned rn, int off)
{
    uint32_t imm7 = (uint32_t)((off >> 3) & 0x7F);

    return 0xA9800000u | (imm7 << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F);
}

/* STP {Rt, Rt2}, [Rn, #imm]   (64-bit, signed offset) */
static uint32_t enc_stp_off(unsigned rt, unsigned rt2, unsigned rn, int off)
{
    uint32_t imm7 = (uint32_t)((off >> 3) & 0x7F);

    return 0xA9000000u | (imm7 << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F);
}

/* LDP {Rt, Rt2}, [Rn, #imm]   (64-bit, signed offset) */
static uint32_t enc_ldp_off(unsigned rt, unsigned rt2, unsigned rn, int off)
{
    uint32_t imm7 = (uint32_t)((off >> 3) & 0x7F);

    return 0xA9400000u | (imm7 << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F);
}

/* LDP {Rt, Rt2}, [Rn], #imm   (64-bit, post-index) */
static uint32_t enc_ldp_post(unsigned rt, unsigned rt2, unsigned rn, int off)
{
    uint32_t imm7 = (uint32_t)((off >> 3) & 0x7F);

    return 0xA8C00000u | (imm7 << 15) | ((rt2 & 0x1F) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F);
}

/* STR Xt, [Xn, #imm] (64-bit, unsigned offset, scaled by 8) */
static uint32_t enc_str_off(unsigned rt, unsigned rn, unsigned off)
{
    return 0xF9000000u | (((off >> 3) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F);
}

/* LDR Xt, [Xn, #imm] (64-bit, unsigned offset, scaled by 8) */
static uint32_t enc_ldr_off(unsigned rt, unsigned rn, unsigned off)
{
    return 0xF9400000u | (((off >> 3) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F);
}

/* MOVZ Xd, #imm16 */
static uint32_t enc_movz(unsigned rd, uint16_t imm)
{
    return 0xD2800000u | ((uint32_t)imm << 5) | (rd & 0x1F);
}

/* ADD Xd, Xn, #imm12 */
static uint32_t enc_add_imm(unsigned rd, unsigned rn, unsigned imm12)
{
    return 0x91000000u | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F);
}

/* BLR Xn */
static uint32_t enc_blr(unsigned rn)
{
    return 0xD63F0000u | ((rn & 0x1F) << 5);
}

/* LDR Xt, <label> */
static uint32_t enc_ldr_literal(unsigned rt, int64_t byte_delta)
{
    uint32_t imm19 = (uint32_t)((byte_delta >> 2) & 0x7FFFF);

    return 0x58000000u | (imm19 << 5) | (rt & 0x1F);
}

/* --- public --- */

int ht_hook_stub_reachable(uint64_t hook, uint64_t stub)
{
    uint32_t insn;

    return a64_enc_b(hook, stub, &insn) == 0;
}

const char *ht_hook_why_str(enum ht_hook_why why)
{
    switch (why) {
    case HT_HOOK_OK:
        return "ok";
    case HT_HOOK_E_ARGS:
        return "bad arguments";
    case HT_HOOK_E_ALIGN:
        return "hook or stub not aligned";
    case HT_HOOK_E_BRK:
        return "instruction under the patch is already a BRK";
    case HT_HOOK_E_RANGE:
        return "stub out of the 128 MiB branch range";
    case HT_HOOK_E_RELOC:
        return "instruction under the patch cannot be relocated into the stub";
    default:
        return "unknown";
    }
}

enum ht_hook_why ht_hook_plan_inline(struct ht_hook_plan *p, uint64_t hook, uint64_t stub,
                                     uint32_t orig_insn, uint32_t probe_id,
                                     uint64_t dispatcher)
{
    uint32_t branch;
    uint32_t reloc;
    int rc;

    if (!p || !hook || !stub || !dispatcher)
        return HT_HOOK_E_ARGS;
    if ((hook & 3) || (stub & 7)) /* stub is 8-byte aligned: it holds a .quad */
        return HT_HOOK_E_ALIGN;
    if (a64_is_brk(orig_insn))
        return HT_HOOK_E_BRK;
    if (probe_id == 0 || probe_id > 0xFFFFu)
        return HT_HOOK_E_ARGS;

    rc = a64_enc_b(hook, stub, &branch);
    if (rc)
        return HT_HOOK_E_RANGE;
    rc = a64_reloc(orig_insn, hook, stub + HT_STUB_ORIG, &reloc);
    if (rc)
        return HT_HOOK_E_RELOC;

    memset(p, 0, sizeof(*p));
    p->hook_addr = hook;
    p->stub_addr = stub;
    p->dispatcher = dispatcher;
    p->probe_id = probe_id;
    p->orig_insn = orig_insn;
    p->patch_insn = branch;
    p->relocated_insn = reloc;
    return HT_HOOK_OK;
}

int ht_hook_emit_stub(const struct ht_hook_plan *p, void *out, size_t len)
{
    uint32_t *w = (uint32_t *)out;
    uint32_t back, skip_branch;

    if (!p || !out || len < HT_STUB_LEN)
        return -EINVAL;
    if (p->probe_id == 0 || p->probe_id > 0xFFFFu)
        return -EINVAL;
    if (a64_enc_b(p->stub_addr + HT_STUB_BACK, p->hook_addr + 4, &back))
        return -ERANGE;
    if (a64_enc_cbz(1, 9, p->stub_addr + HT_STUB_CBNZ_SKIP, p->stub_addr + HT_STUB_RET,
                    &skip_branch))
        return -ERANGE;
    skip_branch |= 0x01000000u; /* CBNZ: the register value decides */

    /* Save x29/x30, the whole integer argument set and x8, then call the C
     * dispatcher with (probe_id, &frame). The frame pointer is the address the
     * dispatcher writes into to override a return value or an argument. */
    w[HT_STUB_STP_FRAME / 4] = enc_stp_pre(29, 30, 31, -0x70);
    w[HT_STUB_STP_ARGS0 / 4] = enc_stp_off(0, 1, 31, 0x10);
    w[HT_STUB_STP_ARGS1 / 4] = enc_stp_off(2, 3, 31, 0x20);
    w[HT_STUB_STP_ARGS2 / 4] = enc_stp_off(4, 5, 31, 0x30);
    w[HT_STUB_STP_ARGS3 / 4] = enc_stp_off(6, 7, 31, 0x40);
    w[HT_STUB_STR_X8 / 4] = enc_str_off(8, 31, 0x50);
    w[HT_STUB_MOV_ID / 4] = enc_movz(0, (uint16_t)p->probe_id);
    w[HT_STUB_FRAME / 4] = enc_add_imm(1, 31, 0);
    w[HT_STUB_LDR_FN / 4] =
        enc_ldr_literal(2, (int64_t)HT_STUB_LITERAL - (int64_t)HT_STUB_LDR_FN);
    w[HT_STUB_BLR / 4] = enc_blr(2);
    w[HT_STUB_LDP_ARGS0 / 4] = enc_ldp_off(0, 1, 31, 0x10);
    w[HT_STUB_LDP_ARGS1 / 4] = enc_ldp_off(2, 3, 31, 0x20);
    w[HT_STUB_LDP_ARGS2 / 4] = enc_ldp_off(4, 5, 31, 0x30);
    w[HT_STUB_LDP_ARGS3 / 4] = enc_ldp_off(6, 7, 31, 0x40);
    w[HT_STUB_LDR_X8 / 4] = enc_ldr_off(8, 31, 0x50);
    w[HT_STUB_LDR_SKIP / 4] = enc_ldr_off(9, 31, 0x58);
    w[HT_STUB_LDP_FRAME / 4] = enc_ldp_post(29, 30, 31, 0x70);
    w[HT_STUB_CBNZ_SKIP / 4] = skip_branch;
    w[HT_STUB_ORIG / 4] = p->relocated_insn;
    w[HT_STUB_BACK / 4] = back;
    w[HT_STUB_RET / 4] = 0xD65F03C0u; /* ret */
    w[HT_STUB_NOP / 4] = 0xD503201Fu;
    /* The literal is data, never executed: the instruction stream jumps over
     * it with the branch above. */
    memcpy((char *)out + HT_STUB_LITERAL, &p->dispatcher, sizeof(p->dispatcher));
    return 0;
}