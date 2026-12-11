// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tests for the inline-hook engine core: AArch64 PC-relative rewriting and the
 * stub the planner emits. Everything here runs on any host, because it is
 * arithmetic over instruction words, not execution of them.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "a64.h"
#include "hook_plan.h"

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr); \
        exit(1); \
    } \
} while (0)

#define NOP 0xD503201Fu

static void classify_known_forms(void)
{
    CHECK(a64_classify(0x14000000u) == A64_B);
    CHECK(a64_classify(0x94000000u) == A64_BL);
    CHECK(a64_classify(0x54000000u) == A64_BCOND);
    CHECK(a64_classify(0x34000000u) == A64_CBZ);
    CHECK(a64_classify(0x35000000u) == A64_CBNZ);
    CHECK(a64_classify(0x36000000u) == A64_TBZ);
    CHECK(a64_classify(0x37000000u) == A64_TBNZ);
    CHECK(a64_classify(0x90000000u) == A64_ADRP);
    CHECK(a64_classify(0x10000000u) == A64_ADR);
    CHECK(a64_classify(0x58000000u) == A64_LIT_LDR);
    CHECK(a64_classify(0x1C000000u) == A64_LIT_LDR); /* LDRSW literal */
    CHECK(a64_classify(NOP) == A64_OTHER);
    CHECK(a64_classify(0xAA0103E0u) == A64_OTHER); /* mov x0, x1 */
    CHECK(a64_classify(0xA9BF7BFDu) == A64_OTHER); /* stp x29, x30, [sp, #-16]! */
    CHECK(a64_is_brk(0xD4200000u));
    CHECK(a64_is_brk(0xD4200040u));
    CHECK(!a64_is_brk(NOP));
}

static void reloc_preserves_target(void)
{
    const uint64_t src = 0x1000, dst = 0x2000;
    uint32_t insn, out;
    uint64_t want = 0, got = 0;

    /* B */
    CHECK(a64_enc_b(src, src + 0x400, &insn) == 0);
    CHECK(a64_target(insn, src, &want) == 1);
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);

    /* BL */
    CHECK(a64_enc_bl(src, src + 0x800, &insn) == 0);
    CHECK(a64_target(insn, src, &want) == 1);
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);

    /* B.cond */
    CHECK(a64_enc_bcond(1, src, src - 0x100, &insn) == 0); /* b.ne backwards */
    CHECK(a64_target(insn, src, &want) == 1);
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);
    CHECK((out & 0xFu) == 1u);

    /* CBNZ */
    CHECK(a64_enc_cbz(1, 3, src, src + 0x40, &insn) == 0);
    insn |= 0x01000000u; /* flip to CBNZ */
    CHECK(a64_target(insn, src, &want) == 1);
    CHECK((insn & 0x1F) == 3); /* Rt preserved through the rewrite */
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);
    CHECK((out & 0x1F) == 3);

    /* LDR literal */
    CHECK(a64_enc_ldr_literal(2, src, (src + 0x1234) & ~3ULL, &insn) == 0);
    CHECK(a64_target(insn, src, &want) == 1);
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);
    CHECK((out & 0x1F) == 2);

    /* ADR */
    CHECK(a64_enc_adr(0, src, src + 0x300, &insn) == 0);
    CHECK(a64_target(insn, src, &want) == 1);
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);

    /* ADRP */
    CHECK(a64_enc_adrp(1, src, 0x9000, &insn) == 0);
    CHECK(a64_target(insn, src, &want) == 1 && want == 0x9000);
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);

    /* Position independent instructions are copied verbatim. */
    CHECK(a64_reloc(NOP, src, dst, &out) == 0 && out == NOP);
    CHECK(a64_reloc(0xAA0103E0u, src, dst, &out) == 0 && out == 0xAA0103E0u);
}

static void adrp_crosses_page_boundary(void)
{
    /* ADRP at 0x7FFF_F000 pointing at page 0x8000_0000: src page is below the
     * boundary, target page is above it. A naive "relative to src" rewrite
     * loses a page here. */
    const uint64_t src = 0x7FFFF000ULL, dst = 0x100000000ULL;
    uint32_t insn, out;
    uint64_t want = 0, got = 0;

    CHECK(a64_enc_adrp(0, src, 0x80000000ULL, &insn) == 0);
    CHECK(a64_target(insn, src, &want) == 1 && want == 0x80000000ULL);
    CHECK(a64_reloc(insn, src, dst, &out) == 0);
    CHECK(a64_target(out, dst, &got) == 1 && got == want);
}

static void reloc_range_failures(void)
{
    const uint64_t src = 0x100000;
    uint32_t insn, out;

    /* B: 128 MiB is the limit. */
    CHECK(a64_enc_b(src, src + A64_B_RANGE - 4, &insn) == 0);
    CHECK(a64_reloc(insn, src, src + (A64_B_RANGE * 2), &out) != 0);

    /* LDR literal: 1 MiB. */
    CHECK(a64_enc_ldr_literal(0, src, src + 0x40000, &insn) == 0);
    CHECK(a64_reloc(insn, src, src + 0x400000, &out) != 0);

    /* ADRP: 4 GiB. */
    CHECK(a64_enc_adrp(0, src, src, &insn) == 0);
    CHECK(a64_reloc(insn, src, src + (A64_ADRP_RANGE * 4), &out) != 0);

    /* Unaligned branch immediate is an error, not a rounded branch. */
    CHECK(a64_enc_b(src, src + 6, &insn) != 0);
}

static void block_relocation(void)
{
    uint32_t in[4], out[4];
    uint64_t base = 0x8000, dst = 0x9000;
    uint64_t want0 = 0, got0 = 0, want3 = 0, got3 = 0;

    CHECK(a64_enc_adrp(0, base, 0x7000, &in[0]) == 0);
    in[1] = 0x91000000u; /* add x0, x0, #0 - position independent */
    CHECK(a64_enc_ldr_literal(8, base + 8, base + 0x80, &in[2]) == 0);
    CHECK(a64_enc_b(base + 12, base - 0x40, &in[3]) == 0);

    CHECK(a64_reloc_block(in, 4, base, dst, out) == 0);
    CHECK(a64_target(out[0], dst, &got0) == 1);
    CHECK(a64_target(in[0], base, &want0) == 1 && got0 == want0);
    CHECK(out[1] == in[1]);
    CHECK(a64_target(out[2], dst + 8, &got0) == 1);
    CHECK(a64_target(in[2], base + 8, &want0) == 1 && got0 == want0);
    CHECK(a64_target(out[3], dst + 12, &got3) == 1);
    CHECK(a64_target(in[3], base + 12, &want3) == 1 && got3 == want3);

    /* A block that cannot be moved reports the 1-based index. */
    CHECK(a64_enc_ldr_literal(8, base + 8, base + 0x80, &in[2]) == 0);
    CHECK(a64_reloc_block(in, 4, base, base + 0x400000, out) == 3);
}

static void plan_rejects_bad_input(void)
{
    struct ht_hook_plan plan;
    uint32_t ldr;

    CHECK(ht_hook_plan_inline(&plan, 0x1000, 0x2000, NOP, 1, 0x3000) == HT_HOOK_OK);
    CHECK(ht_hook_plan_inline(&plan, 0x1002, 0x2000, NOP, 1, 0x3000) == HT_HOOK_E_ALIGN);
    CHECK(ht_hook_plan_inline(&plan, 0x1000, 0x2004, NOP, 1, 0x3000) == HT_HOOK_E_ALIGN);
    CHECK(ht_hook_plan_inline(&plan, 0x1000, 0x2000, 0xD4200000u, 1, 0x3000) == HT_HOOK_E_BRK);
    CHECK(ht_hook_plan_inline(&plan, 0x1000, 0x2000, NOP, 0, 0x3000) == HT_HOOK_E_ARGS);
    CHECK(ht_hook_plan_inline(&plan, 0x1000, 0x2000, NOP, 1, 0) == HT_HOOK_E_ARGS);
    /* Stub out of the 128 MiB branch range. */
    CHECK(ht_hook_plan_inline(&plan, 0x1000, 0x1000 + (A64_B_RANGE * 2), NOP, 1, 0x3000) ==
          HT_HOOK_E_RANGE);
    /* Instruction under the patch reaches a literal the stub cannot reach. */
    CHECK(a64_enc_ldr_literal(0, 0x1000, 0x1000 + 0x40000, &ldr) == 0);
    CHECK(ht_hook_plan_inline(&plan, 0x1000, 0x1000 + (A64_B_RANGE / 2), ldr, 1, 0x3000) ==
          HT_HOOK_E_RELOC);
    CHECK(strcmp(ht_hook_why_str(HT_HOOK_E_RELOC), "instruction under the patch cannot be "
                                                    "relocated into the stub") == 0);
}

static void stub_layout_is_self_consistent(void)
{
    const uint64_t hook = 0x10000000ULL, stub = 0x10010000ULL, disp = 0x70000000ULL;
    struct ht_hook_plan plan;
    unsigned char buf[HT_STUB_LEN];
    uint32_t w[HT_STUB_LEN / 4];
    uint32_t insn = 0;
    uint64_t literal = 0, tgt = 0;

    CHECK(ht_hook_plan_inline(&plan, hook, stub, NOP, 7, disp) == HT_HOOK_OK);
    CHECK(plan.patch_insn != 0);
    CHECK(a64_target(plan.patch_insn, hook, &tgt) == 1 && tgt == stub);
    CHECK(ht_hook_emit_stub(&plan, buf, sizeof(buf)) == 0);
    memcpy(w, buf, sizeof(buf));

    /* Frame: x29/x30 pre-index by -0x70, arguments at +0x10..+0x40, x8 at
     * +0x50, and the epilogue must use exactly the same offsets. */
    CHECK((w[0] & 0xFFC00000u) == 0xA9800000u); /* STP 64-bit, pre-index */
    CHECK(((w[0] >> 15) & 0x7F) == 0x72u);      /* -112 / 8 = -14, 7-bit */
    CHECK(((w[0] >> 10) & 0x1F) == 30);         /* Rt2 = x30 */
    CHECK((w[0] & 0x1F) == 29);                 /* Rt  = x29 */
    CHECK(((w[0] >> 5) & 0x1F) == 31);          /* Rn  = sp  */
    CHECK(((w[1] >> 15) & 0x7F) == (0x10 >> 3));
    CHECK(((w[2] >> 15) & 0x7F) == (0x20 >> 3));
    CHECK(((w[3] >> 15) & 0x7F) == (0x30 >> 3));
    CHECK(((w[4] >> 15) & 0x7F) == (0x40 >> 3));

    /* str x8, [sp, #0x50] - x8 is the indirect result pointer and is live at
     * entry for functions returning a large struct. */
    CHECK((w[HT_STUB_STR_X8 / 4] & 0xFFC00000u) == 0xF9000000u);
    CHECK(((w[HT_STUB_STR_X8 / 4] >> 10) & 0xFFF) == (0x50 >> 3));
    CHECK((w[HT_STUB_STR_X8 / 4] & 0x1F) == 8);
    CHECK(((w[HT_STUB_STR_X8 / 4] >> 5) & 0x1F) == 31);

    CHECK((w[HT_STUB_LDP_ARGS0 / 4] & 0xFFC00000u) == 0xA9400000u); /* LDP offset */
    CHECK(((w[HT_STUB_LDP_ARGS0 / 4] >> 15) & 0x7F) == (0x10 >> 3));
    CHECK((w[HT_STUB_LDP_FRAME / 4] & 0xFFC00000u) == 0xA8C00000u); /* LDP post-index */
    CHECK(((w[HT_STUB_LDP_FRAME / 4] >> 15) & 0x7F) == (0x70 >> 3));
    CHECK((w[HT_STUB_LDR_X8 / 4] & 0xFFC00000u) == 0xF9400000u);    /* LDR offset */
    CHECK(((w[HT_STUB_LDR_X8 / 4] >> 10) & 0xFFF) == (0x50 >> 3));
    CHECK((w[HT_STUB_LDR_X8 / 4] & 0x1F) == 8);

    /* movz x0, #probe_id */
    CHECK((w[HT_STUB_MOV_ID / 4] & 0xFFE0001Fu) == 0xD2800000u);
    CHECK(((w[HT_STUB_MOV_ID / 4] >> 5) & 0xFFFF) == 7);
    CHECK((w[HT_STUB_MOV_ID / 4] & 0x1F) == 0);

    /* add x1, sp, #0 */
    CHECK(w[HT_STUB_FRAME / 4] == 0x910003E1u);

    /* ldr x2, <literal> resolves to the dispatcher slot and the slot holds the
     * dispatcher address. */
    insn = w[HT_STUB_LDR_FN / 4];
    CHECK((insn & 0x1F) == 2);
    CHECK(a64_target(insn, stub + HT_STUB_LDR_FN, &tgt) == 1);
    CHECK(tgt == stub + HT_STUB_LITERAL);
    memcpy(&literal, buf + HT_STUB_LITERAL, sizeof(literal));
    CHECK(literal == disp);

    /* blr x2 */
    CHECK((w[HT_STUB_BLR / 4] & 0xFFFFFC1Fu) == 0xD63F0000u);
    CHECK(((w[HT_STUB_BLR / 4] >> 5) & 0x1F) == 2);

    /* The skip path: ldr x9, [sp, #0x58]; cbnz x9 -> ret. Verified because a "ret"
     * hook that forgets to return only rewrites an argument and the body
     * overwrites it again. */
    CHECK((w[HT_STUB_LDR_SKIP / 4] & 0xFFC00000u) == 0xF9400000u);
    CHECK(((w[HT_STUB_LDR_SKIP / 4] >> 10) & 0xFFF) == (0x58 >> 3));
    CHECK((w[HT_STUB_LDR_SKIP / 4] & 0x1F) == 9);
    CHECK((w[HT_STUB_CBNZ_SKIP / 4] & 0x7E000000u) == 0x34000000u); /* CBZ family */
    CHECK((w[HT_STUB_CBNZ_SKIP / 4] & 0x01000000u) != 0);            /* op = CBNZ */
    CHECK((w[HT_STUB_CBNZ_SKIP / 4] & 0x1F) == 9);
    CHECK(a64_target(w[HT_STUB_CBNZ_SKIP / 4], stub + HT_STUB_CBNZ_SKIP, &tgt) == 1);
    CHECK(tgt == stub + HT_STUB_RET);
    CHECK(w[HT_STUB_RET / 4] == 0xD65F03C0u); /* ret */

    /* The relocated instruction is a verbatim NOP here, and the tail branch
     * lands on hook+4 so the patched instruction is never executed twice. */
    CHECK(w[HT_STUB_ORIG / 4] == NOP);
    CHECK(a64_target(w[HT_STUB_BACK / 4], stub + HT_STUB_BACK, &tgt) == 1);
    CHECK(tgt == hook + 4);

    /* Nothing between the branch and the literal may be left uninitialised:
     * the CPU can reach the ret slot, and the literal must not be executable. */
    CHECK(HT_STUB_NOP + 4 == HT_STUB_LITERAL);
}

static void stub_relocates_pc_relative_patch_insn(void)
{
    const uint64_t hook = 0x20000000ULL, stub = 0x20008000ULL;
    struct ht_hook_plan plan;
    unsigned char buf[HT_STUB_LEN];
    uint32_t ldr, moved;
    uint64_t orig_target = 0, moved_target = 0;

    /* The instruction under the patch loads a literal 0x200 past itself. */
    CHECK(a64_enc_ldr_literal(3, hook, hook + 0x200, &ldr) == 0);
    CHECK(a64_target(ldr, hook, &orig_target) == 1);
    CHECK(ht_hook_plan_inline(&plan, hook, stub, ldr, 2, 0x1000) == HT_HOOK_OK);
    CHECK(ht_hook_emit_stub(&plan, buf, sizeof(buf)) == 0);
    memcpy(&moved, buf + HT_STUB_ORIG, sizeof(moved));
    CHECK(a64_target(moved, stub + HT_STUB_ORIG, &moved_target) == 1);
    CHECK(moved_target == orig_target);
    CHECK((moved & 0x1F) == 3); /* Rt still 3 */
}

static void frame_offsets_match_struct(void)
{
    /* The dispatcher receives &frame in x1; the stub writes x0..x7 at
     * 0x10..0x48, x29/x30 at 0x00 and x8 at 0x50. Keep the C view and the stub
     * in sync. */
    CHECK(offsetof(struct ht_hook_frame, x29) == 0x00);
    CHECK(offsetof(struct ht_hook_frame, x30) == 0x08);
    CHECK(offsetof(struct ht_hook_frame, x0) == 0x10);
    CHECK(offsetof(struct ht_hook_frame, x7) == 0x48);
    CHECK(offsetof(struct ht_hook_frame, x8) == 0x50);
    CHECK(offsetof(struct ht_hook_frame, skip) == 0x58);
    CHECK(sizeof(struct ht_hook_frame) == 0x60);
}

int main(void)
{
    classify_known_forms();
    reloc_preserves_target();
    adrp_crosses_page_boundary();
    reloc_range_failures();
    block_relocation();
    plan_rejects_bad_input();
    stub_layout_is_self_consistent();
    stub_relocates_pc_relative_patch_insn();
    frame_offsets_match_struct();
    printf("rt_test: all checks passed (a64 relocator + hook planner)\n");
    return 0;
}