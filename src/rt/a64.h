// SPDX-License-Identifier: GPL-2.0-only
#ifndef HT_A64_H
#define HT_A64_H

/*
 * The one thing a native inline-hook engine cannot fake: moving instructions.
 *
 * On AArch64 four instruction classes compute their operand from the program
 * counter, so copying them elsewhere silently changes what they do:
 *
 *   ADR / ADRP           address of a nearby symbol or page
 *   LDR / LDRSW / PRFM literal   load a literal from a pool after the function
 *   B / BL               direct branch
 *   B.cond / CBZ / CBNZ / TBZ / TBNZ   conditional branch
 *
 * Everything else is position independent and copied verbatim. The ranges are
 * the reason a trampoline has to be allocated near the target instead of
 * anywhere: B/BL reach +-128 MiB, ADR/literal/cond reach +-1 MiB, TBZ +-32 KiB,
 * ADRP +-4 GiB.
 *
 * This is a decoder, an encoder and a rewriter, not a disassembler: it only
 * touches the fields it must, so any instruction it does not recognise passes
 * through unchanged and any instruction it cannot relocate is reported as an
 * error instead of being copied into a different meaning.
 */

#include <stddef.h>
#include <stdint.h>

enum a64_kind {
    A64_OTHER = 0,
    A64_ADR,
    A64_ADRP,
    A64_LIT_LDR, /* LDR/LDRSW/PRFM literal, integer or FP */
    A64_B,
    A64_BL,
    A64_BCOND,
    A64_CBZ,
    A64_CBNZ,
    A64_TBZ,
    A64_TBNZ
};

/* Range constants, in bytes. */
#define A64_B_RANGE (128ULL << 20)
#define A64_ADR_RANGE (1ULL << 20)
#define A64_TBZ_RANGE (32ULL << 10)
#define A64_ADRP_RANGE (4ULL << 30)

#define A64_BRK_BASE 0xd4200000u

enum a64_kind a64_classify(uint32_t insn);
int a64_is_brk(uint32_t insn);

/* Absolute target of a PC-relative instruction. 0 = not PC-relative. */
int a64_target(uint32_t insn, uint64_t pc, uint64_t *target);

/* Same instruction, same meaning, when placed at dst_pc. */
int a64_reloc(uint32_t insn, uint64_t src_pc, uint64_t dst_pc, uint32_t *out);

/* 0 ok; otherwise 1-based index of the instruction that could not be moved. */
int a64_reloc_block(const uint32_t *src, size_t n, uint64_t src_pc, uint64_t dst_pc,
                    uint32_t *out);

/* Encoders (used by the hook planner and by the tests). Return 0 or -ERANGE. */
int a64_enc_b(uint64_t from, uint64_t to, uint32_t *out);
int a64_enc_bl(uint64_t from, uint64_t to, uint32_t *out);
int a64_enc_bcond(unsigned cond, uint64_t from, uint64_t to, uint32_t *out);
int a64_enc_cbz(int is64, unsigned rt, uint64_t from, uint64_t to, uint32_t *out);
int a64_enc_adrp(unsigned rd, uint64_t pc, uint64_t target, uint32_t *out);
int a64_enc_adr(unsigned rd, uint64_t pc, uint64_t target, uint32_t *out);
int a64_enc_ldr_literal(unsigned rt, uint64_t pc, uint64_t target, uint32_t *out);

#endif