// SPDX-License-Identifier: GPL-2.0-only
/*
 * AArch64 PC-relative instruction rewriting for the inline-hook engine.
 *
 * Every rewrite keeps the instruction word and only replaces the immediate
 * field, so a form this file does not know about (register forms, hints,
 * SVE, whatever) is either position independent (copied as-is) or explicitly
 * reported as immovable. There is no guessing and no "close enough" encoding:
 * an out-of-range branch is an error, because a wrong branch is a crash in
 * somebody else's process.
 */
#include <errno.h>

#include "a64.h"

static int64_t a64_sext(uint64_t value, unsigned bits)
{
    uint64_t sign = 1ULL << (bits - 1);

    value &= (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1);
    return (int64_t)((value ^ sign) - sign);
}

enum a64_kind a64_classify(uint32_t insn)
{
    if ((insn & 0x9F000000u) == 0x90000000u)
        return A64_ADRP;
    if ((insn & 0x9F000000u) == 0x10000000u)
        return A64_ADR;
    if ((insn & 0x3B000000u) == 0x18000000u)
        return A64_LIT_LDR;
    if ((insn & 0xFC000000u) == 0x14000000u)
        return A64_B;
    if ((insn & 0xFC000000u) == 0x94000000u)
        return A64_BL;
    if ((insn & 0xFF000010u) == 0x54000000u)
        return A64_BCOND;
    if ((insn & 0x7E000000u) == 0x34000000u)
        return (insn & 0x01000000u) ? A64_CBNZ : A64_CBZ;
    if ((insn & 0x7E000000u) == 0x36000000u)
        return (insn & 0x01000000u) ? A64_TBNZ : A64_TBZ;
    return A64_OTHER;
}

int a64_is_brk(uint32_t insn)
{
    return (insn & 0xFFE0001Fu) == A64_BRK_BASE;
}

int a64_target(uint32_t insn, uint64_t pc, uint64_t *target)
{
    int64_t imm;

    if (!target)
        return -EINVAL;
    switch (a64_classify(insn)) {
    case A64_ADRP:
        imm = (((int64_t)((insn >> 5) & 0x7FFFFu)) << 2) | ((insn >> 29) & 3u);
        imm = a64_sext((uint64_t)imm, 21);
        *target = (pc & ~0xFFFULL) + (uint64_t)(imm * 4096);
        return 1;
    case A64_ADR:
        imm = (((int64_t)((insn >> 5) & 0x7FFFFu)) << 2) | ((insn >> 29) & 3u);
        imm = a64_sext((uint64_t)imm, 21);
        *target = pc + (uint64_t)imm;
        return 1;
    case A64_LIT_LDR:
    case A64_BCOND:
    case A64_CBZ:
    case A64_CBNZ:
        imm = a64_sext((insn >> 5) & 0x7FFFFu, 19);
        *target = pc + (uint64_t)(imm * 4);
        return 1;
    case A64_B:
    case A64_BL:
        imm = a64_sext(insn & 0x03FFFFFFu, 26);
        *target = pc + (uint64_t)(imm * 4);
        return 1;
    case A64_TBZ:
    case A64_TBNZ:
        imm = a64_sext((insn >> 5) & 0x3FFFu, 14);
        *target = pc + (uint64_t)(imm * 4);
        return 1;
    case A64_OTHER:
    default:
        return 0;
    }
}

/* --- immediate field writers, all in place on a copy of the instruction --- */

static int set_imm19(uint32_t *insn, uint64_t from, uint64_t to)
{
    int64_t delta = (int64_t)(to - from);
    int64_t imm;

    if (delta & 3)
        return -EINVAL;
    imm = delta / 4;
    if (imm < -(1LL << 18) || imm >= (1LL << 18))
        return -ERANGE;
    *insn = (*insn & ~0x00FFFFE0u) | (((uint32_t)imm & 0x7FFFFu) << 5);
    return 0;
}

static int set_imm26(uint32_t *insn, uint64_t from, uint64_t to)
{
    int64_t delta = (int64_t)(to - from);
    int64_t imm;

    if (delta & 3)
        return -EINVAL;
    imm = delta / 4;
    if (imm < -(1LL << 25) || imm >= (1LL << 25))
        return -ERANGE;
    *insn = (*insn & ~0x03FFFFFFu) | ((uint32_t)imm & 0x03FFFFFFu);
    return 0;
}

static int set_imm14(uint32_t *insn, uint64_t from, uint64_t to)
{
    int64_t delta = (int64_t)(to - from);
    int64_t imm;

    if (delta & 3)
        return -EINVAL;
    imm = delta / 4;
    if (imm < -(1LL << 13) || imm >= (1LL << 13))
        return -ERANGE;
    *insn = (*insn & ~0x0007FFE0u) | (((uint32_t)imm & 0x3FFFu) << 5);
    return 0;
}

static int set_imm21(uint32_t *insn, uint64_t from, uint64_t to, int in_pages)
{
    int64_t imm;

    if (in_pages) {
        int64_t from_page = (int64_t)(from & ~0xFFFULL);
        int64_t to_page = (int64_t)(to & ~0xFFFULL);

        imm = (to_page - from_page) / 4096;
    } else {
        imm = (int64_t)(to - from);
    }
    if (imm < -(1LL << 20) || imm >= (1LL << 20))
        return -ERANGE;
    *insn = (*insn & ~(0x60000000u | 0x00FFFFE0u)) |
            (((uint32_t)imm & 3u) << 29) |
            (((((uint32_t)imm) >> 2) & 0x7FFFFu) << 5);
    return 0;
}

int a64_reloc(uint32_t insn, uint64_t src_pc, uint64_t dst_pc, uint32_t *out)
{
    uint64_t target = 0;
    uint32_t v = insn;
    int rc;

    if (!out)
        return -EINVAL;
    if (!a64_target(insn, src_pc, &target)) {
        *out = insn; /* position independent */
        return 0;
    }
    switch (a64_classify(insn)) {
    case A64_ADRP:
        rc = set_imm21(&v, dst_pc, target, 1);
        break;
    case A64_ADR:
        rc = set_imm21(&v, dst_pc, target, 0);
        break;
    case A64_B:
    case A64_BL:
        rc = set_imm26(&v, dst_pc, target);
        break;
    case A64_TBZ:
    case A64_TBNZ:
        rc = set_imm14(&v, dst_pc, target);
        break;
    case A64_LIT_LDR:
    case A64_BCOND:
    case A64_CBZ:
    case A64_CBNZ:
        rc = set_imm19(&v, dst_pc, target);
        break;
    default:
        rc = 0;
        break;
    }
    if (rc)
        return rc;
    *out = v;
    return 0;
}

int a64_reloc_block(const uint32_t *src, size_t n, uint64_t src_pc, uint64_t dst_pc,
                    uint32_t *out)
{
    size_t i;

    if ((!src && n) || (!out && n))
        return -EINVAL;
    for (i = 0; i < n; ++i) {
        /* Each instruction moves with the block: same relative order, same
         * spacing, only the base address changes. */
        int rc = a64_reloc(src[i], src_pc + i * 4, dst_pc + i * 4, &out[i]);

        if (rc)
            return (int)i + 1;
    }
    return 0;
}

/* --- standalone encoders --- */

int a64_enc_b(uint64_t from, uint64_t to, uint32_t *out)
{
    uint32_t v = 0x14000000u;

    if (!out)
        return -EINVAL;
    if (set_imm26(&v, from, to))
        return -ERANGE;
    *out = v;
    return 0;
}

int a64_enc_bl(uint64_t from, uint64_t to, uint32_t *out)
{
    uint32_t v = 0x94000000u;

    if (!out)
        return -EINVAL;
    if (set_imm26(&v, from, to))
        return -ERANGE;
    *out = v;
    return 0;
}

int a64_enc_bcond(unsigned cond, uint64_t from, uint64_t to, uint32_t *out)
{
    uint32_t v = 0x54000000u | (cond & 0xFu);

    if (!out || (cond & ~0xFu))
        return -EINVAL;
    if (set_imm19(&v, from, to))
        return -ERANGE;
    *out = v;
    return 0;
}

int a64_enc_cbz(int is64, unsigned rt, uint64_t from, uint64_t to, uint32_t *out)
{
    uint32_t v = (is64 ? 0xB4000000u : 0x34000000u) | (rt & 0x1Fu);

    if (!out || (rt & ~0x1Fu))
        return -EINVAL;
    if (set_imm19(&v, from, to))
        return -ERANGE;
    *out = v;
    return 0;
}

int a64_enc_adrp(unsigned rd, uint64_t pc, uint64_t target, uint32_t *out)
{
    uint32_t v = 0x90000000u | (rd & 0x1Fu);

    if (!out || (rd & ~0x1Fu) || (target & 0xFFF))
        return -EINVAL;
    if (set_imm21(&v, pc, target, 1))
        return -ERANGE;
    *out = v;
    return 0;
}

int a64_enc_adr(unsigned rd, uint64_t pc, uint64_t target, uint32_t *out)
{
    uint32_t v = 0x10000000u | (rd & 0x1Fu);

    if (!out || (rd & ~0x1Fu))
        return -EINVAL;
    if (set_imm21(&v, pc, target, 0))
        return -ERANGE;
    *out = v;
    return 0;
}

int a64_enc_ldr_literal(unsigned rt, uint64_t pc, uint64_t target, uint32_t *out)
{
    uint32_t v = 0x58000000u | (rt & 0x1Fu); /* LDR Xt, label */

    if (!out || (rt & ~0x1Fu))
        return -EINVAL;
    if (set_imm19(&v, pc, target))
        return -ERANGE;
    *out = v;
    return 0;
}