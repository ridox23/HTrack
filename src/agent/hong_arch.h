// SPDX-License-Identifier: GPL-2.0-only
#ifndef HONG_ARCH_H
#define HONG_ARCH_H

/*
 * The tracer reads registers through PTRACE_GETREGSET(NT_PRSTATUS), whose
 * payload is an array of machine words in an arch-fixed order. Decoding it
 * here instead of through <sys/user.h> keeps the agent free of libc-specific
 * struct definitions on both bionic and glibc.
 *
 * aarch64 is the product target. x86_64 exists so the whole tracer, the BP
 * dance and the SDK consumer can be exercised on a normal Linux box without a
 * phone; the only difference that leaks out is the breakpoint instruction
 * (BRK #imm16 vs INT3) and how "return now" is expressed.
 */
#include <string.h>

#include "hong_backend.h"
#include "hongtrace_uapi.h"

static inline ht_u64 hk_raw_get(const unsigned char *raw, size_t index)
{
    ht_u64 v = 0;

    memcpy(&v, raw + index * sizeof(ht_u64), sizeof(v));
    return v;
}

static inline void hk_raw_put(unsigned char *raw, size_t index, ht_u64 value)
{
    memcpy(raw + index * sizeof(ht_u64), &value, sizeof(value));
}

#if defined(__aarch64__)

#define HK_ARCH_NAME "aarch64"
#define HK_PRSTATUS_SIZE (34u * 8u)
/* BRK reports pc at the breakpoint itself. */
#define HK_TRAP_ADVANCES_PC 0
/* user_fpsimd_state: 32 x 16-byte V regs, then fpsr, fpcr. */
#define HK_FPREGSET_SIZE (34u * 16u)
#define HK_PC_INDEX 32u
#define HK_SP_INDEX 31u
#define HK_LR_INDEX 30u
#define HK_RET_INDEX 0u

/* The BRK exception reports pc at the breakpoint itself. */
static inline ht_u64 hk_arch_hit_addr(ht_u64 pc)
{
    return pc;
}

static inline int hk_arch_capture(const unsigned char *raw, struct ht_regs *out)
{
    memset(out, 0, sizeof(*out));
    for (unsigned i = 0; i < HT_REG_COUNT; ++i)
        out->x[i] = hk_raw_get(raw, i);
    out->pc = hk_raw_get(raw, HK_PC_INDEX);
    out->sp = hk_raw_get(raw, HK_SP_INDEX);
    out->lr = hk_raw_get(raw, HK_LR_INDEX);
    out->nregs = HT_REG_COUNT;
    return 0;
}

static inline void hk_arch_set_pc(unsigned char *raw, ht_u64 pc)
{
    hk_raw_put(raw, HK_PC_INDEX, pc);
}

static inline void hk_arch_set_retval(unsigned char *raw, ht_u64 value)
{
    hk_raw_put(raw, HK_RET_INDEX, value);
}

/* x0 = value; pc = lr: the original prologue never executes. */
static inline int hk_arch_skip(struct hk_backend *b, ht_u32 pid, unsigned char *raw,
                               ht_u64 value)
{
    (void)b;
    (void)pid;
    hk_arch_set_retval(raw, value);
    hk_arch_set_pc(raw, hk_raw_get(raw, HK_LR_INDEX));
    return 0;
}

/*
 * v0..v7 arrive as caller-saved FP arguments in AAPCS64. Only the low 64 bits
 * of each 128-bit register are kept: for float members that is (s[n], s[n+1]),
 * i.e. two consecutive floats, which is what a coordinate pair looks like.
 */
static inline int hk_arch_capture_fp(const unsigned char *fp_raw, struct ht_regs *out)
{
    unsigned i;

    if (!fp_raw)
        return -1;
    for (i = 0; i < HT_REG_COUNT; ++i)
        memcpy(&out->x[i], fp_raw + (size_t)i * 16u, sizeof(ht_u64));
    out->nregs = HT_REG_COUNT;
    out->reg_set = HT_REGSET_FP0;
    return 0;
}

#elif defined(__x86_64__)

#define HK_ARCH_NAME "x86_64"
#define HK_PRSTATUS_SIZE (27u * 8u)
#define HK_FPREGSET_SIZE 512u
/* INT3 leaves pc one byte past the trap. */
#define HK_TRAP_ADVANCES_PC 1
#define HK_X86_RIP 16u
#define HK_X86_RSP 19u
#define HK_X86_RAX 10u
#define HK_X86_RDI 14u
#define HK_X86_RSI 13u
#define HK_X86_RDX 12u
#define HK_X86_R10 7u
#define HK_X86_R8 9u
#define HK_X86_R9 8u
#define HK_X86_RCX 11u
#define HK_X86_R11 6u

/* INT3 advances rip past the trap byte. */
static inline ht_u64 hk_arch_hit_addr(ht_u64 pc)
{
    return pc - 1u;
}

static inline int hk_arch_capture(const unsigned char *raw, struct ht_regs *out)
{
    memset(out, 0, sizeof(*out));
    out->x[0] = hk_raw_get(raw, HK_X86_RDI);
    out->x[1] = hk_raw_get(raw, HK_X86_RSI);
    out->x[2] = hk_raw_get(raw, HK_X86_RDX);
    out->x[3] = hk_raw_get(raw, HK_X86_R10);
    out->x[4] = hk_raw_get(raw, HK_X86_R8);
    out->x[5] = hk_raw_get(raw, HK_X86_R9);
    out->x[6] = hk_raw_get(raw, HK_X86_RCX);
    out->x[7] = hk_raw_get(raw, HK_X86_R11);
    out->pc = hk_raw_get(raw, HK_X86_RIP);
    out->sp = hk_raw_get(raw, HK_X86_RSP);
    out->lr = 0;
    out->nregs = HT_REG_COUNT;
    return 0;
}

static inline void hk_arch_set_pc(unsigned char *raw, ht_u64 pc)
{
    hk_raw_put(raw, HK_X86_RIP, pc);
}

static inline void hk_arch_set_retval(unsigned char *raw, ht_u64 value)
{
    hk_raw_put(raw, HK_X86_RAX, value);
}

/* Pop the return address off the stack and hand it to rip. */
static inline int hk_arch_skip(struct hk_backend *b, ht_u32 pid, unsigned char *raw,
                               ht_u64 value)
{
    ht_u64 rsp = hk_raw_get(raw, HK_X86_RSP);
    ht_u64 retaddr = 0;

    if (hk_mem_read(b, pid, rsp, &retaddr, sizeof(retaddr)) != (ssize_t)sizeof(retaddr))
        return -1;
    hk_arch_set_pc(raw, retaddr);
    hk_raw_put(raw, HK_X86_RSP, rsp + sizeof(ht_u64));
    hk_arch_set_retval(raw, value);
    return 0;
}

/* FXSAVE lays XMM0..15 out at offset 160, 16 bytes each. */
static inline int hk_arch_capture_fp(const unsigned char *fp_raw, struct ht_regs *out)
{
    unsigned i;

    if (!fp_raw)
        return -1;
    for (i = 0; i < HT_REG_COUNT; ++i)
        memcpy(&out->x[i], fp_raw + 160u + (size_t)i * 16u, sizeof(ht_u64));
    out->nregs = HT_REG_COUNT;
    out->reg_set = HT_REGSET_FP0;
    return 0;
}

#else
#error "hong tracer supports aarch64 (product) and x86_64 (test host)"
#endif

#endif