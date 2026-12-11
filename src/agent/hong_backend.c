// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "hong_backend.h"
#include "hongtrace.h"

static int proc_mem_open(ht_u32 pid, int flags)
{
    char path[64];

    snprintf(path, sizeof(path), "/proc/%u/mem", pid);
    return open(path, O_CLOEXEC | flags);
}

/* pread/pwrite can come back short at a page boundary; keep going. */
static ssize_t proc_xfer(ht_u32 pid, ht_u64 addr, void *buf, size_t len, int write)
{
    size_t done = 0;
    int fd = proc_mem_open(pid, write ? O_RDWR : O_RDONLY);

    if (fd < 0)
        return -1;
    while (done < len) {
        ssize_t n;

        if (write)
            n = pwrite(fd, (const char *)buf + done, len - done, (off_t)(addr + done));
        else
            n = pread(fd, (char *)buf + done, len - done, (off_t)(addr + done));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (done) /* report the partial transfer, like access_process_vm */
                break;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        done += (size_t)n;
    }
    close(fd);
    return (ssize_t)done;
}

int hk_backend_open(struct hk_backend *b)
{
    b->drv = ht_open(NULL, O_RDWR, 1);
    if (b->drv >= 0) {
        b->name = "driver";
        /* The kernel's soft breakpoint is BRK #id, an AArch64 encoding. */
#if defined(__aarch64__)
        b->bp_via_driver = 1;
#else
        b->bp_via_driver = 0;
#endif
        return 0;
    }
    b->drv = -1;
    b->bp_via_driver = 0;
    b->name = "proc-mem";
    return 0;
}

void hk_backend_close(struct hk_backend *b)
{
    if (b->drv >= 0)
        close(b->drv);
    b->drv = -1;
}

ssize_t hk_mem_read(struct hk_backend *b, ht_u32 pid, ht_u64 addr, void *dst, size_t len)
{
    if (b->drv >= 0)
        return ht_read_mem(b->drv, pid, addr, dst, (ht_u32)len, 1);
    return proc_xfer(pid, addr, dst, len, 0);
}

ssize_t hk_mem_write(struct hk_backend *b, ht_u32 pid, ht_u64 addr, const void *src,
                     size_t len)
{
    if (b->drv >= 0)
        /* the agent runs as root and its write is always explicit: allow code */
        return ht_write_mem_flags(b->drv, pid, addr, src, (ht_u32)len,
                                  HT_MEM_F_FORCE | HT_MEM_F_ALLOW_CODE | HT_MEM_F_NO_JOURNAL);
    return proc_xfer(pid, addr, (void *)src, len, 1);
}

int hk_bp_arm(struct hk_backend *b, ht_u32 pid, ht_u64 addr, ht_u32 probe_id, ht_u32 *orig)
{
    if (b->bp_via_driver) {
        struct ht_bp_request req = { .pid = pid, .probe_id = probe_id, .addr = addr,
                                     .flags = HT_BP_F_ARM };
        if (ht_bp_attach(b->drv, &req) < 0)
            return -1;
        if (orig)
            *orig = req.orig_insn;
        return (int)req.probe_id;
    } else {
        ht_u32 insn = hk_bp_insn(probe_id);

        if (hk_mem_read(b, pid, addr, orig, sizeof(*orig)) != (ssize_t)sizeof(*orig)) {
            errno = EFAULT;
            return -1;
        }
        /* Only hk_bp_len() bytes: writing all four would clobber the trailing
         * bytes of the following instructions on x86. */
        if (hk_bp_poke(b, pid, addr, insn, hk_bp_len()) < 0) {
            errno = EFAULT;
            return -1;
        }
        return (int)probe_id;
    }
}

int hk_bp_restore(struct hk_backend *b, ht_u32 pid, ht_u64 addr, ht_u32 orig, ht_u32 probe_id)
{
    if (b->bp_via_driver) {
        struct ht_bp_request req = { .pid = pid, .probe_id = probe_id };

        return ht_bp_detach(b->drv, &req);
    } else {
        ht_u32 cur = 0;

        if (hk_mem_read(b, pid, addr, &cur, sizeof(cur)) == (ssize_t)sizeof(cur) &&
            hk_bp_insn_match(cur, probe_id))
            return hk_bp_poke(b, pid, addr, orig, sizeof(orig));
        return 0; /* somebody else owns these bytes now; leave them alone */
    }
}

int hk_emit_hit(struct hk_backend *b, ht_u32 tag, ht_u32 pid, ht_u32 tid, ht_u32 probe_id,
                const struct ht_regs *regs, ht_u64 value)
{
    if (b->drv < 0)
        return 0;
    return ht_emit_probe_hit(b->drv, tag, pid, tid, probe_id, regs, value);
}

int hk_bp_poke(struct hk_backend *b, ht_u32 pid, ht_u64 addr, ht_u32 insn, size_t len)
{
    return hk_mem_write(b, pid, addr, &insn, len) == (ssize_t)len ? 0 : -1;
}

ht_u32 hk_bp_insn(ht_u32 probe_id)
{
#if defined(__aarch64__)
    return HT_BRK_INSN(probe_id);
#else
    (void)probe_id;
    return 0xccu; /* INT3 carries no id; the address identifies the probe */
#endif
}

size_t hk_bp_len(void)
{
#if defined(__aarch64__)
    return 4u;
#else
    return 1u;
#endif
}

int hk_bp_insn_match(ht_u32 insn, ht_u32 probe_id)
{
#if defined(__aarch64__)
    return HT_BRK_IS(insn) && HT_BRK_IMM(insn) == probe_id;
#else
    (void)probe_id;
    return (insn & 0xffu) == 0xccu;
#endif
}