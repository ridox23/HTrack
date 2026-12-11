/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef HONGTRACE_H
#define HONGTRACE_H

/*
 * HongTrace SDK (layer 3): the only header a third-party tool needs.
 * Linux/Android userspace. Use -D_POSIX_C_SOURCE=200809L in strict C mode.
 *
 * Every call is a thin, checked wrapper over one ioctl or read/write on
 * /dev/hongtrace; there is no state in the SDK and no allocation.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "hongtrace_uapi.h"

static inline int ht_get_info(int fd, struct ht_info *out)
{
    if (!out) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_GET_INFO, out);
}

static inline int ht_get_stats(int fd, struct ht_stats *out)
{
    if (!out) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_GET_STATS, out);
}

/* Check HT_FEATURE_SNAPSHOT; ABI 1.0 returns ENOTTY. */
static inline int ht_get_snapshot(int fd, struct ht_snapshot *out)
{
    if (!out) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_GET_SNAPSHOT, out);
}

/* The filter belongs to this open session; a new open starts unfiltered. */
static inline int ht_set_tag_filter(int reader_fd, ht_u32 mask, ht_u32 value)
{
    struct ht_marker_filter req = { mask, value };

    if (value & ~mask) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(reader_fd, HT_IOC_SET_TAG_FILTER, &req);
}

/* Open a new session and verify the ABI. dup() shares the original session. */
static inline int ht_open(const char *path, int access_mode, int nonblocking)
{
    struct ht_info info;
    int fd, saved;

    if (access_mode != O_RDONLY && access_mode != O_WRONLY && access_mode != O_RDWR) {
        errno = EINVAL;
        return -1;
    }
    fd = open(path ? path : HT_DEVICE_PATH, O_CLOEXEC | O_NOCTTY | access_mode |
              (nonblocking ? O_NONBLOCK : 0));
    if (fd < 0)
        return -1;
    if (ht_get_info(fd, &info) == 0) {
        if (info.abi_major == HT_ABI_MAJOR && info.event_size == sizeof(struct ht_event) &&
            info.marker_size == sizeof(struct ht_marker) && info.max_batch >= HT_BATCH_MAX)
            return fd;
        errno = EPROTO;
    }
    saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

/* Results count records, not bytes. Success does not imply no ring overflow. */
static inline ssize_t ht_publish(int fd, const struct ht_marker *src, size_t n)
{
    ssize_t bytes;

    if (n > HT_BATCH_MAX || (n && !src)) {
        errno = EINVAL;
        return -1;
    }
    if (!n)
        return 0;
    bytes = write(fd, src, n * sizeof(*src));
    if (bytes < 0)
        return -1;
    if (bytes % (ssize_t)sizeof(*src)) {
        errno = EPROTO;
        return -1;
    }
    return bytes / (ssize_t)sizeof(*src);
}

static inline ssize_t ht_read_events(int fd, struct ht_event *dst, size_t limit)
{
    ssize_t bytes;

    if (limit > HT_BATCH_MAX || (limit && !dst)) {
        errno = EINVAL;
        return -1;
    }
    if (!limit)
        return 0;
    bytes = read(fd, dst, limit * sizeof(*dst));
    if (bytes < 0)
        return -1;
    if (bytes % (ssize_t)sizeof(*dst)) {
        errno = EPROTO;
        return -1;
    }
    return bytes / (ssize_t)sizeof(*dst);
}

/* 1 readable, 0 timeout, -1 error (including EINTR). */
static inline int ht_wait(int fd, int timeout_ms)
{
    struct pollfd pfd = { fd, POLLIN, 0 };
    int rc;

    if (fd < 0 || timeout_ms < -1) {
        errno = EINVAL;
        return -1;
    }
    rc = poll(&pfd, 1, timeout_ms);
    if (rc <= 0)
        return rc;
    if (pfd.revents & POLLIN)
        return 1;
    errno = (pfd.revents & POLLNVAL) ? EBADF : EIO;
    return -1;
}

static inline int ht_set_heartbeat(int reader_fd, ht_u32 period_ms)
{
    struct ht_heartbeat req = { period_ms, 0 };

    if (period_ms && (period_ms < HT_HEARTBEAT_MIN_MS || period_ms > HT_HEARTBEAT_MAX_MS)) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(reader_fd, HT_IOC_SET_HEARTBEAT, &req);
}

/* ------------------------------------------------ capability: process memory */

/*
 * Copy out of (ht_read_mem) or into (ht_write_mem) another process.
 * Returns the number of bytes transferred, or -1 with errno set. A short count
 * means the copy stopped at an unmapped hole or a page the kernel refused.
 * HT_MEM_F_FORCE is what makes read-only executable pages writable (COW).
 */
static inline ssize_t ht_read_mem(int fd, ht_u32 pid, ht_u64 remote_addr, void *dst,
                                  ht_u32 len, int force)
{
    struct ht_mem_request req = {
        .pid = pid, .len = len, .remote_addr = remote_addr,
        .user_buf = (ht_u64)(uintptr_t)dst,
        .flags = HT_MEM_F_READ | (force ? HT_MEM_F_FORCE : 0),
    };

    if ((!dst && len) || !len || len > HT_MEM_XFER_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (ioctl(fd, HT_IOC_READ_MEM, &req) < 0)
        return -1;
    return (ssize_t)req.granted;
}

static inline ssize_t ht_write_mem(int fd, ht_u32 pid, ht_u64 remote_addr, const void *src,
                                   ht_u32 len, int force)
{
    struct ht_mem_request req = {
        .pid = pid, .len = len, .remote_addr = remote_addr,
        .user_buf = (ht_u64)(uintptr_t)src,
        .flags = HT_MEM_F_WRITE | (force ? HT_MEM_F_FORCE : 0),
    };

    if ((!src && len) || !len || len > HT_MEM_XFER_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (ioctl(fd, HT_IOC_WRITE_MEM, &req) < 0)
        return -1;
    return (ssize_t)req.granted;
}

/* Same as ht_write_mem but with explicit flags (ALLOW_CODE / NO_JOURNAL). */
static inline ssize_t ht_write_mem_flags(int fd, ht_u32 pid, ht_u64 remote_addr,
                                         const void *src, ht_u32 len, ht_u32 flags)
{
    struct ht_mem_request req = {
        .pid = pid, .len = len, .remote_addr = remote_addr,
        .user_buf = (ht_u64)(uintptr_t)src,
        .flags = flags | HT_MEM_F_WRITE,
    };

    if ((!src && len) || !len || len > HT_MEM_XFER_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (ioctl(fd, HT_IOC_WRITE_MEM, &req) < 0)
        return -1;
    return (ssize_t)req.granted;
}

/* Undo this session's journaled writes; pid 0 restores everything it recorded. */
static inline int ht_write_revert(int fd, ht_u32 pid, ht_u32 *count, ht_u32 *failed)
{
    struct ht_revert_request req = { .pid = pid };

    if (ioctl(fd, HT_IOC_WRITE_REVERT, &req) < 0)
        return -1;
    if (count)
        *count = req.count;
    if (failed)
        *failed = req.failed;
    return 0;
}

/* 32-bit convenience wrappers used by hook installers. */
static inline int ht_read_u32(int fd, ht_u32 pid, ht_u64 addr, ht_u32 *out)
{
    if (!out) {
        errno = EINVAL;
        return -1;
    }
    return ht_read_mem(fd, pid, addr, out, sizeof(*out), 1) == (ssize_t)sizeof(*out) ? 0 : -1;
}

static inline int ht_write_u32(int fd, ht_u32 pid, ht_u64 addr, ht_u32 value)
{
    return ht_write_mem(fd, pid, addr, &value, sizeof(value), 1) == (ssize_t)sizeof(value)
               ? 0
               : -1;
}

/* ------------------------------------------------- capability: soft breakpoints */

static inline int ht_bp_attach(int fd, struct ht_bp_request *req)
{
    if (!req || !req->addr) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_BP_ATTACH, req);
}

static inline int ht_bp_detach(int fd, struct ht_bp_request *req)
{
    if (!req || (!req->probe_id && !req->addr)) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_BP_DETACH, req);
}

static inline int ht_bp_list(int fd, struct ht_bp_list *out)
{
    if (!out) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_BP_LIST, out);
}

/* Arm one probe on an absolute target VA. Returns the allocated id or -1. */
static inline int ht_bp_arm(int fd, ht_u32 pid, ht_u64 addr, ht_u32 probe_id)
{
    struct ht_bp_request req = { .pid = pid, .probe_id = probe_id, .addr = addr,
                                 .flags = HT_BP_F_ARM };

    if (ht_bp_attach(fd, &req) < 0)
        return -1;
    return (int)req.probe_id;
}

static inline int ht_bp_disarm(int fd, ht_u32 probe_id)
{
    struct ht_bp_request req = { .probe_id = probe_id };

    return ht_bp_detach(fd, &req);
}

/* ------------------------------------------------------- capability: kprobes */

static inline int ht_kprobe_attach(int fd, struct ht_kprobe_request *req)
{
    if (!req || !req->symbol[0]) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_KPROBE_ATTACH, req);
}

static inline int ht_kprobe_detach(int fd, struct ht_kprobe_request *req)
{
    if (!req || !req->probe_id) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_KPROBE_DETACH, req);
}

static inline int ht_probe_stats(int fd, struct ht_probe_stats *out)
{
    if (!out) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_GET_PROBE_STATS, out);
}

/*
 * Push a completed user-space probe hit into the ring. The tracer fills
 * type/tag/pid/tid/probe_id/value/u.regs; the driver stamps sequence and
 * monotonic_ns, so hits stay ordered with markers from other threads.
 */
static inline int ht_emit_probe_hit(int fd, ht_u32 tag, ht_u32 pid, ht_u32 tid,
                                    ht_u32 probe_id, const struct ht_regs *regs,
                                    ht_u64 value)
{
    struct ht_event e = { 0 };

    if (!regs) {
        errno = EINVAL;
        return -1;
    }
    e.type = HT_EVENT_PROBE_HIT;
    e.tag = tag;
    e.pid = pid;
    e.tid = tid;
    e.probe_id = probe_id;
    e.value = value;
    e.u.regs = *regs;
    if (e.u.regs.nregs > HT_REG_COUNT) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_EMIT_EVENT, &e);
}

/* ------------------------------------------------ capability: stealth (2.1) */

/*
 * set/clear are HT_STEALTH_* bits. The driver reports back what is actually
 * active and what this kernel can support, never a promise it cannot keep.
 */
static inline int ht_stealth_ctl(int fd, struct ht_stealth_request *req)
{
    if (!req) {
        errno = EINVAL;
        return -1;
    }
    return ioctl(fd, HT_IOC_STEALTH, req);
}

static inline int ht_stealth(int fd, ht_u32 set, ht_u32 clear,
                             struct ht_stealth_request *out)
{
    struct ht_stealth_request req = { .set = set, .clear = clear };

    if (ht_stealth_ctl(fd, &req) < 0)
        return -1;
    if (out)
        *out = req;
    return 0;
}

/* Kernel symbol -> VA, resolved by the kernel (needs KALLSYMS_ALL). */
static inline int ht_resolve_kernel(int fd, const char *symbol, ht_u64 *addr)
{
    struct ht_resolve_request req = { 0 };
    size_t len;

    if (!symbol || !*symbol || !addr) {
        errno = EINVAL;
        return -1;
    }
    len = strlen(symbol);
    if (len >= sizeof(req.symbol)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(req.symbol, symbol, len);
    if (ioctl(fd, HT_IOC_RESOLVE, &req) < 0)
        return -1;
    *addr = req.addr;
    return req.found ? 0 : -1;
}

/* action: 0 clear all, 1 add suffix, 2 remove suffix. */
static inline int ht_hide_map(int fd, const char *suffix, int action, ht_u32 *count)
{
    struct ht_hide_map_request req = { 0 };
    size_t len;

    if (suffix && *suffix) {
        len = strlen(suffix);
        if (len >= sizeof(req.suffix)) {
            errno = EINVAL;
            return -1;
        }
        memcpy(req.suffix, suffix, len);
    } else if (action != 0) {
        errno = EINVAL;
        return -1;
    }
    req.action = (ht_u32)action;
    if (ioctl(fd, HT_IOC_HIDE_MAP, &req) < 0)
        return -1;
    if (count)
        *count = req.count;
    return 0;
}

static inline const char *ht_event_kind(ht_u32 type)
{
    switch (type) {
    case HT_EVENT_MARKER:
        return "marker";
    case HT_EVENT_HEARTBEAT:
        return "heartbeat";
    case HT_EVENT_PROBE_HIT:
        return "probe_hit";
    case HT_EVENT_KPROBE_HIT:
        return "kprobe_hit";
    case HT_EVENT_LOST:
        return "lost";
    default:
        return "unknown";
    }
}

#endif