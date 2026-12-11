// SPDX-License-Identifier: GPL-2.0-only
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hongtrace.h"

static volatile sig_atomic_t stopping;

static void on_signal(int signum)
{
    (void)signum;
    stopping = 1;
}

static void usage(FILE *out)
{
    fprintf(out,
            "usage: hongctl [-d DEVICE] COMMAND\n"
            "  info                             show driver ABI and capabilities\n"
            "  stats                            show queued/delivered/dropped records\n"
            "  mark TAG VALUE                   publish one application marker\n"
            "  tail [COUNT [HEARTBEAT_MS]]      stream events (COUNT=0: until Ctrl-C)\n"
            "  probes                           show armed breakpoints/kprobes\n"
            "  bplist                           list armed user-space breakpoints\n"
            "  mem PID ADDR LEN [--out F]       read up to 1 MiB; --out writes raw bytes\n"
            "  wmem PID ADDR HEXBYTES [--code] [--undo]\n"
            "                                   patch memory; --code allows executable\n"
            "                                   pages, --undo reverts it in the same session\n"
            "  bp PID ADDR [PROBE_ID]           arm a BRK probe and stream hits\n"
            "  kprobe SYMBOL [PID] [--ret]      kernel probe; --ret reports the return value\n"
            "  stealth [SET] [CLEAR]            stealth knobs: node,sysfs,module,taint,\n"
            "                                   tracerpid,maps or a hex mask\n"
            "  ksym SYMBOL                      resolve a kernel symbol through the driver\n"
            "  hidemap SUFFIX                   hide /proc/PID/maps lines by path suffix\n"
            "  unhidemap [SUFFIX]               drop one suffix, or all with no argument\n"
            "  rename NAME                      rename the loaded module (lsmod/rmmod name)\n"
            "  vma PID [START]                  list mappings losslessly (anonymous included)\n"
            "  clocks                           one-instant monotonic + realtime sample\n"
            "  scan PID HEXPAT [N] [--range S-L] [--ms T] [--anon]\n"
            "                                   in-kernel search, always returns within T ms\n"
            "  selftest [MASK]                  driver-side self test\n"
            "  revert [PID]                     undo this session's journaled writes\n");
}

static int parse_number(const char *s, uintmax_t max, uintmax_t *out)
{
    char *end;
    uintmax_t v;
    int base;

    if (*s < '0' || *s > '9')
        return -1;
    base = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : 10;
    errno = 0;
    v = strtoumax(s, &end, base);
    if (errno || *end || v > max)
        return -1;
    *out = v;
    return 0;
}

static int run_info(int fd)
{
    struct ht_info info;

    if (ht_get_info(fd, &info) == -1)
        return -1;
    return printf("abi=%" PRIu32 ".%" PRIu32 " features=0x%" PRIx32
                  " ring_capacity=%" PRIu32 " max_batch=%" PRIu32
                  " event_size=%" PRIu32 " marker_size=%" PRIu32
                  " misc_minor=%" PRIu32 "\n",
                  info.abi_major, info.abi_minor, info.features, info.ring_capacity,
                  info.max_batch, info.event_size, info.marker_size,
                  info.misc_minor) < 0 ? -1 : 0;
}

static int run_stats(int fd)
{
    struct ht_stats stats;

    if (ht_get_stats(fd, &stats) == -1)
        return -1;
    return printf("attempted=%" PRIu64 " dropped=%" PRIu64
                  " delivered=%" PRIu64 " queued=%" PRIu32 "\n",
                  stats.attempted, stats.dropped, stats.delivered, stats.queued) < 0 ? -1 : 0;
}

static int run_probe_stats(int fd)
{
    struct ht_probe_stats st;

    if (ht_probe_stats(fd, &st) == -1)
        return -1;
    return printf("breakpoints=%" PRIu32 "/%" PRIu32 " kprobes=%" PRIu32
                  " probe_hits=%" PRIu64 " probe_dropped=%" PRIu64 "\n",
                  st.armed, st.capacity, st.kprobes, st.hits, st.dropped) < 0 ? -1 : 0;
}

static int run_bplist(int fd)
{
    struct ht_bp_list list;
    ht_u32 i;

    if (ht_bp_list(fd, &list) == -1)
        return -1;
    if (list.count > HT_PROBE_MAX) {
        fprintf(stderr, "hongctl: driver reported %u probes, clamping to %u\n",
                list.count, HT_PROBE_MAX);
        list.count = HT_PROBE_MAX;
    }
    for (i = 0; i < list.count; ++i) {
        const struct ht_bp_info *b = &list.slot[i];
        if (printf("id=%" PRIu32 " pid=%" PRIu32 " addr=0x%" PRIx64
                   " orig=0x%08" PRIx32 " hits=%" PRIu64 "\n",
                   b->probe_id, b->pid, (uint64_t)b->addr, b->orig_insn, b->hits) < 0)
            return -1;
    }
    return fflush(stdout) == EOF ? -1 : 0;
}

static int run_mark(int fd, ht_u32 tag, ht_u64 value)
{
    struct ht_marker marker = { .value = value, .tag = tag };
    ssize_t n = ht_publish(fd, &marker, 1);

    if (n == 1)
        return 0;
    if (n >= 0)
        errno = EIO;
    return -1;
}

static int print_event(const struct ht_event *e)
{
    if (printf("seq=%" PRIu64 " mono_ns=%" PRIu64 " type=%s tag=%" PRIu32
               " value=%" PRIu64 " pid=%" PRIu32 " tid=%" PRIu32,
               e->sequence, e->monotonic_ns, ht_event_kind(e->type), e->tag, e->value,
               e->pid, e->tid) < 0)
        return -1;
    if (e->type == HT_EVENT_PROBE_HIT || e->type == HT_EVENT_KPROBE_HIT) {
        if (printf(" probe=%" PRIu32 " pc=0x%" PRIx64 " lr=0x%" PRIx64 " sp=0x%" PRIx64,
                   e->probe_id, (uint64_t)e->u.regs.pc, (uint64_t)e->u.regs.lr,
                   (uint64_t)e->u.regs.sp) < 0)
            return -1;
        for (ht_u32 i = 0; i < e->u.regs.nregs && i < HT_REG_COUNT; ++i)
            if (printf(" x%" PRIu32 "=0x%" PRIx64, i, (uint64_t)e->u.regs.x[i]) < 0)
                return -1;
    }
    return putchar('\n') < 0 ? -1 : 0;
}

/* Stream COUNT events (0 = until Ctrl-C). Used by tail and by bp/kprobe. */
static int stream_events(int fd, ht_u64 remaining, ht_u32 period)
{
    struct sigaction act = { 0 };
    struct ht_event buf[HT_BATCH_MAX];
    const int continuous = remaining == 0;

    act.sa_handler = on_signal;
    sigemptyset(&act.sa_mask);
    if (sigaction(SIGINT, &act, NULL) < 0 || sigaction(SIGTERM, &act, NULL) < 0)
        return -1;
    if (period && ht_set_heartbeat(fd, period) < 0)
        return -1;

    while (!stopping && (continuous || remaining)) {
        size_t limit = HT_BATCH_MAX;
        int ready = ht_wait(fd, 200);
        ssize_t n, i;

        if (ready < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (!ready || stopping)
            continue;
        if (!continuous && remaining < limit)
            limit = (size_t)remaining;
        n = ht_read_events(fd, buf, limit);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            return -1;
        }
        if (!n)
            break;
        for (i = 0; i < n; ++i)
            if (print_event(&buf[i]) < 0)
                return -1;
        if (fflush(stdout) == EOF)
            return -1;
        if (!continuous)
            remaining -= (ht_u64)n;
    }
    return 0;
}

static int run_mem(int fd, ht_u32 pid, ht_u64 addr, ht_u32 len, const char *out)
{
    unsigned char *buf;
    ssize_t got;
    int rc = 0;

    if (!len || len > HT_MEM_XFER_MAX) {
        fprintf(stderr, "hongctl: mem length must be 1..%u (driver max_xfer)\n",
                HT_MEM_XFER_MAX);
        return -1;
    }
    buf = malloc(len);
    if (!buf) {
        errno = ENOMEM;
        return -1;
    }
    got = ht_read_mem(fd, pid, addr, buf, len, 1);

    if (out) {
        FILE *f;

        if (got < 0) {
            free(buf);
            return -1;
        }
        f = fopen(out, "wb");
        if (!f) {
            free(buf);
            return -1;
        }
        if (fwrite(buf, 1, (size_t)got, f) != (size_t)got)
            rc = -1;
        fclose(f);
        if (rc == 0)
            fprintf(stderr, "wrote %zd byte(s) to %s\n", got, out);
        free(buf);
        return rc;
    }
    if (got < 0) {
        free(buf);
        return -1;
    }
    for (ssize_t i = 0; i < got; i += 16) {
        if (printf("%016" PRIx64 "  ", (uint64_t)addr + (uint64_t)i) < 0)
            return -1;
        for (ssize_t j = i; j < i + 16 && j < got; ++j)
            if (printf("%02x ", buf[j]) < 0) {
                free(buf);
                return -1;
            }
        if (putchar('\n') < 0) {
            free(buf);
            return -1;
        }
    }
    free(buf);
    return 0;
}

static int parse_hex_bytes(const char *text, unsigned char *out, size_t capacity, size_t *len)
{
    size_t n = 0;

    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
        text += 2;
    while (text[0] && text[1]) {
        unsigned int v;

        if (n == capacity)
            return -1;
        if (sscanf(text, "%2x", &v) != 1 || v > 0xff)
            return -1;
        out[n++] = (unsigned char)v;
        text += 2;
    }
    if (text[0])
        return -1;
    *len = n;
    return n ? 0 : -1;
}

static int run_wmem(int fd, ht_u32 pid, ht_u64 addr, const char *hex, int allow_code,
                    int undo)
{
    unsigned char buf[1024];
    size_t len = 0;
    ssize_t put;

    if (parse_hex_bytes(hex, buf, sizeof(buf), &len) < 0) {
        errno = EINVAL;
        return -1;
    }
    {
        struct ht_mem_request req = { .pid = pid, .len = (ht_u32)len,
                                     .remote_addr = addr,
                                     .user_buf = (ht_u64)(uintptr_t)buf,
                                     .flags = HT_MEM_F_WRITE | HT_MEM_F_FORCE };

        if (allow_code)
            req.flags |= HT_MEM_F_ALLOW_CODE;
        put = ioctl(fd, HT_IOC_WRITE_MEM, &req) < 0 ? -1 : (ssize_t)req.granted;
    }
    if (put < 0)
        return -1;
    fprintf(stderr, "patched %zd/%zu bytes at 0x%" PRIx64 "\n", put, len, (uint64_t)addr);
    if (put == (ssize_t)len && undo) {
        ht_u32 count = 0, failed = 0;

        if (ht_write_revert(fd, pid, &count, &failed) == 0)
            fprintf(stderr, "journaled write undone: restored=%" PRIu32 " failed=%" PRIu32
                            "\n", count, failed);
    }
    return put == (ssize_t)len ? 0 : -1;
}

static int run_bp(int fd, ht_u32 pid, ht_u64 addr, ht_u32 probe_id)
{
    struct ht_bp_request req = { .pid = pid, .probe_id = probe_id, .addr = addr };
    int rc;

    if (ht_bp_attach(fd, &req) == -1)
        return -1;
    if (fprintf(stderr, "armed probe=%" PRIu32 " pid=%" PRIu32 " addr=0x%" PRIx64
                        " orig=0x%08" PRIx32 "\n",
                req.probe_id, req.pid, (uint64_t)req.addr, req.orig_insn) < 0) {
        rc = -1;
        goto out;
    }
    /*
     * This CLI only installs the probe. Nobody is ptraced here, so the BRK's
     * SIGTRAP goes to the target itself: run hong-agent/hongfrida for a live
     * hook, and use this command only to verify the kernel-side install.
     */
    if (fprintf(stderr, "note: probe installed without a tracer; the target will receive "
                        "SIGTRAP on the next hit.\n"
                        "      use hongfrida (or hong-agent) for a handled hook.\n") < 0) {
        rc = -1;
        goto out;
    }
    rc = stream_events(fd, 0, 0);
out:
    /* A CLI session must not leave the process patched. */
    {
        struct ht_bp_request off = { .probe_id = req.probe_id };
        (void)ht_bp_detach(fd, &off);
    }
    return rc;
}

static int run_kprobe(int fd, const char *symbol, ht_u32 pid, int want_return)
{
    struct ht_kprobe_request req = { 0 };
    size_t len = strlen(symbol);
    int rc;

    if (!len || len >= sizeof(req.symbol)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(req.symbol, symbol, len);
    req.pid = pid;
    req.flags = want_return ? HT_KP_F_RETURN : HT_KP_F_ENTRY;
    if (ht_kprobe_attach(fd, &req) == -1)
        return -1;
    if (fprintf(stderr, "kprobe probe=%" PRIu32 " symbol=%s addr=0x%" PRIx64 " mode=%s\n",
                req.probe_id, req.symbol, (uint64_t)req.kaddr,
                want_return ? "return" : "entry") < 0) {
        rc = -1;
        goto out;
    }
    rc = stream_events(fd, 0, 0);
out:
    {
        struct ht_kprobe_request off = { .probe_id = req.probe_id };
        (void)ht_kprobe_detach(fd, &off);
    }
    return rc;
}

/* Map "node,sysfs,module,taint,tracerpid,maps" or a hex mask to HT_STEALTH_* bits. */
static int parse_stealth_mask(const char *text, ht_u32 *out)
{
    static const struct {
        const char *name;
        ht_u32 bit;
    } names[] = {
        { "node", HT_STEALTH_NODE },         { "sysfs", HT_STEALTH_SYSFS },
        { "module", HT_STEALTH_MODULE },     { "taint", HT_STEALTH_TAINT },
        { "tracerpid", HT_STEALTH_TRACERPID }, { "maps", HT_STEALTH_MAPS },
    };
    char buf[128];
    char *save = NULL, *word;
    size_t len = strlen(text);
    bool digits = len > 0;

    for (size_t i = 0; i < len; ++i)
        if (text[i] < '0' || text[i] > '9')
            digits = false;
    if (digits || (*text == '0' && (text[1] == 'x' || text[1] == 'X'))) {
        uintmax_t v;

        if (parse_number(text, HT_STEALTH_CAPS_ALL, &v) < 0)
            return -1;
        *out = (ht_u32)v;
        return 0;
    }
    if (len >= sizeof(buf))
        return -1;
    memcpy(buf, text, len + 1);
    *out = 0;
    for (word = strtok_r(buf, ",", &save); word; word = strtok_r(NULL, ",", &save)) {
        size_t i;
        int hit = 0;

        for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            if (strcmp(word, names[i].name) != 0)
                continue;
            *out |= names[i].bit;
            hit = 1;
            break;
        }
        if (!hit)
            return -1;
    }
    return 0;
}

static int run_stealth(int fd, const char *set_text, const char *clear_text)
{
    struct ht_stealth_request req = { 0 };

    if (set_text && parse_stealth_mask(set_text, &req.set) < 0) {
        errno = EINVAL;
        return -1;
    }
    if (clear_text && parse_stealth_mask(clear_text, &req.clear) < 0) {
        errno = EINVAL;
        return -1;
    }
    if (ht_stealth_ctl(fd, &req) < 0)
        return -1;
    return printf("active=0x%" PRIx32 " caps=0x%" PRIx32 " minor=%" PRIu32 "\n",
                  req.status, req.caps, req.misc_minor) < 0 ? -1 : 0;
}

static int run_ksym(int fd, const char *symbol)
{
    ht_u64 addr = 0;
    int rc = ht_resolve_kernel(fd, symbol, &addr);

    if (rc < 0)
        return -1;
    return printf("%s=0x%" PRIx64 "\n", symbol, (uint64_t)addr) < 0 ? -1 : 0;
}

static int run_hidemap(int fd, const char *suffix, int action)
{
    ht_u32 count = 0;

    if (ht_hide_map(fd, suffix, action, &count) < 0)
        return -1;
    return printf("hidden_suffixes=%" PRIu32 "\n", count) < 0 ? -1 : 0;
}

/* /proc/modules and lsmod then show this name; rmmod must use it too. */
static int run_rename(int fd, const char *name)
{
    struct ht_rename_request req = { 0 };
    size_t len = strlen(name);

    if (!len || len >= sizeof(req.name)) {
        errno = EINVAL;
        return -1;
    }
    memcpy(req.name, name, len);
    if (ioctl(fd, HT_IOC_RENAME, &req) < 0)
        return -1;
    return printf("renamed=%s (rmmod %s)\n", name, name) < 0 ? -1 : 0;
}

static int run_vma(int fd, ht_u32 pid, ht_u64 start)
{
    struct ht_vma *arr;
    ht_u32 got = 0, cap = HT_VMA_MAX;
    int rc = 0;

    arr = calloc(cap, sizeof(*arr));
    if (!arr) {
        errno = ENOMEM;
        return -1;
    }
    for (;;) {
        struct ht_enum_vma_request req = { .pid = pid, .max = cap,
                                           .start = start,
                                           .entries = (ht_u64)(uintptr_t)arr };
        ht_u32 i;

        if (ioctl(fd, HT_IOC_ENUM_VMA, &req) < 0) {
            rc = -1;
            break;
        }
        for (i = 0; i < req.count && i < cap; ++i) {
            const struct ht_vma *v = &arr[i];
            char perms[5] = { (v->perms & 1) ? 'r' : '-', (v->perms & 2) ? 'w' : '-',
                              (v->perms & 4) ? 'x' : '-', v->anon ? 'A' : 'p', 0 };

            if (printf("%016" PRIx64 "-%016" PRIx64 " %s off=0x%" PRIx64
                       " %02x:%02x ino=%" PRIu64 " %s\n",
                       (uint64_t)v->start, (uint64_t)v->end, perms, (uint64_t)v->offset,
                       v->dev_major, v->dev_minor, (uint64_t)v->inode,
                       v->path[0] ? v->path : "") < 0) {
                rc = -1;
                goto out;
            }
        }
        got += req.count;
        if (!req.next || !req.count)
            break;
        start = req.next;
    }
    fprintf(stderr, "%u mapping(s)\n", got);
out:
    free(arr);
    return rc;
}

static int run_clocks(int fd)
{
    struct ht_clocks clk;

    if (ioctl(fd, HT_IOC_GET_CLOCKS, &clk) < 0)
        return -1;
    return printf("monotonic_ns=%" PRIu64 " real_ns=%" PRIu64 "\n",
                  (uint64_t)clk.monotonic_ns, (uint64_t)clk.real_ns) < 0 ? -1 : 0;
}

static int run_scan(int fd, ht_u32 pid, const char *hexpat, ht_u32 max_hits,
                    ht_u64 start, ht_u64 end, ht_u32 budget_ms, int anon)
{
    struct ht_scan_request req = { 0 };
    struct ht_scan_hit *hits;
    unsigned char *pat;
    size_t plen = 0;
    int rc = 0;
    ht_u32 i;

    pat = calloc(1, HT_SCAN_PATTERN_MAX);
    hits = calloc(HT_SCAN_HIT_MAX, sizeof(*hits));
    if (!pat || !hits) {
        free(pat);
        free(hits);
        errno = ENOMEM;
        return -1;
    }
    if (parse_hex_bytes(hexpat, pat, HT_SCAN_PATTERN_MAX, &plen) < 0 || !plen) {
        free(pat);
        free(hits);
        errno = EINVAL;
        return -1;
    }
    req.pid = pid;
    req.pattern_len = (ht_u32)plen;
    req.pattern = (ht_u64)(uintptr_t)pat;
    req.max_hits = max_hits ? max_hits : HT_SCAN_HIT_MAX;
    req.hits_ptr = (ht_u64)(uintptr_t)hits;
    req.start = start;
    req.end = end;
    req.timeout_ms = budget_ms; /* 0 -> driver default (2 s) */
    req.anon_only = anon ? 1u : 0u;
    if (ioctl(fd, HT_IOC_SCAN, &req) < 0) {
        rc = -1;
        goto out;
    }
    for (i = 0; i < req.hits && i < HT_SCAN_HIT_MAX; ++i)
        if (printf("0x%016" PRIx64 " %s region=0x%" PRIx64 "-0x%" PRIx64 "\n",
                   (uint64_t)hits[i].addr,
                   (hits[i].perms & 4) ? "rwxp" : (hits[i].perms & 2) ? "rw-p" : "r--p",
                   (uint64_t)hits[i].vma_start, (uint64_t)hits[i].vma_end) < 0) {
            rc = -1;
            goto out;
        }
    fprintf(stderr, "%u hit(s), %llu bytes scanned in %u mapping(s)%s\n", req.hits,
            (unsigned long long)req.scanned, req.regions,
            req.truncated ? "  [TRUNCATED: budget or hit cap reached, narrow the range]"
                          : "");
out:
    free(pat);
    free(hits);
    return rc;
}

static int run_selftest(int fd, ht_u32 mask)
{
    struct ht_selftest_request req = { 0 };

    req.tests = mask;
    if (ioctl(fd, HT_IOC_SELFTEST, &req) < 0)
        return -1;
    if (req.log_len) {
        size_t n = req.log_len < sizeof(req.log) ? req.log_len : sizeof(req.log);

        (void)fwrite(req.log, 1, n, stdout);
    }
    return printf("passed=%u failed=%u skipped=%u\n", req.passed, req.failed,
                  req.skipped) < 0 ? -1 : 0;
}

static int run_revert(int fd, ht_u32 pid)
{
    struct ht_revert_request req = { .pid = pid };

    if (ioctl(fd, HT_IOC_WRITE_REVERT, &req) < 0)
        return -1;
    return printf("reverted=%" PRIu32 " failed=%" PRIu32 "\n", req.count, req.failed) < 0
               ? -1
               : 0;
}

int main(int argc, char **argv)
{
    const char *device = NULL, *cmd = "(none)";
    uintmax_t a = 0, b = 0, c = 0;
    int at = 1, nargs, fd, rc, mode = O_WRONLY, allow_code = 0, undo = 0;
    int want_return = 0;
    const char *mem_out = NULL;
    ht_u64 scan_start = 0, scan_end = 0;
    ht_u32 scan_ms = 0;
    int scan_anon = 0;

    if (at < argc && strcmp(argv[at], "-d") == 0) {
        if (at + 1 >= argc)
            goto bad_usage;
        device = argv[at + 1];
        at += 2;
    }
    if (at >= argc)
        goto bad_usage;
    cmd = argv[at++];
    nargs = argc - at;
    if (!strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        usage(stdout);
        return 0;
    }
    if (!strcmp(cmd, "info") || !strcmp(cmd, "stats") ||
        !strcmp(cmd, "probes") || !strcmp(cmd, "bplist")) {
        if (nargs != 0)
            goto bad_usage;
    } else if (!strcmp(cmd, "stealth")) {
        if (nargs > 2)
            goto bad_usage;
    } else if (!strcmp(cmd, "vma")) {
        if (nargs < 1 || nargs > 2 || parse_number(argv[at], UINT32_MAX, &a) ||
            (nargs == 2 && parse_number(argv[at + 1], UINT64_MAX, &b)))
            goto bad_usage;
    } else if (!strcmp(cmd, "clocks")) {
        if (nargs != 0)
            goto bad_usage;
    } else if (!strcmp(cmd, "scan")) {
        /* scan PID HEXPAT [MAX_HITS] [--range START-LEN] [--ms N] [--anon] */
        if (nargs < 2)
            goto bad_usage;
        if (parse_number(argv[at], UINT32_MAX, &a))
            goto bad_usage;
        for (int extra = 2; extra < nargs; ++extra) {
            const char *arg = argv[at + extra];

            if (!strcmp(arg, "--anon")) {
                scan_anon = 1;
            } else if (!strcmp(arg, "--ms")) {
                uintmax_t ms_v;

                if (extra + 1 >= nargs ||
                    parse_number(argv[at + ++extra], 60000, &ms_v))
                    goto bad_usage;
                scan_ms = (ht_u32)ms_v;
            } else if (!strcmp(arg, "--range")) {
                unsigned long long start_v = 0, len_v = 0;

                if (extra + 1 >= nargs)
                    goto bad_usage;
                arg = argv[at + ++extra];
                if (sscanf(arg, "%llx-%llx", &start_v, &len_v) != 2) {
                    fprintf(stderr, "hongctl: --range wants HEXSTART-HEXLEN, got '%s'\n", arg);
                    return 2;
                }
                if (start_v > UINT64_MAX - len_v) {
                    fprintf(stderr, "hongctl: --range start+len overflows 64 bits\n");
                    return 2;
                }
                scan_start = (ht_u64)start_v;
                scan_end = (ht_u64)(start_v + len_v);
            } else {
                uintmax_t hits_v;

                if (parse_number(arg, HT_SCAN_HIT_MAX, &hits_v))
                    goto bad_usage;
                c = (uintmax_t)hits_v; /* MAX_HITS */
            }
        }
    } else if (!strcmp(cmd, "selftest")) {
        if (nargs > 1 || (nargs == 1 && parse_number(argv[at], UINT32_MAX, &a)))
            goto bad_usage;
    } else if (!strcmp(cmd, "revert")) {
        if (nargs > 1 || (nargs == 1 && parse_number(argv[at], UINT32_MAX, &a)))
            goto bad_usage;
    } else if (!strcmp(cmd, "ksym")) {
        if (nargs != 1)
            goto bad_usage;
    } else if (!strcmp(cmd, "rename")) {
        if (nargs != 1)
            goto bad_usage;
    } else if (!strcmp(cmd, "hidemap")) {
        if (nargs != 1)
            goto bad_usage;
    } else if (!strcmp(cmd, "unhidemap")) {
        if (nargs > 1)
            goto bad_usage;
    } else if (!strcmp(cmd, "mark")) {
        if (nargs != 2 || parse_number(argv[at], UINT32_MAX, &a) ||
            parse_number(argv[at + 1], UINT64_MAX, &b))
            goto bad_usage;
    } else if (!strcmp(cmd, "tail")) {
        mode = O_RDONLY;
        if (nargs > 2 || (nargs > 0 && parse_number(argv[at], UINT64_MAX, &a)) ||
            (nargs == 2 && (parse_number(argv[at + 1], HT_HEARTBEAT_MAX_MS, &b) ||
                            (b && b < HT_HEARTBEAT_MIN_MS))))
            goto bad_usage;
    } else if (!strcmp(cmd, "mem")) {
        /* 4 KiB used to be the ceiling; the driver allows HT_MEM_XFER_MAX. */
        if (nargs < 3 || nargs > 5 || parse_number(argv[at], UINT32_MAX, &a) ||
            parse_number(argv[at + 1], UINT64_MAX, &b) ||
            parse_number(argv[at + 2], HT_MEM_XFER_MAX, &c) || !c)
            goto bad_usage;
        for (int extra = 3; extra < nargs; ++extra) {
            if (!strcmp(argv[at + extra], "--out")) {
                if (extra + 1 >= nargs)
                    goto bad_usage;
                mem_out = argv[at + ++extra];
            } else {
                goto bad_usage;
            }
        }
    } else if (!strcmp(cmd, "wmem")) {
        if (nargs < 3 || nargs > 5 || parse_number(argv[at], UINT32_MAX, &a) ||
            parse_number(argv[at + 1], UINT64_MAX, &b))
            goto bad_usage;
        for (int extra = 3; extra < nargs; ++extra) {
            if (!strcmp(argv[at + extra], "--code"))
                allow_code = 1;
            else if (!strcmp(argv[at + extra], "--undo"))
                undo = 1;
            else
                goto bad_usage;
        }
    } else if (!strcmp(cmd, "bp")) {
        /* Attach/detach are write ioctls; the event stream is read from it too. */
        mode = O_RDWR;
        if (nargs < 2 || nargs > 3 || parse_number(argv[at], UINT32_MAX, &a) ||
            parse_number(argv[at + 1], UINT64_MAX, &b) ||
            (nargs == 3 && parse_number(argv[at + 2], HT_PROBE_MAX, &c)))
            goto bad_usage;
    } else if (!strcmp(cmd, "kprobe")) {
        /* Attach/detach are write ioctls; the event stream is read from it too. */
        mode = O_RDWR;
        if (nargs < 1 || nargs > 3)
            goto bad_usage;
        for (int extra = 1; extra < nargs; ++extra) {
            if (!strcmp(argv[at + extra], "--ret"))
                want_return = 1;
            else if (parse_number(argv[at + extra], UINT32_MAX, &a))
                goto bad_usage;
        }
    } else {
        goto bad_usage;
    }

    /* Every command here either polls before reading or does not read at all. */
    fd = ht_open(device, mode, 1);
    if (fd < 0) {
        perror(device ? device : HT_DEVICE_PATH);
        return 1;
    }
    if (!strcmp(cmd, "info"))
        rc = run_info(fd);
    else if (!strcmp(cmd, "stats"))
        rc = run_stats(fd);
    else if (!strcmp(cmd, "probes"))
        rc = run_probe_stats(fd);
    else if (!strcmp(cmd, "bplist"))
        rc = run_bplist(fd);
    else if (!strcmp(cmd, "mark"))
        rc = run_mark(fd, (ht_u32)a, (ht_u64)b);
    else if (!strcmp(cmd, "mem"))
        rc = run_mem(fd, (ht_u32)a, (ht_u64)b, (ht_u32)c, mem_out);
    else if (!strcmp(cmd, "wmem"))
        rc = run_wmem(fd, (ht_u32)a, (ht_u64)b, argv[at + 2], allow_code, undo);
    else if (!strcmp(cmd, "bp"))
        rc = run_bp(fd, (ht_u32)a, (ht_u64)b, (ht_u32)c);
    else if (!strcmp(cmd, "kprobe"))
        rc = run_kprobe(fd, argv[at], (ht_u32)a, want_return);
    else if (!strcmp(cmd, "stealth"))
        rc = run_stealth(fd, at < argc ? argv[at] : NULL, at + 1 < argc ? argv[at + 1] : NULL);
    else if (!strcmp(cmd, "ksym"))
        rc = run_ksym(fd, argv[at]);
    else if (!strcmp(cmd, "rename"))
        rc = run_rename(fd, argv[at]);
    else if (!strcmp(cmd, "vma"))
        rc = run_vma(fd, (ht_u32)a, (ht_u64)b);
    else if (!strcmp(cmd, "clocks"))
        rc = run_clocks(fd);
    else if (!strcmp(cmd, "scan"))
        rc = run_scan(fd, (ht_u32)a, argv[at + 1], (ht_u32)c, scan_start,
                      scan_end, scan_ms, scan_anon);
    else if (!strcmp(cmd, "selftest"))
        rc = run_selftest(fd, (ht_u32)a);
    else if (!strcmp(cmd, "revert"))
        rc = run_revert(fd, (ht_u32)a);
    else if (!strcmp(cmd, "hidemap"))
        rc = run_hidemap(fd, argv[at], 1);
    else if (!strcmp(cmd, "unhidemap"))
        rc = run_hidemap(fd, nargs ? argv[at] : NULL, nargs ? 2 : 0);
    else
        rc = stream_events(fd, (ht_u64)a, (ht_u32)b);
    if (rc < 0)
        perror(cmd);
    close(fd);
    return rc < 0;

bad_usage:
    /* Field report U-9: printing the whole usage page hides the real problem. */
    fprintf(stderr, "hongctl: bad arguments for '%s'\n", cmd ? cmd : "(none)");
    fprintf(stderr, "hongctl: run 'hongctl --help' for the full list\n");
    return 2;
}