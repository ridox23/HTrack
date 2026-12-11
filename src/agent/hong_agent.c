// SPDX-License-Identifier: GPL-2.0-only
/* One ADB/stdio session; the command protocol never opens a network socket. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>

#include "hong_backend.h"
#include "hong_elf.h"
#include "hong_sniff.h"
#include "hong_tracer.h"
#include "hongtrace.h"

#define PROTOCOL 2u
#define REQUEST_MAX 512u
#define MAX_ARGS 12u
#define MAX_WAIT_MS 3000u
#define J64 "\"%" PRIu64 "\""

struct agent {
    bool demo, active, tagged;
    int drv;               /* streaming fd; -1 when demo/proc-mem */
    int drv_errno;         /* why drv < 0: ENOENT = absent, EBUSY = another reader */
    struct hk_backend be;  /* memory + probe backend */
    ht_u32 tag, period_ms;
    ht_u64 task, first_sequence, since_ns;
    ht_u64 read_count, returned, stale, ignored;
    ht_u64 demo_sequence;
};

static const struct ht_info demo_info = {
    .abi_major = HT_ABI_MAJOR, .abi_minor = HT_ABI_MINOR,
    .features = HT_FEATURE_MARKERS | HT_FEATURE_STATS | HT_FEATURE_HEARTBEAT |
                HT_FEATURE_SNAPSHOT | HT_FEATURE_TAG_FILTER,
    .ring_capacity = HT_RING_CAPACITY, .max_batch = HT_BATCH_MAX,
    .event_size = sizeof(struct ht_event), .marker_size = sizeof(struct ht_marker),
};
static volatile sig_atomic_t stopping;

static void on_signal(int signum)
{
    (void)signum;
    stopping = 1;
}

static int now_ns(ht_u64 *out)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        return -1;
    *out = (ht_u64)ts.tv_sec * UINT64_C(1000000000) + (ht_u64)ts.tv_nsec;
    return 0;
}

static ht_u64 now_ms(void)
{
    ht_u64 ns = 0;

    return now_ns(&ns) == 0 ? ns / 1000000ull : 0;
}

static void error_reply(const char *kind, int code)
{
    /* Only constants from this program, never request text. */
    printf("{\"ok\":false,\"error\":\"%s\",\"errno\":%d}\n", kind, code);
}

static const char *json_bool(bool b)
{
    return b ? "true" : "false";
}

static const char *action_name(ht_u32 action)
{
    return action == HK_ACTION_RET ? "ret" : "log";
}

static void stop_task(struct agent *s)
{
    if (s->active && !s->demo && s->drv >= 0)
        (void)ht_set_heartbeat(s->drv, 0);
    s->active = false;
}

static void counters(const struct agent *s)
{
    printf("{\"read\":" J64 ",\"returned\":" J64 ",\"stale\":" J64 ",\"ignored\":" J64 "}",
           s->read_count, s->returned, s->stale, s->ignored);
}

static void query(struct agent *s, bool stats)
{
    struct ht_info info;
    struct ht_stats old;
    struct ht_snapshot snapshot = { 0 };
    bool extended = false;
    int fd = -1, saved;

    /* Zero it first: the no-driver branch fills only four fields, and an
     * uninitialised struct reported garbage features/capacity/minor. */
    memset(&info, 0, sizeof(info));

    if (s->demo) {
        info = demo_info;
        extended = true;
        if (now_ns(&snapshot.monotonic_ns) < 0)
            goto fail;
        snapshot.attempted = snapshot.delivered = s->demo_sequence;
        snapshot.next_sequence = s->demo_sequence + 1;
    } else if (s->drv >= 0) {
        fd = s->drv;
        if (ht_get_info(fd, &info) < 0)
            goto fail;
        extended = (info.features & HT_FEATURE_SNAPSHOT) != 0;
        if (stats && extended && ht_get_snapshot(fd, &snapshot) < 0)
            goto fail;
        if (stats && !extended) {
            if (ht_get_stats(fd, &old) < 0)
                goto fail;
            snapshot.attempted = old.attempted;
            snapshot.dropped = old.dropped;
            snapshot.delivered = old.delivered;
            snapshot.queued = old.queued;
        }
    } else {
        /*
         * No kernel driver: the agent is running on the proc-mem backend (a
         * plain Linux host, or a device without the module). Report that
         * honestly instead of failing every query.
         */
        info.abi_major = HT_ABI_MAJOR;
        info.abi_minor = HT_ABI_MINOR;
        info.max_batch = HT_BATCH_MAX;
        info.event_size = sizeof(struct ht_event);
        info.marker_size = sizeof(struct ht_marker);
    }
    if (!stats) {
        struct ht_probe_stats ps = { 0 };
        struct hk_hook_info hooks[HT_PROBE_MAX];
        struct ht_stealth_request sr = { 0 };
        int armed;

        if (fd >= 0) {
            (void)ht_probe_stats(fd, &ps);
            (void)ht_stealth_ctl(fd, &sr);
        }
        armed = s->demo ? 0 : hk_hook_list(hooks, (int)HT_PROBE_MAX);
        printf("{\"ok\":true,\"protocol\":%u,\"source\":\"%s\",\"active\":%s,"
               "\"abi_major\":%" PRIu32 ",\"abi_minor\":%" PRIu32 ",\"features\":%" PRIu32
               ",\"capacity\":%" PRIu32 ",\"max_batch\":%u,\"event_size\":%" PRIu32
               ",\"backend\":\"%s\",\"arch\":\"%s\",\"hooks\":%d,\"driver_bp\":%" PRIu32
               ",\"caps\":%" PRIu32 ",\"stealth\":%" PRIu32 ",\"minor\":%" PRIu32 "}\n",
               PROTOCOL, s->demo ? "demo" : s->be.name, json_bool(s->active),
               info.abi_major, info.abi_minor, info.features, info.ring_capacity, HT_BATCH_MAX,
               info.event_size, s->be.name, hk_arch_name(),
               armed, ps.armed, sr.caps, sr.status, info.misc_minor);
        return;
    }
    if (!s->demo && fd < 0) {
        printf("{\"ok\":true,\"active\":%s,\"driver\":null,\"session\":", json_bool(s->active));
        counters(s);
        fputs("}\n", stdout);
        return;
    }
    printf("{\"ok\":true,\"active\":%s,\"driver\":{\"attempted\":" J64 ",\"dropped\":" J64
           ",\"delivered\":" J64 ",\"queued\":%" PRIu32,
           json_bool(s->active), snapshot.attempted, snapshot.dropped,
           snapshot.delivered, snapshot.queued);
    if (extended) {
        printf(",\"high_watermark\":%" PRIu32 ",\"filtered\":" J64 ",\"monotonic_ns\":" J64,
               snapshot.high_watermark, snapshot.filtered, snapshot.monotonic_ns);
    } else {
        fputs(",\"high_watermark\":null,\"filtered\":null,\"monotonic_ns\":null", stdout);
    }
    fputs("},\"session\":", stdout);
    counters(s);
    fputs("}\n", stdout);
    return;

fail:
    saved = errno;
    error_reply("driver_query", saved);
}

static void start_task(struct agent *s, bool tagged, ht_u32 tag, ht_u32 period_ms)
{
    struct ht_info info;
    struct ht_snapshot snapshot;
    ht_u64 first = 0, since = 0;
    bool offloaded = false;
    int fd = s->drv;

    if (s->active) {
        error_reply("task_active", EBUSY);
        return;
    }
    if (s->demo) {
        first = s->demo_sequence + 1;
        if (now_ns(&since) < 0)
            goto fail;
    } else {
        if (fd < 0) {
            errno = s->drv_errno ? s->drv_errno : ENODEV;
            goto fail;
        }
        if (ht_get_info(fd, &info) < 0)
            goto fail;
        if (info.features & HT_FEATURE_TAG_FILTER) {
            if (ht_set_tag_filter(fd, tagged ? UINT32_MAX : 0, tagged ? tag : 0) < 0)
                goto fail;
            offloaded = tagged;
        }
        if (info.features & HT_FEATURE_SNAPSHOT) {
            if (ht_get_snapshot(fd, &snapshot) < 0)
                goto fail;
            first = snapshot.next_sequence;
            since = snapshot.monotonic_ns;
        } else if (now_ns(&since) < 0) {
            goto fail;
        }
        if (period_ms && ht_set_heartbeat(fd, period_ms) < 0)
            goto fail;
    }
    s->active = true;
    s->tagged = tagged;
    s->tag = tag;
    s->period_ms = period_ms;
    s->first_sequence = first;
    s->since_ns = since;
    s->read_count = s->returned = s->stale = s->ignored = 0;
    ++s->task;
    printf("{\"ok\":true,\"task\":" J64 ",\"boundary\":\"%s\",\"first_sequence\":" J64
           ",\"started_ns\":" J64 ",\"kernel_filter\":%s}\n",
           s->task, first ? "sequence" : "monotonic_ns", first, since, json_bool(offloaded));
    return;

fail:
    error_reply("start_task", errno);
}

static ssize_t demo_read(struct agent *s, struct ht_event *buf, ht_u32 limit, ht_u32 wait_ms)
{
    ht_u64 stamp;
    ht_u32 i;
    struct timespec pause = { 0, (long)(wait_ms > 20 ? 20 : wait_ms) * 1000000L };

    if (wait_ms && nanosleep(&pause, NULL) < 0)
        return -1;
    if (now_ns(&stamp) < 0)
        return -1;
    for (i = 0; i < limit; ++i) {
        struct ht_event e = { 0 };

        e.sequence = ++s->demo_sequence;
        e.monotonic_ns = stamp;
        if (s->period_ms && e.sequence % 4 == 0) {
            e.type = HT_EVENT_HEARTBEAT;
            e.value = s->period_ms;
        } else {
            e.type = HT_EVENT_MARKER;
            e.tag = s->tagged ? s->tag : 7;
            e.value = e.sequence;
            e.pid = e.tid = (ht_u32)getpid();
        }
        buf[i] = e;
    }
    return (ssize_t)limit;
}

static void print_event(const struct ht_event *e)
{
    printf("{\"seq\":" J64 ",\"monotonic_ns\":" J64 ",\"value\":" J64
           ",\"kind\":\"%s\",\"tag\":%" PRIu32 ",\"pid\":%" PRIu32 ",\"tid\":%" PRIu32,
           e->sequence, e->monotonic_ns, e->value, ht_event_kind(e->type), e->tag,
           e->pid, e->tid);
    if (e->type == HT_EVENT_PROBE_HIT || e->type == HT_EVENT_KPROBE_HIT) {
        printf(",\"probe\":%" PRIu32 ",\"flags\":%" PRIu32
               ",\"pc\":\"0x%016" PRIx64 "\",\"lr\":\"0x%016" PRIx64 "\""
               ",\"sp\":\"0x%016" PRIx64 "\"",
               e->probe_id, e->flags, (uint64_t)e->u.regs.pc, (uint64_t)e->u.regs.lr,
               (uint64_t)e->u.regs.sp);
        for (ht_u32 i = 0; i < e->u.regs.nregs && i < HT_REG_COUNT; ++i)
            printf(",\"x%" PRIu32 "\":\"0x%016" PRIx64 "\"", i,
                   (uint64_t)e->u.regs.x[i]);
    }
    fputc('}', stdout);
}

static void read_task(struct agent *s, ht_u32 limit, ht_u32 wait_ms)
{
    struct ht_event buf[HT_BATCH_MAX];
    ssize_t n = 0, i;
    bool comma = false;

    if (!s->active) {
        error_reply("no_task", EINVAL);
        return;
    }
    if (s->demo) {
        n = demo_read(s, buf, limit, wait_ms);
    } else {
        int ready = ht_wait(s->drv, (int)wait_ms);

        if (ready < 0)
            n = -1;
        else if (ready && !stopping)
            n = ht_read_events(s->drv, buf, limit);
    }
    if (n < 0 && errno != EINTR && errno != EAGAIN) {
        error_reply("read_events", errno);
        return;
    }
    fputs("{\"ok\":true,\"events\":[", stdout);
    for (i = 0; i < n; ++i) {
        const struct ht_event *e = &buf[i];
        const bool marker = e->type == HT_EVENT_MARKER;
        const bool heartbeat = e->type == HT_EVENT_HEARTBEAT;

        ++s->read_count;
        if (s->first_sequence ? e->sequence < s->first_sequence
                              : e->monotonic_ns < s->since_ns) {
            ++s->stale;
            continue;
        }
        if ((marker && s->tagged && e->tag != s->tag) || (heartbeat && !s->period_ms)) {
            ++s->ignored;
            continue;
        }
        ++s->returned;
        if (comma)
            fputc(',', stdout);
        print_event(e);
        comma = true;
    }
    fputs("]}\n", stdout);
}

/* ------------------------------------------------------------------- RPC */

static bool number(const char *text, ht_u32 maximum, ht_u32 *out)
{
    char *end;
    uintmax_t value;

    if (*text < '0' || *text > '9')
        return false;
    errno = 0;
    value = strtoumax(text, &end, 10);
    if (errno || *end || value > maximum)
        return false;
    *out = (ht_u32)value;
    return true;
}

static bool hex64(const char *text, ht_u64 *out)
{
    char *end;
    uintmax_t value;
    int base = 10;

    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        text += 2;
    }
    if (!*text)
        return false;
    errno = 0;
    value = strtoumax(text, &end, base);
    if (errno || *end)
        return false;
    *out = (ht_u64)value;
    return true;
}

/* "node,sysfs,module,taint,tracerpid,maps" or a decimal/hex mask. */
static bool ag_parse_stealth(const char *text, ht_u32 *out)
{
    static const struct {
        const char *name;
        ht_u32 bit;
    } names[] = {
        { "node", HT_STEALTH_NODE },           { "sysfs", HT_STEALTH_SYSFS },
        { "module", HT_STEALTH_MODULE },       { "taint", HT_STEALTH_TAINT },
        { "tracerpid", HT_STEALTH_TRACERPID }, { "maps", HT_STEALTH_MAPS },
    };
    char buf[128];
    char *save = NULL, *word;
    size_t i, len = strlen(text);
    bool digits = len > 0;

    for (i = 0; i < len; ++i)
        if (text[i] < '0' || text[i] > '9')
            digits = false;
    if (digits || (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))) {
        ht_u64 mask = 0;

        if (!hex64(text, &mask) || mask > HT_STEALTH_CAPS_ALL)
            return false;
        *out = (ht_u32)mask;
        return true;
    }
    if (!len || len >= sizeof(buf))
        return false;
    memcpy(buf, text, len + 1);
    *out = 0;
    for (word = strtok_r(buf, ",", &save); word; word = strtok_r(NULL, ",", &save)) {
        bool hit = false;

        for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            if (strcmp(word, names[i].name) != 0)
                continue;
            *out |= names[i].bit;
            hit = true;
            break;
        }
        if (!hit)
            return false;
    }
    return true;
}

static int hex_to_bytes(const char *text, unsigned char *out, size_t capacity, size_t *len)
{
    size_t n = 0;

    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
        text += 2;
    while (text[0] && text[1]) {
        unsigned int v;

        if (n == capacity)
            return -1;
        if (sscanf(text, "%2x", &v) != 1)
            return -1;
        out[n++] = (unsigned char)v;
        text += 2;
    }
    if (text[0])
        return -1;
    *len = n;
    return n ? 0 : -1;
}

/* Escape into an open JSON string: quotes, backslashes and control bytes. */
static void json_put_string(const char *s)
{
    const unsigned char *q = (const unsigned char *)s;

    for (; *q; ++q) {
        if (*q == '"' || *q == '\\') {
            fputc('\\', stdout);
            fputc((int)*q, stdout);
        } else if (*q < 0x20) {
            printf("\\u%04x", (unsigned)*q);
        } else {
            fputc((int)*q, stdout);
        }
    }
}

/* Enumerate /proc so a client can attach by name without a second tool. */
static void cmd_ps(const char *filter)
{
    DIR *d = opendir("/proc");
    struct dirent *de;
    bool comma = false;
    unsigned shown = 0;

    if (!d) {
        error_reply("ps", errno);
        return;
    }
    fputs("{\"ok\":true,\"processes\":[", stdout);
    while ((de = readdir(d)) != NULL && shown < 512) {
        char *end = NULL;
        long pid = strtol(de->d_name, &end, 10);
        char path[64], name[128] = { 0 }, cmd[192] = { 0 };
        FILE *f;

        if (!end || *end || pid <= 0)
            continue;
        snprintf(path, sizeof(path), "/proc/%ld/comm", pid);
        f = fopen(path, "r");
        if (!f)
            continue;
        if (!fgets(name, sizeof(name), f))
            name[0] = '\0';
        fclose(f);
        {
            char *nl = strchr(name, '\n');

            if (nl)
                *nl = '\0';
        }
        /*
         * Filter against cmdline, not comm: the kernel truncates comm to 15
         * characters, so a package name like com.example.something can never
         * match there.
         */
        snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
        f = fopen(path, "r");
        if (f) {
            size_t got = fread(cmd, 1, sizeof(cmd) - 1, f);

            cmd[got] = '\0';
            for (size_t i = 0; i < got; ++i)
                if (cmd[i] == '\0')
                    cmd[i] = ' ';
            fclose(f);
        }
        if (filter && *filter && !strstr(name, filter) && !strstr(cmd, filter))
            continue;
        printf("%s{\"pid\":%ld,\"name\":\"", comma ? "," : "", pid);
        json_put_string(name);
        fputs("\",\"cmdline\":\"", stdout);
        json_put_string(cmd);
        fputs("\"}", stdout);
        comma = true;
        ++shown;
    }
    closedir(d);
    fputs("]}\n", stdout);
}

static void cmd_maps(ht_u32 pid, const char *filter)
{
    char path[64], line[512];
    FILE *f;
    bool comma = false;

    snprintf(path, sizeof(path), "/proc/%u/maps", pid);
    f = fopen(path, "r");
    if (!f) {
        error_reply("maps", errno);
        return;
    }
    printf("{\"ok\":true,\"pid\":%" PRIu32 ",\"maps\":[", pid);
    while (fgets(line, sizeof(line), f)) {
        unsigned long start = 0, end = 0, off = 0;
        char perms[8] = { 0 };
        int consumed = 0;
        char *p, *nl;

        /*
         * "start-end perms offset dev inode[ path]": %n records where the
         * optional path field starts, so an anonymous mapping (field missing)
         * is still reported instead of being dropped, and a path containing
         * '/' inside brackets - [anon:dalvik-/system/framework/boot.art] is
         * not truncated at the first slash.
         */
        if (sscanf(line, "%lx-%lx %7s %lx %*s %*s%n", &start, &end, perms, &off,
                   &consumed) < 4)
            continue;
        p = line + consumed;
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '\0' || *p == '\n') {
            p = (char *)""; /* anonymous mapping: empty path, never skipped */
        } else if ((nl = strchr(p, '\n')) != NULL) {
            *nl = '\0';
        }
        if (filter && *filter) {
            size_t flen = strlen(filter), plen = strlen(p);

            if (plen < flen || strncmp(p + plen - flen, filter, flen) != 0)
                continue;
        }
        printf("%s{\"start\":\"0x%lx\",\"end\":\"0x%lx\",\"off\":\"0x%lx\",\"perms\":\"%s\","
               "\"path\":\"",
               comma ? "," : "", start, end, off, perms);
        json_put_string(p);
        fputs("\"}", stdout);
        comma = true;
    }
    fclose(f);
    fputs("]}\n", stdout);
}

static void cmd_mem(struct agent *s, ht_u32 pid, ht_u64 addr, ht_u32 len)
{
    unsigned char *buf;
    ssize_t got, i;

    if (!len || len > HT_MEM_XFER_MAX) {
        error_reply("mem_len", EINVAL);
        return;
    }
    buf = malloc(len);
    if (!buf) {
        error_reply("mem_alloc", ENOMEM);
        return;
    }
    got = hk_mem_read(&s->be, pid, addr, buf, len);
    if (got < 0) {
        int e = errno;

        free(buf);
        error_reply("mem_read", e);
        return;
    }
    printf("{\"ok\":true,\"pid\":%" PRIu32 ",\"addr\":\"0x%016" PRIx64 "\",\"len\":%zd,"
           "\"hex\":\"",
           pid, (uint64_t)addr, got);
    for (i = 0; i < got; ++i)
        printf("%02x", buf[i]);
    fputs("\"}\n", stdout);
    free(buf);
}

/*
 * Region scan. The driver moves bytes at a few MB/s, so the search has to run
 * on the device: only hits cross adb, never the memory itself. The (pattern-1)
 * byte overlap keeps matches that straddle a chunk boundary.
 */
#define AG_SCAN_CHUNK (512u * 1024u)
#define AG_SCAN_MAX_HITS 512u

static void cmd_scan(struct agent *s, ht_u32 pid, const char *hexpat, ht_u32 max_hits,
                     ht_u32 max_region_mb, bool anon_only, ht_u64 rstart, ht_u64 rend,
                     ht_u32 budget_ms)
{
    unsigned char pat[256];
    unsigned char *buf;
    size_t plen = 0;
    char path[64], line[512];
    FILE *f;
    ht_u32 hits = 0;
    ht_u64 scanned = 0;
    bool comma = false, truncated = false;
    ht_u64 deadline;
    const size_t chunk = AG_SCAN_CHUNK;

    if (hex_to_bytes(hexpat, pat, sizeof(pat), &plen) < 0 || !plen) {
        error_reply("scan_pattern", EINVAL);
        return;
    }
    if (!max_hits || max_hits > AG_SCAN_MAX_HITS)
        max_hits = AG_SCAN_MAX_HITS;
    if (!max_region_mb)
        max_region_mb = 64;
    buf = malloc(chunk + plen);
    if (!buf) {
        error_reply("scan_alloc", ENOMEM);
        return;
    }
    snprintf(path, sizeof(path), "/proc/%u/maps", pid);
    f = fopen(path, "r");
    if (!f) {
        int e = errno;

        free(buf);
        error_reply("scan_maps", e);
        return;
    }

    deadline = now_ms() + (budget_ms ? budget_ms : 2000u);
    if (budget_ms > 60000u)
        deadline = now_ms() + 60000u;
    printf("{\"ok\":true,\"pid\":%" PRIu32 ",\"hits\":[", pid);
    while (fgets(line, sizeof(line), f) && hits < max_hits) {
        unsigned long start = 0, end = 0, off = 0;
        char perms[8] = { 0 };
        int consumed = 0;
        ht_u64 region_len, region_off;
        char *p, *nl;

        if (sscanf(line, "%lx-%lx %7s %lx %*s %*s%n", &start, &end, perms, &off,
                   &consumed) < 4)
            continue;
        if (perms[0] != 'r' || end <= start)
            continue;
        p = line + consumed;
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '\0' || *p == '\n')
            p = (char *)"";
        else if ((nl = strchr(p, '\n')) != NULL)
            *nl = '\0';
        if (anon_only && *p)
            continue;

        /* Clip to the caller's range so a sweep is bounded by construction. */
        if (rstart && end <= rstart)
            continue;
        if (rend && start >= rend)
            continue;
        if (rstart && start < rstart)
            start = (unsigned long)rstart;
        if (rend && end > rend)
            end = (unsigned long)rend;
        region_len = (ht_u64)(end - start);
        if (region_len > (ht_u64)max_region_mb * 1024ull * 1024ull)
            region_len = (ht_u64)max_region_mb * 1024ull * 1024ull;

        for (region_off = 0; region_off < region_len && hits < max_hits;) {
            size_t want = chunk;
            ssize_t got;
            size_t i = 0;

            if (now_ms() >= deadline) {
                truncated = true;
                break;
            }

            if ((ht_u64)want > region_len - region_off)
                want = (size_t)(region_len - region_off);
            got = hk_mem_read(&s->be, pid, (ht_u64)start + region_off, buf, want);
            if (got <= 0) {
                region_off += want; /* hole in the mapping: skip the chunk */
                continue;
            }
            scanned += (ht_u64)got;
            while (i + plen <= (size_t)got && hits < max_hits) {
                unsigned char *hit = memmem(buf + i, (size_t)got - i, pat, plen);
                unsigned long va;

                if (!hit)
                    break;
                va = start + (unsigned long)region_off + (unsigned long)(hit - buf);
                printf("%s{\"addr\":\"0x%016lx\",\"region\":\"0x%016lx-0x%016lx\","
                       "\"perms\":\"%s\",\"path\":\"",
                       comma ? "," : "", va, start, end, perms);
                json_put_string(p);
                fputs("\"}", stdout);
                comma = true;
                ++hits;
                i = (size_t)(hit - buf) + 1;
            }
            if ((size_t)got < want || want <= plen)
                break;
            region_off += (ht_u64)(want - (plen - 1)); /* keep the overlap */
        }
        if (truncated)
            break;
    }
    fclose(f);
    free(buf);
    printf("],\"scanned\":%" PRIu64 ",\"truncated\":%s}\n", scanned,
           truncated ? "true" : "false");
}

/*
 * Field report K-2: pulling a 1.5 MB library through the JSON protocol cost
 * hundreds of adb round trips. The agent is userspace, so it writes the bytes
 * itself and the client pulls a single file.
 */
static void cmd_filedump(struct agent *s, ht_u32 pid, ht_u64 addr, ht_u64 len,
                         const char *path)
{
    unsigned char *buf;
    const size_t chunk = 1024 * 1024; /* the driver's max_xfer */
    ht_u64 done = 0;
    int fd;
    int short_read = 0, werr = 0;

    if (!len || len > (ht_u64)512 * 1024 * 1024) {
        error_reply("dumpfile_len", EINVAL);
        return;
    }
    buf = malloc(chunk);
    if (!buf) {
        error_reply("dumpfile_alloc", ENOMEM);
        return;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        int e = errno;

        free(buf);
        error_reply("dumpfile_open", e);
        return;
    }
    while (done < len) {
        size_t want = chunk;
        ssize_t got;
        size_t off = 0;

        if ((ht_u64)want > len - done)
            want = (size_t)(len - done);
        got = hk_mem_read(&s->be, pid, addr + done, buf, want);
        if (got <= 0) {
            short_read = 1;
            break;
        }
        while (off < (size_t)got) {
            ssize_t n = write(fd, buf + off, (size_t)got - off);

            if (n < 0) {
                if (errno == EINTR)
                    continue;
                werr = errno;
                break;
            }
            if (n == 0) {
                werr = EIO;
                break;
            }
            off += (size_t)n;
        }
        done += (ht_u64)off;
        if (werr)
            break;
        if ((size_t)got < want) {
            short_read = 1;
            break;
        }
    }
    close(fd);
    free(buf);
    if (werr) {
        printf("{\"ok\":false,\"error\":\"dumpfile_write\",\"errno\":%d,"
               "\"written\":%" PRIu64 "}\n", werr, done);
        return;
    }
    printf("{\"ok\":true,\"pid\":%" PRIu32 ",\"addr\":\"0x%016" PRIx64
           "\",\"requested\":%" PRIu64 ",\"written\":%" PRIu64
           ",\"short\":%d,\"path\":\"",
           pid, (uint64_t)addr, len, done, short_read);
    json_put_string(path);
    fputs("\"}\n", stdout);
}

/* Raw mapping dump: unpacking work wants bytes on disk, not a rebuilt ELF. */
static void cmd_dumpmapping(struct agent *s, ht_u32 pid, ht_u64 addr, ht_u64 len,
                            const char *path)
{
    unsigned char *buf;
    const size_t chunk = AG_SCAN_CHUNK;
    ht_u64 done = 0;
    int fd, werr = 0;

    if (!len || len > (ht_u64)2 * 1024 * 1024 * 1024) {
        error_reply("dumpmapping_len", EINVAL);
        return;
    }
    buf = malloc(chunk);
    if (!buf) {
        error_reply("dumpmapping_alloc", ENOMEM);
        return;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        int e = errno;

        free(buf);
        error_reply("dumpmapping_open", e);
        return;
    }
    while (done < len) {
        size_t want = chunk;
        ssize_t got;
        size_t off = 0;

        if ((ht_u64)want > len - done)
            want = (size_t)(len - done);
        got = hk_mem_read(&s->be, pid, addr + done, buf, want);
        if (got <= 0)
            break; /* unmapped hole: the caller sees a short file */
        while (off < (size_t)got) {
            ssize_t n = write(fd, buf + off, (size_t)got - off);

            if (n < 0) {
                if (errno == EINTR)
                    continue;
                werr = errno;
                break;
            }
            if (n == 0) {
                werr = EIO;
                break;
            }
            off += (size_t)n;
        }
        done += (ht_u64)off;
        if (werr)
            break;
        if ((size_t)got < want)
            break;
    }
    close(fd);
    free(buf);
    if (werr) {
        printf("{\"ok\":false,\"error\":\"dumpmapping_write\",\"errno\":%d,"
               "\"written\":%" PRIu64 "}\n", werr, done);
        return;
    }
    printf("{\"ok\":true,\"pid\":%" PRIu32 ",\"addr\":\"0x%016" PRIx64
           "\",\"requested\":%" PRIu64 ",\"written\":%" PRIu64 ",\"path\":\"",
           pid, (uint64_t)addr, len, done);
    json_put_string(path);
    fputs("\"}\n", stdout);
}

/* "idx:mask:value" in hex, e.g. 2:0xffffffff:5 -> only when x2 == 5. */
static int ag_parse_pred(const char *text, struct hk_hook_spec *spec)
{
    unsigned idx = 0;
    unsigned long long mask = 0, value = 0;

    if (sscanf(text, "%u:%llx:%llx", &idx, &mask, &value) != 3)
        return -1;
    if (idx >= HT_REG_COUNT)
        return -1;
    spec->predicate = 1;
    spec->pred_idx = idx;
    spec->pred_mask = (ht_u64)mask;
    spec->pred_value = (ht_u64)value;
    return 0;
}

static void cmd_hook(struct agent *s, ht_u32 pid, ht_u64 addr, ht_u32 probe_id,
                     const char *action_arg, const char *pred_arg, int fp_args,
                     ht_u32 max_hits)
{
    struct hk_hook_spec spec = { .pid = pid, .addr = addr, .probe_id = probe_id,
                                 .action = HK_ACTION_LOG, .fp_args = (ht_u32)fp_args,
                                 .max_hits = max_hits };
    struct hk_hook_info info = { 0 };
    char err[128];

    if (action_arg) {
        if (strncmp(action_arg, "ret=", 4) == 0) {
            if (!hex64(action_arg + 4, &spec.retval)) {
                error_reply("hook_retval", EINVAL);
                return;
            }
            spec.action = HK_ACTION_RET;
        } else if (strcmp(action_arg, "log") != 0) {
            error_reply("hook_action", EINVAL);
            return;
        }
    }
    if (pred_arg && ag_parse_pred(pred_arg, &spec) < 0) {
        error_reply("hook_predicate", EINVAL);
        return;
    }
    if (hk_hook_add(&spec, &info, err, sizeof(err)) < 0) {
        printf("{\"ok\":false,\"error\":\"hook\",\"errno\":%d,\"detail\":\"%s\"}\n",
               errno, err);
        return;
    }
    printf("{\"ok\":true,\"probe\":%" PRIu32 ",\"pid\":%" PRIu32 ",\"addr\":\"0x%016" PRIx64
           "\",\"orig\":\"0x%08" PRIx32 "\",\"action\":\"%s\",\"retval\":\"0x%016" PRIx64
           "\",\"backend\":\"%s\",\"predicate\":%d,\"fp_args\":%u,\"max_hits\":%" PRIu32
           "}\n",
           info.probe_id, info.pid, (uint64_t)info.addr, info.orig, action_name(info.action),
           (uint64_t)info.retval, s->be.name, spec.predicate ? 1 : 0, info.fp_args,
           info.max_hits);
}

static void cmd_unhook(ht_u32 probe_id)
{
    struct hk_hook_info info;
    char err[128];

    if (hk_hook_remove(probe_id, &info, err, sizeof(err)) < 0) {
        printf("{\"ok\":false,\"error\":\"unhook\",\"errno\":%d,\"detail\":\"%s\"}\n",
               errno, err);
        return;
    }
    printf("{\"ok\":true,\"probe\":%" PRIu32 ",\"addr\":\"0x%016" PRIx64
           "\",\"hits\":" J64 ",\"restored\":\"0x%08" PRIx32 "\"}\n",
           info.probe_id, (uint64_t)info.addr, info.hits, info.orig);
}

static void cmd_hooks(void)
{
    struct hk_hook_info hooks[HT_PROBE_MAX];
    int n = hk_hook_list(hooks, (int)HT_PROBE_MAX), i;

    printf("{\"ok\":true,\"hooks\":[");
    for (i = 0; i < n; ++i)
        printf("%s{\"probe\":%" PRIu32 ",\"pid\":%" PRIu32 ",\"addr\":\"0x%016" PRIx64
               "\",\"orig\":\"0x%08" PRIx32 "\",\"action\":\"%s\",\"hits\":" J64
               ",\"armed\":%s,\"filtered\":" J64 ",\"max_hits\":%" PRIu32
               ",\"fp_args\":%" PRIu32 ",\"rearm_fail\":%" PRIu32 "}",
               i ? "," : "", hooks[i].probe_id, hooks[i].pid, (uint64_t)hooks[i].addr,
               hooks[i].orig, action_name(hooks[i].action), hooks[i].hits,
               json_bool(hooks[i].armed), hooks[i].filtered, hooks[i].max_hits,
               hooks[i].fp_args, hooks[i].rearm_fail);
    fputs("]}\n", stdout);
}

static void cmd_hits(ht_u32 max, ht_u32 wait_ms)
{
    struct hk_hit *hits;
    int n = 0, i;
    ht_u64 deadline_ms = 0;

    if (!max || max > 256)
        max = 256;
    hits = calloc(max, sizeof(*hits));
    if (!hits) {
        error_reply("hits_alloc", ENOMEM);
        return;
    }
    if (wait_ms) {
        struct timespec ts;

        if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
            deadline_ms = (ht_u64)ts.tv_sec * 1000u + (ht_u64)ts.tv_nsec / 1000000u +
                          wait_ms;
    }
    /*
     * Keep collecting until N hits arrived or the caller's window expires.
     * hk_hits_drain() itself only guarantees "at least one", so a single call
     * used to return after the first hit and made a live hook look like it
     * fired once.
     */
    for (;;) {
        int got;
        int slice = 0;

        if (n >= (int)max)
            break;
        if (wait_ms) {
            struct timespec ts;
            ht_u64 now_ms;

            if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
                break;
            now_ms = (ht_u64)ts.tv_sec * 1000u + (ht_u64)ts.tv_nsec / 1000000u;
            if (now_ms >= deadline_ms)
                break;
            slice = (int)(deadline_ms - now_ms);
            if (slice > 1000)
                slice = 1000;
        }
        got = hk_hits_drain(hits + n, (int)max - n, slice);
        if (got > 0) {
            n += got;
            if (!wait_ms)
                break;
            continue;
        }
        if (!wait_ms)
            break;
    }
    printf("{\"ok\":true,\"dropped\":" J64 ",\"hits\":[", hk_hits_dropped());
    for (i = 0; i < n; ++i) {
        const struct hk_hit *h = &hits[i];

        printf("%s{\"probe\":%" PRIu32 ",\"pid\":%" PRIu32 ",\"tid\":%" PRIu32
               ",\"mono_ns\":" J64 ",\"action\":\"%s\",\"retval\":\"0x%016" PRIx64
               "\",\"pc\":\"0x%016" PRIx64 "\",\"lr\":\"0x%016" PRIx64
               "\",\"sp\":\"0x%016" PRIx64 "\",\"skipped\":%s",
               i ? "," : "", h->probe_id, h->pid, h->tid, h->mono_ns, action_name(h->action),
               (uint64_t)h->retval, (uint64_t)h->regs.pc, (uint64_t)h->regs.lr,
               (uint64_t)h->regs.sp,
               json_bool((h->regs.flags & HT_REGS_F_SKIPPED) != 0));
        for (ht_u32 r = 0; r < h->regs.nregs && r < HT_REG_COUNT; ++r)
            printf(",\"x%" PRIu32 "\":\"0x%016" PRIx64 "\"", r, (uint64_t)h->regs.x[r]);
        fputc('}', stdout);
    }
    fputs("]}\n", stdout);
    free(hits);
}

/* ------------------------------------------------ symbols and capture (2.1) */

/* Resolve a module path from the target's own maps: first suffix match wins. */
static int ag_module_path(ht_u32 pid, const char *needle, char *out, size_t outlen)
{
    char path[64], line[512];
    FILE *f;
    int found = -1;

    snprintf(path, sizeof(path), "/proc/%u/maps", pid);
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        char *p = strchr(line, '/');
        char *nl;
        size_t plen, nlen;

        if (!p)
            continue;
        nl = strchr(p, '\n');
        if (nl)
            *nl = '\0';
        plen = strlen(p);
        nlen = strlen(needle);
        if (plen < nlen || strcmp(p + plen - nlen, needle) != 0)
            continue;
        if (plen >= outlen)
            continue;
        memcpy(out, p, plen + 1);
        found = 0;
        break;
    }
    fclose(f);
    return found;
}

static void cmd_sym(ht_u32 pid, const char *module, const char *name)
{
    struct hong_elf_symbol sym;
    char path[512];

    if (strchr(module, '/')) {
        snprintf(path, sizeof(path), "%s", module);
    } else if (ag_module_path(pid, module, path, sizeof(path)) < 0) {
        error_reply("sym_module", ENOENT);
        return;
    }
    if (hong_elf_lookup(path, name, &sym) < 0) {
        error_reply("sym_lookup", errno);
        return;
    }
    printf("{\"ok\":true,\"module\":\"");
    json_put_string(path);
    printf("\",\"symbol\":\"");
    json_put_string(sym.name);
    printf("\",\"offset\":\"0x%016" PRIx64 "\",\"size\":%" PRIu64 ",\"type\":%u}\n",
           (uint64_t)sym.value, (uint64_t)sym.size, sym.type);
}

static void cmd_symbols(ht_u32 pid, const char *module, const char *filter)
{
    struct hong_elf_symbol *list;
    char path[512];
    const size_t cap = 512;
    int n, i;

    if (strchr(module, '/'))
        snprintf(path, sizeof(path), "%s", module);
    else if (ag_module_path(pid, module, path, sizeof(path)) < 0) {
        error_reply("symbols_module", ENOENT);
        return;
    }
    list = calloc(cap, sizeof(*list));
    if (!list) {
        error_reply("symbols_alloc", ENOMEM);
        return;
    }
    n = hong_elf_list(path, filter, list, cap);
    if (n < 0) {
        int e = errno;

        free(list);
        error_reply("symbols", e);
        return;
    }
    printf("{\"ok\":true,\"module\":\"");
    json_put_string(path);
    printf("\",\"symbols\":[");
    for (i = 0; i < n; ++i) {
        printf("%s{\"name\":\"", i ? "," : "");
        json_put_string(list[i].name);
        printf("\",\"offset\":\"0x%016" PRIx64 "\",\"size\":%" PRIu64 ",\"type\":%u}",
               (uint64_t)list[i].value, (uint64_t)list[i].size, list[i].type);
    }
    fputs("]}\n", stdout);
    free(list);
}

static void cmd_sniff(const char *iface, ht_u32 seconds, const char *path, ht_u32 maxpkts)
{
    struct hong_sniff_result res;

    if (hong_sniff_capture(iface, seconds, path, maxpkts, &res) < 0) {
        error_reply("sniff", errno);
        return;
    }
    printf("{\"ok\":true,\"iface\":\"");
    json_put_string(iface);
    printf("\",\"path\":\"");
    json_put_string(path);
    printf("\",\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"dropped\":%" PRIu64 "}\n",
           res.packets, res.bytes, res.dropped);
}

static void cmd_backend(struct agent *s, bool tracing)
{
    struct ht_probe_stats ps = { 0 };

    if (s->be.drv >= 0)
        (void)ht_probe_stats(s->be.drv, &ps);
    printf("{\"ok\":true,\"backend\":\"%s\",\"arch\":\"%s\",\"tracing\":%s,"
           "\"driver_bp\":%" PRIu32 ",\"driver_hits\":" J64 "}\n",
           s->be.name, hk_arch_name(), json_bool(tracing), ps.armed, ps.hits);
}

/* ------------------------------------------------------- stealth (ABI 2.1) */

#define AG_PRIV_NODE "/data/local/tmp/.hongtrace"

/*
 * Once HT_STEALTH_NODE removed the public node, a restarted agent needs its own
 * device node. The misc major is fixed at 10 and the driver publishes its minor.
 */
static bool ag_private_node(ht_u32 minor)
{
    unlink(AG_PRIV_NODE);
    if (mknod(AG_PRIV_NODE, S_IFCHR | 0600, makedev(10, minor)) < 0)
        return false;
    (void)chmod(AG_PRIV_NODE, 0600);
    return true;
}

static int ag_open_driver(struct agent *s)
{
    static const char *const paths[] = { AG_PRIV_NODE, HT_DEVICE_PATH, "/dev/.hongtrace" };
    size_t i;
    int last = ENOENT;

    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        int e;

        s->drv = ht_open(paths[i], O_RDWR, 1);
        if (s->drv >= 0)
            return 0;
        e = errno;
        /* EBUSY is definitive: the device exists but another reader holds it.
         * A later ENOENT from the next candidate must not mask it. */
        if (e == EBUSY || last != EBUSY)
            last = e;
    }
    s->drv_errno = last;
    return -1;
}

/*
 * "No driver" and "driver already has a reader" are completely different
 * problems; reporting both as no_driver cost a debugging session. The read slot
 * is exclusive by design, so a concurrent sniff/scan can block a later command.
 */
static void ag_driver_error(const struct agent *s, const char *what)
{
    char name[48];

    if (s->drv_errno == EBUSY) {
        snprintf(name, sizeof(name), "%s_busy", what);
        error_reply(name, EBUSY);
        return;
    }
    error_reply(what, s->drv_errno ? s->drv_errno : ENODEV);
}

static void cmd_stealth(struct agent *s, const char *set_text, const char *clear_text)
{
    struct ht_stealth_request req = { 0 };
    struct ht_info info;

    if (s->drv < 0) {
        ag_driver_error(s, "stealth_driver");
        return;
    }
    if (set_text && !ag_parse_stealth(set_text, &req.set)) {
        error_reply("stealth_mask", EINVAL);
        return;
    }
    if (clear_text && !ag_parse_stealth(clear_text, &req.clear)) {
        error_reply("stealth_mask", EINVAL);
        return;
    }
    /*
     * Give ourselves a private node before the public one disappears, so a
     * restarted agent (and the PC client through it) keeps working.
     */
    if ((req.set & HT_STEALTH_NODE) && ht_get_info(s->drv, &info) == 0 && info.misc_minor)
        (void)ag_private_node(info.misc_minor);
    if (ht_stealth_ctl(s->drv, &req) < 0) {
        error_reply("stealth", errno);
        return;
    }
    printf("{\"ok\":true,\"status\":%" PRIu32 ",\"caps\":%" PRIu32 ",\"minor\":%" PRIu32
           ",\"private\":\"%s\"}\n",
           req.status, req.caps, req.misc_minor, AG_PRIV_NODE);
}

static void cmd_ksym(struct agent *s, const char *symbol)
{
    ht_u64 addr = 0;

    if (s->drv < 0) {
        ag_driver_error(s, "ksym_driver");
        return;
    }
    if (ht_resolve_kernel(s->drv, symbol, &addr) < 0) {
        error_reply("ksym", errno);
        return;
    }
    printf("{\"ok\":true,\"symbol\":\"");
    json_put_string(symbol);
    printf("\",\"addr\":\"0x%016" PRIx64 "\"}\n", (uint64_t)addr);
}

static void cmd_hidemap(struct agent *s, const char *suffix, int action)
{
    ht_u32 count = 0;

    if (s->drv < 0) {
        ag_driver_error(s, "hidemap_driver");
        return;
    }
    if (ht_hide_map(s->drv, suffix, action, &count) < 0) {
        error_reply("hidemap", errno);
        return;
    }
    printf("{\"ok\":true,\"count\":%" PRIu32 "}\n", count);
}

static void cmd_rename(struct agent *s, const char *name)
{
    struct ht_rename_request req = { 0 };
    size_t len = strlen(name);

    if (s->drv < 0) {
        ag_driver_error(s, "rename_driver");
        return;
    }
    if (!len || len >= sizeof(req.name)) {
        error_reply("rename_name", EINVAL);
        return;
    }
    memcpy(req.name, name, len);
    if (ioctl(s->drv, HT_IOC_RENAME, &req) < 0) {
        error_reply("rename", errno);
        return;
    }
    printf("{\"ok\":true,\"name\":\"");
    json_put_string(name);
    fputs("\"}\n", stdout);
}

/* 1 line, 0 closed, -1 malformed/oversized (reject and close). */
static int request(char buf[REQUEST_MAX + 1])
{
    size_t n = 0;
    int c;

    while (!stopping && (c = fgetc(stdin)) != EOF) {
        if (c == '\n') {
            if (n && buf[n - 1] == '\r')
                --n;
            if (memchr(buf, '\r', n))
                return -1;
            buf[n] = '\0';
            return 1;
        }
        if (n == REQUEST_MAX || ((c < ' ' || c > '~') && c != '\t' && c != '\r'))
            return -1;
        buf[n++] = (char)c;
    }
    return n && !stopping ? -1 : 0;
}

static bool dispatch(struct agent *s, char *line, bool tracing)
{
    char *arg[MAX_ARGS] = { 0 }, *save = NULL, *word;
    size_t n = 0;
    ht_u32 a = 0, b = 0, c = 0;
    ht_u64 addr = 0;

    for (word = strtok_r(line, " \t", &save); word; word = strtok_r(NULL, " \t", &save)) {
        if (n == MAX_ARGS)
            goto invalid;
        arg[n++] = word;
    }
    if (!n)
        goto invalid;
    if (s->demo && strcmp(arg[0], "info") && strcmp(arg[0], "stats") &&
        strcmp(arg[0], "backend") && strcmp(arg[0], "start") &&
        strcmp(arg[0], "read") && strcmp(arg[0], "stop") && strcmp(arg[0], "quit")) {
        error_reply("demo_only", EOPNOTSUPP);
        return true;
    }

    if (n == 1 && !strcmp(arg[0], "info")) {
        query(s, false);
    } else if (n == 1 && !strcmp(arg[0], "stats")) {
        query(s, true);
    } else if (n == 1 && !strcmp(arg[0], "backend")) {
        cmd_backend(s, tracing);
    } else if (n <= 3 && !strcmp(arg[0], "stealth")) {
        cmd_stealth(s, n >= 2 ? arg[1] : NULL, n == 3 ? arg[2] : NULL);
    } else if (n == 2 && !strcmp(arg[0], "ksym")) {
        cmd_ksym(s, arg[1]);
    } else if (n == 2 && !strcmp(arg[0], "hidemap")) {
        cmd_hidemap(s, arg[1], 1);
    } else if (n == 2 && !strcmp(arg[0], "rename")) {
        cmd_rename(s, arg[1]);
    } else if (n == 4 && !strcmp(arg[0], "sym")) {
        if (!number(arg[1], UINT32_MAX, &a) || !a)
            goto invalid;
        cmd_sym(a, arg[2], arg[3]);
    } else if (n >= 3 && n <= 4 && !strcmp(arg[0], "symbols")) {
        if (!number(arg[1], UINT32_MAX, &a) || !a)
            goto invalid;
        cmd_symbols(a, arg[2], n == 4 ? arg[3] : NULL);
    } else if (n >= 3 && n <= 5 && !strcmp(arg[0], "sniff")) {
        if (!number(arg[2], 3600, &b) || !b)
            goto invalid;
        if (n == 5 && !number(arg[4], 1000000, &c))
            goto invalid;
        cmd_sniff(arg[1], b, arg[3], n == 5 ? c : 0);
    } else if (n >= 3 && n <= 6 && !strcmp(arg[0], "scan")) {
        /* scan PID HEXPAT [N] [--mb M] [--ms T] [--anon] [--range S-L] */
        bool anon = false;
        ht_u64 rstart = 0, rend = 0;
        ht_u32 budget = 0, mb = 0;

        if (!number(arg[1], UINT32_MAX, &a) || !a)
            goto invalid;
        for (size_t k = 3; k < n; ++k) {
            const char *o = arg[k];

            if (!strcmp(o, "--anon")) {
                anon = true;
            } else if (!strcmp(o, "--mb")) {
                if (k + 1 >= n || !number(arg[++k], 4096, &mb))
                    goto invalid;
            } else if (!strcmp(o, "--ms")) {
                if (k + 1 >= n || !number(arg[++k], 60000, &budget))
                    goto invalid;
            } else if (!strcmp(o, "--range")) {
                unsigned long long s_v = 0, len_v = 0;

                /* Same START-LENGTH syntax as hongctl. */
                if (k + 1 >= n || sscanf(arg[++k], "%llx-%llx", &s_v, &len_v) != 2)
                    goto invalid;
                if (s_v > UINT64_MAX - len_v)
                    goto invalid;
                rstart = (ht_u64)s_v;
                rend = (ht_u64)(s_v + len_v);
            } else if (!number(o, AG_SCAN_MAX_HITS, &b)) {
                /* Unknown option or a non-numeric MAX_HITS. */
                goto invalid;
            }
        }
        cmd_scan(s, a, arg[2], b, mb, anon, rstart, rend, budget);
    } else if (n == 5 && !strcmp(arg[0], "dumpmapping")) {
        ht_u64 len = 0;

        if (!number(arg[1], UINT32_MAX, &a) || !a || !hex64(arg[2], &addr) ||
            !hex64(arg[3], &len) || !len)
            goto invalid;
        cmd_dumpmapping(s, a, addr, len, arg[4]);
    } else if (n <= 2 && !strcmp(arg[0], "unhidemap")) {
        cmd_hidemap(s, n == 2 ? arg[1] : NULL, n == 2 ? 2 : 0);
    } else if (n == 3 && !strcmp(arg[0], "start")) {
        bool tagged = strcmp(arg[1], "*") != 0;

        if ((tagged && !number(arg[1], UINT32_MAX, &a)) ||
            !number(arg[2], HT_HEARTBEAT_MAX_MS, &b) || (b && b < HT_HEARTBEAT_MIN_MS))
            goto invalid;
        start_task(s, tagged, a, b);
    } else if (n == 3 && !strcmp(arg[0], "read")) {
        if (!number(arg[1], HT_BATCH_MAX, &a) || !a || !number(arg[2], MAX_WAIT_MS, &b))
            goto invalid;
        read_task(s, a, b);
    } else if (n == 1 && !strcmp(arg[0], "stop")) {
        stop_task(s);
        fputs("{\"ok\":true,\"active\":false,\"session\":", stdout);
        counters(s);
        fputs("}\n", stdout);
    } else if (n == 1 && !strcmp(arg[0], "ps")) {
        cmd_ps(NULL);
    } else if (n == 2 && !strcmp(arg[0], "ps")) {
        cmd_ps(arg[1]);
    } else if (n >= 2 && !strcmp(arg[0], "maps")) {
        if (!number(arg[1], UINT32_MAX, &a) || !a)
            goto invalid;
        cmd_maps(a, n == 3 ? arg[2] : NULL);
    } else if (n == 4 && !strcmp(arg[0], "mem")) {
        if (!number(arg[1], UINT32_MAX, &a) || !a || !hex64(arg[2], &addr) ||
            !number(arg[3], HT_MEM_XFER_MAX, &b) || !b)
            goto invalid;
        cmd_mem(s, a, addr, b);
    } else if (n == 4 && !strcmp(arg[0], "wmem")) {
        /* Do not implicitly authorize code writes or unjournaled writes over RPC. */
        error_reply("wmem_disabled", EOPNOTSUPP);
    } else if (n >= 3 && !strcmp(arg[0], "hook")) {
        /* hook PID ADDR [PROBE_ID] [log|ret=HEX] [--pred I:M:V] [--fp] [--max N] */
        const char *action = NULL, *pred = NULL;
        ht_u32 spec_max = 0, spec_id = 0, b_ignored = 0;
        int fp = 0, have_action = 0;

        if (!number(arg[1], UINT32_MAX, &a) || !a || !hex64(arg[2], &addr))
            goto invalid;
        for (size_t k = 3; k < n; ++k) {
            const char *o = arg[k];

            if (!strcmp(o, "--fp")) {
                fp = 1;
            } else if (!strcmp(o, "--pred")) {
                if (k + 1 >= n)
                    goto invalid;
                pred = arg[++k];
            } else if (!strcmp(o, "--max")) {
                if (k + 1 >= n || !number(arg[++k], 1000000, &b_ignored))
                    goto invalid;
                spec_max = b_ignored;
            } else if (!spec_id && number(o, HT_PROBE_MAX, &b) && b) {
                spec_id = b; /* explicit probe id */
            } else if (!have_action) {
                action = o; /* "log" or "ret=HEX" */
                have_action = 1;
            } else {
                goto invalid;
            }
        }
        cmd_hook(s, a, addr, spec_id, action, pred, fp, spec_max);
    } else if (n == 5 && !strcmp(arg[0], "dumpfile")) {
        ht_u64 len = 0;

        if (!number(arg[1], UINT32_MAX, &a) || !a || !hex64(arg[2], &addr) ||
            !hex64(arg[3], &len) || !len)
            goto invalid;
        cmd_filedump(s, a, addr, len, arg[4]);
    } else if (n == 2 && !strcmp(arg[0], "unhook")) {
        if (!number(arg[1], HT_PROBE_MAX, &a) || !a)
            goto invalid;
        cmd_unhook(a);
    } else if (n == 1 && !strcmp(arg[0], "hooks")) {
        cmd_hooks();
    } else if (n == 2 && !strcmp(arg[0], "attach")) {
        char err[128];

        if (!number(arg[1], UINT32_MAX, &a) || !a)
            goto invalid;
        if (hk_attach_pid(a, err, sizeof(err)) < 0) {
            printf("{\"ok\":false,\"error\":\"attach\",\"errno\":%d,\"detail\":\"%s\"}\n",
                   errno, err);
        } else {
            printf("{\"ok\":true,\"attached\":%" PRIu32 "}\n", a);
        }
    } else if (n >= 1 && n <= 3 && !strcmp(arg[0], "hits")) {
        if ((n >= 2 && !number(arg[1], 256, &a)) || (n == 3 && !number(arg[2], MAX_WAIT_MS, &c)))
            goto invalid;
        cmd_hits(n >= 2 ? a : 256, n == 3 ? c : 0);
    } else if (n == 1 && !strcmp(arg[0], "quit")) {
        stop_task(s);
        puts("{\"ok\":true}");
        return false;
    } else {
        goto invalid;
    }
    return true;

invalid:
    error_reply("invalid_command", EINVAL);
    return true;
}

int main(int argc, char **argv)
{
    struct agent s;
    struct sigaction act = { 0 };
    char line[REQUEST_MAX + 1];
    char err[128];
    bool tracing = false;
    int rc = 0;

    memset(&s, 0, sizeof(s));
    s.be.drv = s.drv = -1;
    if (argc == 2 && !strcmp(argv[1], "--demo"))
        s.demo = true;
    else if (argc != 1) {
        fprintf(stderr, "usage: hong-agent [--demo]\n");
        return 2;
    }

    if (s.demo) {
        s.be.name = "demo";
    } else {
        if (hk_backend_open(&s.be) < 0) {
            error_reply("backend", errno);
            return 1;
        }
        s.drv = s.be.drv;
        if (s.drv < 0 && ag_open_driver(&s) == 0) {
            /* The public node may already be hidden by an earlier session. */
            s.be.drv = s.drv;
            s.be.bp_via_driver = 1;
            s.be.name = "driver";
        }
        tracing = hk_tracer_start(&s.be, err, sizeof(err)) == 0;
        if (!tracing)
            fprintf(stderr, "hong-agent: tracer unavailable: %s\n", err);
    }

    act.sa_handler = on_signal;
    sigemptyset(&act.sa_mask);
    if (sigaction(SIGTERM, &act, NULL) < 0 || sigaction(SIGINT, &act, NULL) < 0 ||
        sigaction(SIGHUP, &act, NULL) < 0 || signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        perror("signal");
        return 1;
    }
    while (!stopping) {
        bool keep;
        int result = request(line);

        if (result <= 0) {
            if (result < 0) {
                error_reply("bad_frame", EINVAL);
                (void)fflush(stdout);
                rc = 2;
            }
            break;
        }
        keep = dispatch(&s, line, tracing);
        if (fflush(stdout) == EOF || !keep)
            break;
    }
    stop_task(&s);
    if (!s.demo) {
        hk_tracer_stop(); /* restores every BRK before the fd can be torn down */
        if (s.drv >= 0 && s.drv != s.be.drv)
            close(s.drv);
        hk_backend_close(&s.be);
    }
    return rc;
}