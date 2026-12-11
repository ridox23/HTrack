/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef HONGTRACE_UAPI_H
#define HONGTRACE_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/stddef.h>
#include <linux/types.h>
typedef __u8 ht_u8;
typedef __u32 ht_u32;
typedef __u64 ht_u64;
#else
#include <stddef.h>
#include <stdint.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/ioctl.h>
#endif
typedef uint8_t ht_u8;
typedef uint32_t ht_u32;
typedef uint64_t ht_u64;
#endif

/*
 * HongTrace ABI 2.4
 *
 * 2.0 changed the record stride (40 -> 144 bytes) and moved the major version.
 * 2.1 added the stealth knobs. 2.2 makes sessions first class: every open fd
 * owns its ring, probes, filter, heartbeat and statistics, and adds the
 * export-safe primitives (ENUM_VMA / SCAN / READV / GET_CLOCKS), explicit
 * partial-transfer semantics, per-probe statistics and a write journal.
 * 2.4 is additive only: no existing struct changed and no existing ioctl
 * number moved, so a 2.3 client keeps working against a 2.4 kernel and a 2.4
 * client degrades cleanly (check HT_FEATURE_* before using the new calls).
 * What it adds is throughput, not capability:
 *   - HT_IOC_EMIT_EVENTS: up to HT_BATCH_MAX probe hits in one ioctl instead
 *     of one ioctl per hit (the 2.3 path cost a syscall per event);
 *   - HT_IOC_RING_MAP / HT_IOC_RING_CONSUME: the ring is readable through
 *     mmap(), so consuming events costs no copy; the kernel still owns the
 *     ring and advances it, user space can only read;
 *   - HT_FEATURE_XFER_FAST: transfers of <= HT_XFER_FAST bytes no longer
 *     allocate the 4 KiB bounce buffer (this is the rearm path of every
 *     breakpoint hit, so it is on the hot path of every probe).
 */

#define HT_DEVICE_PATH "/dev/hongtrace"
#define HT_ABI_MAJOR 2u
#define HT_ABI_MINOR 4u

#define HT_BATCH_MAX 64u
#define HT_HEARTBEAT_MIN_MS 50u
#define HT_HEARTBEAT_MAX_MS 60000u

#define HT_FEATURE_MARKERS    (1u << 0)
#define HT_FEATURE_STATS      (1u << 1)
#define HT_FEATURE_HEARTBEAT  (1u << 2)
#define HT_FEATURE_SNAPSHOT   (1u << 3)
#define HT_FEATURE_TAG_FILTER (1u << 4)
#define HT_FEATURE_PROCESS_MEM (1u << 5)
#define HT_FEATURE_SOFT_BP     (1u << 6)
#define HT_FEATURE_KPROBE      (1u << 7)
#define HT_FEATURE_EVENT_INJECT (1u << 8)
#define HT_FEATURE_UPROBE      (1u << 9) /* reserved: not exported by GKI */
#define HT_FEATURE_STEALTH     (1u << 10)
#define HT_FEATURE_KRESOLVE    (1u << 11)
#define HT_FEATURE_MAP_HIDE    (1u << 12)
/* 2.2 */
#define HT_FEATURE_ENUM_VMA    (1u << 13) /* lossless mapping enumeration */
#define HT_FEATURE_SCAN        (1u << 14) /* pattern search inside the kernel */
#define HT_FEATURE_READV       (1u << 15) /* several ranges per ioctl */
#define HT_FEATURE_CLOCKS      (1u << 16) /* one-instant mono/real sample */
#define HT_FEATURE_KRETPROBE   (1u << 17) /* return probes (register_kretprobe) */
#define HT_FEATURE_WRITE_JOURNAL (1u << 18) /* reversible writes */
#define HT_FEATURE_PER_PROBE_STATS (1u << 19)
#define HT_FEATURE_SESSIONS    (1u << 20) /* per-open ring/probes/stats */
#define HT_FEATURE_SELFTEST    (1u << 21)
#define HT_FEATURE_LOST_EVENT (1u << 22)
/* 2.4 */
#define HT_FEATURE_EMIT_BATCH (1u << 23) /* HT_IOC_EMIT_EVENTS */
#define HT_FEATURE_RING_MAP   (1u << 24) /* mmap() the ring, consume without copy */
#define HT_FEATURE_XFER_FAST  (1u << 25) /* <= HT_XFER_FAST bytes skip the bounce buffer */

#define HT_EVENT_MARKER     1u
#define HT_EVENT_HEARTBEAT  2u
#define HT_EVENT_PROBE_HIT  3u
#define HT_EVENT_KPROBE_HIT 4u
/* 2.2: the ring dropped records; value = lost count, tid = ring capacity */
#define HT_EVENT_LOST       5u

/* Ceilings both sides can rely on; the real limits come from HT_IOC_GET_INFO. */
#define HT_RING_CAPACITY 8192u
#define HT_MEM_XFER_MAX (1024u * 1024u)
#define HT_MEM_CHUNK 4096u
/*
 * 2.4: at or below this size a transfer is copied straight from a stack
 * buffer. A breakpoint rearm is 4 bytes, so this is the difference between
 * kmalloc(4096)+kfree and not doing it, on every single hit.
 */
#define HT_XFER_FAST 32u
#define HT_PROBE_MAX 64u
#define HT_PATH_MAX 192u
#define HT_SYMBOL_MAX 64u
#define HT_REG_COUNT 8u
#define HT_HIDE_MAX 8u
#define HT_HIDE_SUFFIX_MAX 96u
#define HT_VMA_MAX 16u          /* entries per HT_IOC_ENUM_VMA call */
#define HT_SCAN_HIT_MAX 64u     /* hits per HT_IOC_SCAN call */
#define HT_SCAN_PATTERN_MAX 64u /* pattern bytes (wildcards cost one mask byte) */
#define HT_READV_MAX 8u         /* ranges per HT_IOC_READV call */
#define HT_JOURNAL_MAX 64u      /* reversible writes tracked per session */
#define HT_JOURNAL_BYTES 64u    /* original bytes saved per journal entry */

/* ht_mem_request.flags */
#define HT_MEM_F_READ   (1u << 0)
#define HT_MEM_F_WRITE  (1u << 1)
#define HT_MEM_F_FORCE  (1u << 2)
/* 2.2: writing executable memory requires this explicit opt-in. */
#define HT_MEM_F_ALLOW_CODE (1u << 3)
/* 2.2: do not journal this write (the caller accepts it as permanent). */
#define HT_MEM_F_NO_JOURNAL (1u << 4)

/* ht_mem_request.stop: why a transfer ended early (0 = complete). */
#define HT_STOP_COMPLETE 0u
#define HT_STOP_HOLE     1u /* unmapped hole inside the requested range */
#define HT_STOP_VMA_END  2u /* reached the end of the mapping */
#define HT_STOP_USER     3u /* copy_to_user/copy_from_user failed */

/* ht_bp_request.flags */
#define HT_BP_F_ARM   (1u << 0)
#define HT_BP_F_KEEP  (1u << 1)
#define HT_KP_F_ENTRY  (1u << 0)
#define HT_KP_F_RETURN (1u << 1)
/* 2.2: HT_IOC_KPROBE_ATTACH may name an address instead of a symbol. */
#define HT_KP_F_BY_ADDR (1u << 2)

/* Register sets captured by a probe (ht_regs.x[] holds the eight values). */
#define HT_REGSET_GPR0   0u /* x0..x7   (arguments, default) */
#define HT_REGSET_GPR8   1u /* x8..x15  (indirect result, temporaries) */
#define HT_REGSET_CALLEE 2u /* x19..x26 (callee saved) */
#define HT_REGSET_FP0    3u /* v0..v7 as raw u64: user probes only */

/* ht_regs.flags */
#define HT_REGS_F_PROBE   (1u << 0)
#define HT_REGS_F_SKIPPED (1u << 1)
#define HT_REGS_F_RETURN  (1u << 2) /* values captured at function return */

/* ht_kprobe_request.flags extras */
#define HT_KP_F_PREDICATE (1u << 3) /* only emit when the predicate matches */

/* Reversible write journal (per session, newest last in the ring). */
#define HT_JOURNAL_F_EMPTY 0u
#define HT_JOURNAL_F_USED  1u

struct ht_marker {
    ht_u64 value;
    ht_u32 tag;
    ht_u32 reserved;
};

struct ht_regs {
    ht_u64 pc;
    ht_u64 lr;
    ht_u64 sp;
    ht_u64 x[HT_REG_COUNT];
    ht_u32 nregs;
    ht_u32 flags;
    ht_u32 reg_set; /* HT_REGSET_*: what the eight x[] slots hold */
    ht_u32 reserved;
};

struct ht_event {
    ht_u64 sequence;
    ht_u64 monotonic_ns;
    ht_u64 value;
    ht_u32 type;
    ht_u32 tag;
    ht_u32 pid;
    ht_u32 tid;
    ht_u32 probe_id;
    ht_u32 flags;
    union {
        struct ht_regs regs;
        ht_u64 raw[12];
    } u;
};

struct ht_info {
    ht_u32 abi_major;
    ht_u32 abi_minor;
    ht_u32 features;
    ht_u32 ring_capacity;
    ht_u32 max_batch;
    ht_u32 event_size;
    ht_u32 marker_size;
    ht_u32 misc_minor;
    /* ABI 2.2: limits a client must not hardcode. */
    ht_u32 page_size;
    ht_u32 max_xfer;   /* bytes per mem/readv range */
    ht_u32 max_chunk;  /* internal bounce buffer */
    ht_u32 ring_count; /* events currently queued in this session */
    ht_u64 owner_pid;  /* tgid that opened this fd */
    ht_u64 build_id;   /* module build fingerprint, for mismatch detection */
    ht_u32 max_vma;    /* entries per ENUM_VMA call */
    ht_u32 max_hits;   /* hits per SCAN call */
};

struct ht_stats {
    ht_u64 attempted;
    ht_u64 dropped;
    ht_u64 delivered;
    ht_u32 queued;
    ht_u32 reserved;
};

struct ht_heartbeat {
    ht_u32 period_ms;
    ht_u32 reserved;
};

struct ht_snapshot {
    ht_u64 monotonic_ns;
    ht_u64 next_sequence;
    ht_u64 attempted;
    ht_u64 dropped;
    ht_u64 delivered;
    ht_u64 filtered;
    ht_u32 queued;
    ht_u32 high_watermark;
};

struct ht_marker_filter {
    ht_u32 mask;
    ht_u32 value;
};

/*
 * Cross-process memory transfer. len is capped by HT_IOC_GET_INFO.max_xfer.
 * On a short transfer stop tells the caller why, and fault_addr names the first
 * address that could not be moved (0 when the range simply ended).
 */
struct ht_mem_request {
    ht_u32 pid;
    ht_u32 len;
    ht_u64 remote_addr;
    ht_u64 user_buf;
    ht_u32 flags;
    ht_u32 granted;
    ht_u64 reserved;
    /* 2.2 */
    ht_u32 stop;      /* out: HT_STOP_* */
    ht_u32 code_write;/* out: explicit code-write permission was used */
    ht_u64 fault_addr;/* out: first address not transferred, or 0 */
};

struct ht_bp_request {
    ht_u32 pid;
    ht_u32 probe_id;
    ht_u64 addr;
    ht_u64 file_offset;
    ht_u32 flags;
    ht_u32 orig_insn;
    ht_u32 hits;
    /* 2.3: in: auto-disarm after this many hits (0 = unlimited). Keeping a BRK in
     * the target for as short a time as possible is what limits self-check
     * exposure, see docs/STEALTH.md. */
    ht_u32 max_hits;
    char path[HT_PATH_MAX];
    ht_u32 armed;
    ht_u32 errcode;
    /* per-slot counters, so a hot probe is identifiable */
    ht_u32 filtered;
    ht_u32 dropped;
    ht_u32 auto_disarmed; /* out: 1 when max_hits retired this probe */
};

struct ht_bp_info {
    ht_u32 probe_id;
    ht_u32 pid;
    ht_u32 flags;
    ht_u32 orig_insn;
    ht_u64 addr;
    ht_u64 hits;
    ht_u32 filtered;
    ht_u32 dropped;
};

struct ht_bp_list {
    ht_u32 count;
    ht_u32 reserved;
    struct ht_bp_info slot[HT_PROBE_MAX];
};

struct ht_kprobe_request {
    ht_u32 probe_id;
    ht_u32 pid;
    ht_u32 flags;
    ht_u32 hits;
    char symbol[HT_SYMBOL_MAX];
    ht_u64 kaddr;
    /* 2.2 */
    ht_u32 reg_set;    /* HT_REGSET_GPR0/GPR8/CALLEE */
    ht_u32 predicate;  /* 1 = only emit when (x[pred_idx] & pred_mask) == pred_value */
    ht_u32 pred_idx;
    ht_u32 pred_mask;
    ht_u64 pred_value;
    ht_u32 sample_n;   /* 1 = every hit, N = every Nth */
    ht_u32 max_hits;   /* 0 = unlimited; auto-detach when reached */
    ht_u32 filtered;   /* out */
    ht_u32 dropped;    /* out */
    ht_u32 misses;     /* out: kretprobe entry/return pairing losses */
    ht_u32 reserved2;
};

struct ht_probe_stats {
    ht_u32 armed;
    ht_u32 kprobes;
    ht_u32 capacity;
    ht_u32 reserved;
    ht_u64 hits;
    ht_u64 dropped;
    /* 2.2 */
    ht_u32 ring_now;
    ht_u32 ring_peak;
    ht_u64 lost;        /* ring overflows that produced HT_EVENT_LOST */
    ht_u64 journal;     /* reversible writes recorded by this session */
    ht_u64 ioctl_max_ns;/* worst ioctl latency seen by this session */
};

/* ---------------------------------------------------------------- 2.2 in */

/* One mapping, complete: anonymous mappings have an empty path, never dropped. */
struct ht_vma {
    ht_u64 start;
    ht_u64 end;
    ht_u64 offset;
    ht_u64 inode;
    ht_u32 dev_major;
    ht_u32 dev_minor;
    ht_u32 perms;   /* bits: 1=r 2=w 4=x 8=p */
    ht_u32 anon;    /* 1 when vm_file == NULL */
    char path[HT_PATH_MAX];
};

struct ht_enum_vma_request {
    ht_u32 pid;
    ht_u32 max;      /* in: capacity of the array */
    ht_u32 count;    /* out */
    ht_u32 reserved;
    ht_u64 next;     /* out: address to pass back as `start` (0 = done) */
    ht_u64 start;    /* in: begin at this address (0 = from the bottom) */
    ht_u64 entries;  /* user pointer to struct ht_vma[max] */
    ht_u64 total;    /* out: total mappings seen */
};

/*
 * Pattern search inside the kernel. A wildcard byte in `pattern` is matched
 * byte-wise against `mask` (0 = wildcard). Data never crosses the ioctl unless
 * it matches, which is what makes this usable on multi-GB address spaces.
 */
struct ht_scan_request {
    ht_u32 pid;
    ht_u32 pattern_len;
    ht_u32 max_hits;    /* in: capacity of hits[] */
    ht_u32 hits;        /* out */
    ht_u64 start;       /* 0 = all readable mappings */
    ht_u64 end;
    ht_u64 pattern;     /* user pointer to pattern_len bytes */
    ht_u64 mask;        /* user pointer to pattern_len mask bytes (0 = exact) */
    ht_u64 hits_ptr;    /* user pointer to struct ht_scan_hit[max_hits] */
    ht_u32 anon_only;
    ht_u32 skip_code;   /* do not scan executable mappings */
    ht_u32 max_mb;      /* per-mapping cap in MiB, 0 = unlimited */
    ht_u32 scanned_kb;  /* out: megabytes*1024 actually read */
    ht_u64 scanned;     /* out: bytes actually read */
    ht_u32 regions;     /* out: mappings visited */
    /* 2.3: a runaway sweep must never be able to block the caller for minutes. */
    ht_u32 timeout_ms;  /* in: soft budget, 0 = 2000 ms default */
    ht_u32 truncated;   /* out: 1 when the budget or the hit cap stopped the scan */
};

struct ht_scan_hit {
    ht_u64 addr;
    ht_u64 vma_start;
    ht_u64 vma_end;
    ht_u32 perms;
    ht_u32 reserved;
};

/* Several ranges in one ioctl: vec[i] = {remote_addr, len, user_buf}. */
struct ht_readv_range {
    ht_u64 remote_addr;
    ht_u64 user_buf;
    ht_u32 len;
    ht_u32 granted;
    ht_u32 stop;
    ht_u32 reserved;
};

struct ht_readv_request {
    ht_u32 pid;
    ht_u32 nvec;
    ht_u32 done;   /* out: ranges completed in full */
    ht_u32 flags;
    ht_u64 vec;    /* user pointer to struct ht_readv_range[nvec] */
};

/* One instant, two clocks, so a client can correlate without guessing. */
struct ht_clocks {
    ht_u64 monotonic_ns;
    ht_u64 real_ns;
    ht_u64 sequence;
    ht_u64 reserved;
};

/* Driver-side self test: fixed script, per-item pass/fail. */
#define HT_TEST_MEM_READ   (1u << 0)
#define HT_TEST_BP_TRAP    (1u << 1)
#define HT_TEST_KPROBE     (1u << 2)
#define HT_TEST_RING_LOST  (1u << 3)
#define HT_TEST_JOURNAL    (1u << 4)
#define HT_TEST_VMA        (1u << 5)
#define HT_TEST_CLOCKS     (1u << 6)
#define HT_TEST_ALL (HT_TEST_MEM_READ | HT_TEST_BP_TRAP | HT_TEST_KPROBE | HT_TEST_RING_LOST | \
                     HT_TEST_JOURNAL | HT_TEST_VMA | HT_TEST_CLOCKS)

struct ht_selftest_request {
    ht_u32 tests;  /* in: HT_TEST_* to run (0 = all) */
    ht_u32 passed; /* out */
    ht_u32 failed; /* out */
    ht_u32 skipped;
    char log[512]; /* out: one line per test */
    ht_u32 log_len;
    ht_u32 reserved;
};

/* Restore every journaled write, newest first. */
struct ht_revert_request {
    ht_u32 pid;      /* 0 = every process recorded by this session */
    ht_u32 count;    /* out: entries restored */
    ht_u32 failed;   /* out: entries that could not be restored */
    ht_u32 reserved;
};

struct ht_journal_entry {
    ht_u32 used;
    ht_u32 pid;
    ht_u32 len;
    ht_u32 reserved;
    ht_u64 addr;
    ht_u8 orig[HT_JOURNAL_BYTES];
};

/* ------------------------------------------------------------- 2.4 batch */

/*
 * Up to HT_BATCH_MAX probe hits in one ioctl. Every record is validated the
 * same way HT_IOC_EMIT_EVENT validates its single one; invalid entries are
 * skipped and `n` reports how many were actually enqueued, so a partial call
 * is never mistaken for a rejected batch. Ring overflow is still reported
 * through HT_EVENT_LOST, not through the return value.
 */
struct ht_event_batch {
    ht_u32 n;      /* in: records submitted      out: records enqueued */
    ht_u32 flags;
    ht_u64 events; /* user pointer to struct ht_event[n] */
};

/* -------------------------------------------------------------- 2.4 ring */

/*
 * Read-only view the kernel republishes on every enqueue while the ring is
 * mapped. Only the kernel writes it; user space reads it and then calls
 * HT_IOC_RING_CONSUME with the number of records it took. The kernel owns
 * read_at/write_at, so a consumer cannot desynchronise the queue.
 */
struct ht_ring_view {
    ht_u64 attempted;
    ht_u64 dropped;
    ht_u64 delivered;
    ht_u64 reserved0;
    ht_u32 capacity;
    ht_u32 event_size;
    ht_u32 read_at;
    ht_u32 write_at;
    ht_u32 queued;
    ht_u32 reserved1;
};

#define HT_RING_MAP_CONTIG  (1u << 0) /* ring lives in one contiguous run */
#define HT_RING_MAP_ENABLED (1u << 1) /* module has ring_mmap=1 */

struct ht_ring_map {
    ht_u32 capacity;    /* out */
    ht_u32 event_size;  /* out */
    ht_u64 view_offset; /* out: byte offset of struct ht_ring_view */
    ht_u64 data_offset; /* out: byte offset of event[0] */
    ht_u64 length;      /* out: bytes to mmap(2) from offset 0 */
    ht_u32 flags;       /* out: HT_RING_MAP_* */
    ht_u32 reserved;
};

struct ht_ring_consume_request {
    ht_u32 n;        /* in: records taken from the mapping */
    ht_u32 consumed; /* out: records actually retired */
    ht_u32 queued;   /* out: records still queued */
    ht_u32 reserved;
};

/* --------------------------------------------------------- stealth (2.1) */

#define HT_STEALTH_NODE      (1u << 0)
#define HT_STEALTH_SYSFS     (1u << 1)
#define HT_STEALTH_MODULE    (1u << 2)
#define HT_STEALTH_TAINT     (1u << 3)
#define HT_STEALTH_TRACERPID (1u << 4)
#define HT_STEALTH_MAPS      (1u << 5)
#define HT_STEALTH_RENAME    (1u << 6)
#define HT_STEALTH_CAPS_ALL  (0x7fu)

struct ht_stealth_request {
    ht_u32 set;
    ht_u32 clear;
    ht_u32 status;
    ht_u32 caps;
    ht_u32 misc_minor;
    ht_u32 fail;
};

struct ht_resolve_request {
    char symbol[HT_SYMBOL_MAX];
    ht_u64 addr;
    ht_u32 found;
    ht_u32 reserved;
};

struct ht_hide_map_request {
    ht_u32 action;
    ht_u32 count;
    char suffix[HT_HIDE_SUFFIX_MAX];
    ht_u32 reserved;
    ht_u32 pad;
};

struct ht_rename_request {
    char name[HT_SYMBOL_MAX];
    ht_u32 reserved;
    ht_u32 pad;
};

#if defined(__KERNEL__) || defined(__linux__) || defined(__ANDROID__)
#define HT_IOC_TYPE 0xb7
#define HT_IOC_GET_INFO       _IOR(HT_IOC_TYPE, 0, struct ht_info)
#define HT_IOC_GET_STATS      _IOR(HT_IOC_TYPE, 1, struct ht_stats)
#define HT_IOC_SET_HEARTBEAT  _IOW(HT_IOC_TYPE, 2, struct ht_heartbeat)
#define HT_IOC_GET_SNAPSHOT   _IOR(HT_IOC_TYPE, 3, struct ht_snapshot)
#define HT_IOC_SET_TAG_FILTER _IOW(HT_IOC_TYPE, 4, struct ht_marker_filter)
#define HT_IOC_READ_MEM       _IOWR(HT_IOC_TYPE, 5, struct ht_mem_request)
#define HT_IOC_WRITE_MEM      _IOWR(HT_IOC_TYPE, 6, struct ht_mem_request)
#define HT_IOC_EMIT_EVENT     _IOW(HT_IOC_TYPE, 7, struct ht_event)
#define HT_IOC_BP_ATTACH      _IOWR(HT_IOC_TYPE, 8, struct ht_bp_request)
#define HT_IOC_BP_DETACH      _IOWR(HT_IOC_TYPE, 9, struct ht_bp_request)
#define HT_IOC_BP_LIST        _IOWR(HT_IOC_TYPE, 10, struct ht_bp_list)
#define HT_IOC_KPROBE_ATTACH  _IOWR(HT_IOC_TYPE, 11, struct ht_kprobe_request)
#define HT_IOC_KPROBE_DETACH  _IOWR(HT_IOC_TYPE, 12, struct ht_kprobe_request)
#define HT_IOC_GET_PROBE_STATS _IOR(HT_IOC_TYPE, 13, struct ht_probe_stats)
#define HT_IOC_STEALTH        _IOWR(HT_IOC_TYPE, 14, struct ht_stealth_request)
#define HT_IOC_RESOLVE        _IOWR(HT_IOC_TYPE, 15, struct ht_resolve_request)
#define HT_IOC_HIDE_MAP       _IOWR(HT_IOC_TYPE, 16, struct ht_hide_map_request)
#define HT_IOC_RENAME         _IOW(HT_IOC_TYPE, 17, struct ht_rename_request)
/* 2.2 */
#define HT_IOC_ENUM_VMA       _IOWR(HT_IOC_TYPE, 18, struct ht_enum_vma_request)
#define HT_IOC_SCAN           _IOWR(HT_IOC_TYPE, 19, struct ht_scan_request)
#define HT_IOC_READV          _IOWR(HT_IOC_TYPE, 20, struct ht_readv_request)
#define HT_IOC_GET_CLOCKS     _IOR(HT_IOC_TYPE, 21, struct ht_clocks)
#define HT_IOC_SELFTEST       _IOWR(HT_IOC_TYPE, 22, struct ht_selftest_request)
#define HT_IOC_WRITE_REVERT   _IOWR(HT_IOC_TYPE, 23, struct ht_revert_request)
/* 2.4 */
#define HT_IOC_EMIT_EVENTS    _IOW(HT_IOC_TYPE, 24, struct ht_event_batch)
#define HT_IOC_RING_MAP       _IOR(HT_IOC_TYPE, 25, struct ht_ring_map)
#define HT_IOC_RING_CONSUME   _IOWR(HT_IOC_TYPE, 26, struct ht_ring_consume_request)
#endif

#define HT_BRK_BASE 0xd4200000u
#define HT_BRK_IMM_MASK 0xffffu
#define HT_BRK_INSN(imm) (HT_BRK_BASE | (((ht_u32)(imm) & HT_BRK_IMM_MASK) << 5))
#define HT_BRK_IMM(insn) (((insn) >> 5) & HT_BRK_IMM_MASK)
#define HT_BRK_IS(insn) (((insn) & 0xffe0001fu) == HT_BRK_BASE)

#if defined(HT_NO_ABI_ASSERTS)
#define HT_ABI_ASSERT(cond, msg) extern char ht_abi_probe_dummy
#elif defined(__cplusplus)
#define HT_ABI_ASSERT static_assert
#else
#define HT_ABI_ASSERT _Static_assert
#endif
HT_ABI_ASSERT(sizeof(struct ht_marker) == 16, "ht_marker ABI");
HT_ABI_ASSERT(sizeof(struct ht_regs) == 104, "ht_regs ABI");
HT_ABI_ASSERT(offsetof(struct ht_regs, reg_set) == 96, "ht_regs.reg_set ABI");
HT_ABI_ASSERT(sizeof(struct ht_event) == 152, "ht_event ABI");
HT_ABI_ASSERT(offsetof(struct ht_event, tid) == 36, "ht_event.tid ABI");
HT_ABI_ASSERT(offsetof(struct ht_event, u) == 48, "ht_event.u ABI");
HT_ABI_ASSERT(sizeof(struct ht_info) == 72, "ht_info ABI");
HT_ABI_ASSERT(offsetof(struct ht_info, page_size) == 32, "ht_info.page_size ABI");
HT_ABI_ASSERT(sizeof(struct ht_stats) == 32, "ht_stats ABI");
HT_ABI_ASSERT(sizeof(struct ht_heartbeat) == 8, "ht_heartbeat ABI");
HT_ABI_ASSERT(sizeof(struct ht_snapshot) == 56, "ht_snapshot ABI");
HT_ABI_ASSERT(sizeof(struct ht_marker_filter) == 8, "ht_marker_filter ABI");
HT_ABI_ASSERT(sizeof(struct ht_mem_request) == 56, "ht_mem_request ABI");
HT_ABI_ASSERT(offsetof(struct ht_mem_request, stop) == 40, "ht_mem_request.stop ABI");
HT_ABI_ASSERT(sizeof(struct ht_bp_request) == 256, "ht_bp_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_bp_info) == 40, "ht_bp_info ABI");
HT_ABI_ASSERT(sizeof(struct ht_bp_list) == 2568, "ht_bp_list ABI");
HT_ABI_ASSERT(sizeof(struct ht_kprobe_request) == 136, "ht_kprobe_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_probe_stats) == 64, "ht_probe_stats ABI");
HT_ABI_ASSERT(sizeof(struct ht_vma) == 240, "ht_vma ABI");
HT_ABI_ASSERT(sizeof(struct ht_enum_vma_request) == 48, "ht_enum_vma_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_scan_request) == 96, "ht_scan_request ABI");
HT_ABI_ASSERT(offsetof(struct ht_scan_request, timeout_ms) == 84,
              "ht_scan_request.timeout_ms ABI");
HT_ABI_ASSERT(sizeof(struct ht_scan_hit) == 32, "ht_scan_hit ABI");
HT_ABI_ASSERT(sizeof(struct ht_readv_range) == 32, "ht_readv_range ABI");
HT_ABI_ASSERT(sizeof(struct ht_readv_request) == 24, "ht_readv_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_clocks) == 32, "ht_clocks ABI");
HT_ABI_ASSERT(sizeof(struct ht_selftest_request) == 536, "ht_selftest_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_revert_request) == 16, "ht_revert_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_journal_entry) == 88, "ht_journal_entry ABI");
HT_ABI_ASSERT(sizeof(struct ht_event_batch) == 16, "ht_event_batch ABI");
HT_ABI_ASSERT(sizeof(struct ht_ring_view) == 56, "ht_ring_view ABI");
HT_ABI_ASSERT(sizeof(struct ht_ring_map) == 40, "ht_ring_map ABI");
HT_ABI_ASSERT(sizeof(struct ht_ring_consume_request) == 16, "ht_ring_consume_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_stealth_request) == 24, "ht_stealth_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_resolve_request) == 80, "ht_resolve_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_hide_map_request) == 112, "ht_hide_map_request ABI");
HT_ABI_ASSERT(sizeof(struct ht_rename_request) == 72, "ht_rename_request ABI");
HT_ABI_ASSERT(HT_BRK_IS(HT_BRK_INSN(7)), "BRK encoding");
#undef HT_ABI_ASSERT

#endif