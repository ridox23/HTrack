// SPDX-License-Identifier: GPL-2.0-only
/*
 * Remote execution engine. See hong_inject.h for the mechanism and its two
 * stated consequences.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "hong_elf.h"
#include "hongtrace.h"
#include "hong_inject.h"

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif

#define INJ_CHUNK 4096u

void inj_set_err(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;

    if (!err || !errlen)
        return;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

int inj_open(struct inj *in, pid_t pid, char *err, size_t errlen)
{
    char path[64];

    if (!in || pid <= 0) {
        inj_set_err(err, errlen, "bad arguments");
        return -1;
    }
    memset(in, 0, sizeof(*in));
    in->pid = pid;
    in->drv = -1;
    snprintf(path, sizeof(path), "/proc/%d/mem", (int)pid);
    in->mem = open(path, O_RDWR | O_CLOEXEC);
    if (in->mem < 0) {
        inj_set_err(err, errlen, "open %s: %s", path, strerror(errno));
        return -1;
    }
    in->drv = ht_open(HT_DEVICE_PATH, O_RDWR, 1);
    return 0;
}

void inj_close(struct inj *in)
{
    if (!in)
        return;
    if (in->stopped)
        (void)inj_resume_all(in, NULL, 0);
    if (in->mem >= 0)
        close(in->mem);
    if (in->drv >= 0)
        close(in->drv);
    in->mem = -1;
    in->drv = -1;
}

static int tid_list(pid_t pid, pid_t *out, int max)
{
    char dir[64];
    DIR *d;
    struct dirent *de;
    int n = 0;

    snprintf(dir, sizeof(dir), "/proc/%d/task", (int)pid);
    d = opendir(dir);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL && n < max) {
        char *end = NULL;
        long tid = strtol(de->d_name, &end, 10);

        if (!end || *end || tid <= 0)
            continue;
        out[n++] = (pid_t)tid;
    }
    closedir(d);
    return n;
}

/*
 * Wait for a stop without the whole tool hanging if the target does.
 * A remote call into a stopped process can block forever (the callee may want a
 * lock held by a thread we stopped), so every wait has a deadline and reports
 * it instead of turning into an unkillable adb command.
 */
static int wait_stop(pid_t tid, int *sig, int timeout_ms)
{
    int waited = 0;

    for (;;) {
        int st;
        pid_t r = waitpid(tid, &st, __WALL | WNOHANG);

        if (r == tid) {
            if (WIFSTOPPED(st)) {
                if (sig)
                    *sig = WSTOPSIG(st);
                return 0;
            }
            if (WIFEXITED(st) || WIFSIGNALED(st))
                return -1;
            continue;
        }
        if (r < 0 && errno != EINTR)
            return -1;
        if (waited >= timeout_ms)
            return -2;
        usleep(1000);
        waited++;
    }
}

int inj_stop_all(struct inj *in, char *err, size_t errlen)
{
    int i, n;

    n = tid_list(in->pid, in->tids, INJ_MAX_TIDS);
    if (n <= 0) {
        inj_set_err(err, errlen, "cannot list threads of %d", (int)in->pid);
        return -1;
    }
    in->ntids = 0;
    for (i = 0; i < n; ++i) {
        int sig = 0;

        if (ptrace(PTRACE_SEIZE, in->tids[i], NULL, NULL) < 0) {
            if (errno == EPERM) {
                inj_set_err(err, errlen, "PTRACE_SEIZE tid %d: %s (already traced?)",
                            (int)in->tids[i], strerror(errno));
                return -1;
            }
            continue; /* thread vanished or is not attachable: skip it */
        }
        if (ptrace(PTRACE_INTERRUPT, in->tids[i], NULL, NULL) < 0) {
            (void)ptrace(PTRACE_DETACH, in->tids[i], NULL, NULL);
            continue;
        }
        if (wait_stop(in->tids[i], &sig, 2000) != 0) {
            (void)ptrace(PTRACE_DETACH, in->tids[i], NULL, NULL);
            continue;
        }
        in->ntids++;
    }
    if (!in->ntids) {
        inj_set_err(err, errlen, "no thread of %d could be seized", (int)in->pid);
        return -1;
    }
    in->stopped = 1;
    return 0;
}

int inj_resume_all(struct inj *in, char *err, size_t errlen)
{
    int i, failed = 0;

    if (!in || !in->stopped)
        return 0;
    for (i = 0; i < in->ntids; ++i) {
        if (ptrace(PTRACE_DETACH, in->tids[i], NULL, NULL) < 0)
            failed++;
    }
    in->stopped = 0;
    in->ntids = 0;
    if (failed) {
        inj_set_err(err, errlen, "%d thread(s) failed to detach", failed);
        return -1;
    }
    return 0;
}

ssize_t inj_read(struct inj *in, uint64_t addr, void *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        size_t chunk = len - done > INJ_CHUNK ? INJ_CHUNK : len - done;
        ssize_t n = -1;

        if (in->drv >= 0) {
            n = ht_read_mem(in->drv, (ht_u32)in->pid, addr + done, (char *)buf + done,
                            (ht_u32)chunk, 1);
            if (n <= 0 && in->mem >= 0) /* driver said no: try the other path */
                n = pread(in->mem, (char *)buf + done, chunk, (off_t)(addr + done));
        } else if (in->mem >= 0) {
            n = pread(in->mem, (char *)buf + done, chunk, (off_t)(addr + done));
        }
        if (n <= 0)
            return done ? (ssize_t)done : -1;
        done += (size_t)n;
    }
    return (ssize_t)done;
}

ssize_t inj_write(struct inj *in, uint64_t addr, const void *buf, size_t len, int allow_code)
{
    size_t done = 0;

    while (done < len) {
        size_t chunk = len - done > INJ_CHUNK ? INJ_CHUNK : len - done;
        ssize_t n;

        if (in->drv >= 0) {
            ht_u32 flags = HT_MEM_F_WRITE | HT_MEM_F_NO_JOURNAL;

            if (allow_code)
                flags |= HT_MEM_F_ALLOW_CODE;
            n = ht_write_mem_flags(in->drv, (ht_u32)in->pid, addr + done,
                                   (const char *)buf + done, (ht_u32)chunk, flags);
        } else {
            n = pwrite(in->mem, (const char *)buf + done, chunk, (off_t)(addr + done));
        }
        if (n <= 0)
            return done ? (ssize_t)done : -1;
        done += (size_t)n;
    }
    return (ssize_t)done;
}

/*
 * Write through ptrace, which is the only one of our two write paths that the
 * kernel follows with data/instruction cache maintenance on AArch64.
 *
 * This is not a detail: a patch written with access_process_vm (our driver) or
 * /proc/pid/mem lands in memory, reads back correctly, and is then *not
 * executed*, because the core keeps running the cached instruction. The first
 * version of this engine patched, verified the readback, and collected zero
 * hits for exactly that reason.
 *
 * POKETEXT moves one aligned 8-byte word at a time, so an unaligned or short
 * write is a read-modify-write of the containing word - never a blind 8-byte
 * store over two instructions.
 */
int inj_poke(struct inj *in, uint64_t addr, const void *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        uint64_t base = (addr + done) & ~7ull;
        size_t off = (size_t)((addr + done) & 7);
        size_t n = 8 - off;
        uint64_t word;
        long got;

        if (n > len - done)
            n = len - done;
        errno = 0;
        got = ptrace(PTRACE_PEEKTEXT, in->pid, (void *)(uintptr_t)base, NULL);
        if (got == -1 && errno) {
            errno = EIO;
            return -1;
        }
        word = (uint64_t)got;
        memcpy((char *)&word + off, (const char *)buf + done, n);
        if (ptrace(PTRACE_POKETEXT, in->pid, (void *)(uintptr_t)base,
                   (void *)(uintptr_t)word) < 0)
            return -1;
        done += n;
    }
    return (int)len;
}

static int regs_get(pid_t tid, uint64_t r[INJ_NREGS])
{
    struct iovec iov = { r, sizeof(uint64_t) * INJ_NREGS };

    if (ptrace(PTRACE_GETREGSET, tid, (void *)(long)NT_PRSTATUS, &iov) < 0)
        return -1;
    return iov.iov_len == sizeof(uint64_t) * INJ_NREGS ? 0 : -1;
}

static int regs_set(pid_t tid, const uint64_t r[INJ_NREGS])
{
    struct iovec iov = { (void *)r, sizeof(uint64_t) * INJ_NREGS };

    return ptrace(PTRACE_SETREGSET, tid, (void *)(long)NT_PRSTATUS, &iov) < 0 ? -1 : 0;
}

int inj_call(struct inj *in, uint64_t fn, const uint64_t args[6], uint64_t *ret, char *err,
             size_t errlen)
{
    pid_t tid = in->pid; /* main thread: the one a target always has */
    uint64_t saved[INJ_NREGS], work[INJ_NREGS];
    int i;

    if (!in->stopped) {
        inj_set_err(err, errlen, "target is not stopped");
        return -1;
    }
    if (regs_get(tid, saved) < 0) {
        inj_set_err(err, errlen, "GETREGSET tid %d: %s", (int)tid, strerror(errno));
        return -1;
    }
    memcpy(work, saved, sizeof(work));
    for (i = 0; i < 6; ++i)
        work[i] = args ? args[i] : 0;
    work[INJ_LR] = 0;  /* return trap: executing at 0 faults, we swallow it */
    work[INJ_PC] = fn; /* PTRACE_CONT with pc set does not touch the original pc */
    if (regs_set(tid, work) < 0) {
        inj_set_err(err, errlen, "SETREGSET tid %d: %s", (int)tid, strerror(errno));
        return -1;
    }
    if (ptrace(PTRACE_CONT, tid, NULL, NULL) < 0) {
        inj_set_err(err, errlen, "PTRACE_CONT tid %d: %s", (int)tid, strerror(errno));
        (void)regs_set(tid, saved);
        return -1;
    }
    {
        int sig = 0, w = wait_stop(tid, &sig, 5000);

        if (w == -2) {
            /* The callee is blocked, most likely on a lock held by a thread we
             * stopped. Say so instead of hanging the tool. */
            inj_set_err(err, errlen,
                        "remote call 0x%llx did not return within 5s (blocked inside "
                        "the target?)", (unsigned long long)fn);
            (void)regs_set(tid, saved);
            return -1;
        }
        if (w != 0) {
            inj_set_err(err, errlen, "target died while calling 0x%llx",
                        (unsigned long long)fn);
            return -1;
        }
        if (sig != SIGSEGV) {
            inj_set_err(err, errlen, "call 0x%llx stopped with signal %d",
                        (unsigned long long)fn, sig);
            (void)regs_set(tid, saved);
            return -1;
        }
        {
            siginfo_t si;

            memset(&si, 0, sizeof(si));
            if (ptrace(PTRACE_GETSIGINFO, tid, NULL, &si) == 0 && si.si_addr != NULL) {
                /* A real fault inside the callee, not our return trap. Saying
                 * where it happened is the difference between a five minute fix
                 * and an afternoon of guessing. */
                inj_set_err(err, errlen, "call 0x%llx faulted at 0x%llx",
                            (unsigned long long)fn, (unsigned long long)(uintptr_t)si.si_addr);
                (void)regs_set(tid, saved);
                return -1;
            }
        }
    }
    if (regs_get(tid, work) < 0) {
        inj_set_err(err, errlen, "GETREGSET after call: %s", strerror(errno));
        (void)regs_set(tid, saved);
        return -1;
    }
    /*
     * The stop must be our own trap: SIGSEGV taken at address 0. Anything else
     * (a real breakpoint, SIGILL, a SIGSEGV somewhere else) means the call did
     * not return the way we arranged it, and pretending otherwise would hand
     * the caller a garbage result.
     */
    if (work[INJ_PC] != 0) {
        inj_set_err(err, errlen, "call 0x%llx returned at pc 0x%llx instead of the trap",
                    (unsigned long long)fn, (unsigned long long)work[INJ_PC]);
        (void)regs_set(tid, saved);
        return -1;
    }
    if (ret)
        *ret = work[0];
    (void)regs_set(tid, saved);
    return 0;
}

/* ------------------------------------------------------------ module info */

int inj_module_base(struct inj *in, const char *name, uint64_t *base, char *path,
                    size_t pathlen)
{
    char maps[64], line[512];
    FILE *fh;
    int found = 0;

    snprintf(maps, sizeof(maps), "/proc/%d/maps", (int)in->pid);
    fh = fopen(maps, "re");
    if (!fh)
        return -1;
    while (fgets(line, sizeof(line), fh)) {
        unsigned long start = 0, end = 0, off = 0, ino = 0;
        unsigned int devmaj = 0, devmin = 0;
        char perms[8] = { 0 }, rest[256] = { 0 };
        char *slash;
        size_t n;
        int fields;

        /* dev is printed as "major:minor" in hex, e.g. "fd:04": parsing it as
         * one number silently drops every line, which looks exactly like "the
         * module is not mapped". */
        fields = sscanf(line, "%lx-%lx %7s %lx %x:%x %lu %255s", &start, &end, perms, &off,
                        &devmaj, &devmin, &ino, rest);
        if (fields < 7)
            continue; /* anonymous or unparsable: nothing to resolve a symbol in */
        slash = strrchr(rest, '/');
        n = strlen(name);
        if (!slash || strncmp(slash + 1, name, n) != 0 || strlen(slash + 1) != n)
            continue;
        if (base)
            *base = (uint64_t)start - (uint64_t)off;
        if (path)
            snprintf(path, pathlen, "%s", rest);
        found = 1;
        break;
    }
    fclose(fh);
    return found ? 0 : -1;
}

int inj_module_symbol(struct inj *in, const char *module, const char *symbol, uint64_t *addr,
                      char *err, size_t errlen)
{
    char path[256] = { 0 };
    uint64_t base = 0;
    struct hong_elf_symbol sym;

    if (inj_module_base(in, module, &base, path, sizeof(path)) < 0) {
        inj_set_err(err, errlen, "module %s is not mapped in %d", module, (int)in->pid);
        return -1;
    }
    if (hong_elf_lookup(path, symbol, &sym) != 0) {
        inj_set_err(err, errlen, "symbol %s not found in %s", symbol, path);
        return -1;
    }
    *addr = base + sym.value;
    return 0;
}

/* libc.so imports dlopen/dlsym; libdl.so defines them. Try in order. */
static const char *const DL_MODULES[] = { "libdl.so", "libc.so", "ld-android.so" };

int inj_symbol_any(struct inj *in, const char *const *modules, size_t n, const char *symbol,
                   uint64_t *addr, char *err, size_t errlen)
{
    char last[256] = { 0 };
    size_t i;

    for (i = 0; i < n && i < 8; ++i) {
        char sub[256] = { 0 };

        if (inj_module_symbol(in, modules[i], symbol, addr, sub, sizeof(sub)) == 0)
            return 0;
        snprintf(last, sizeof(last), "%s", sub);
    }
    inj_set_err(err, errlen, "%s", last[0] ? last : "symbol not found");
    return -1;
}

/*
 * First free gap of at least `size` inside [lo, hi], closest to `near`.
 *
 * This is what lets the stub live inside the 128 MiB a 4-byte branch can reach:
 * mmap with no hint returns whatever the kernel likes, and on a 39-bit address
 * space that is routinely tens of GB away from the hook target.
 */
int inj_find_gap(struct inj *in, uint64_t near, uint64_t lo, uint64_t hi, uint64_t size,
                 uint64_t *out)
{
    char maps[64], line[512];
    FILE *fh;
    uint64_t prev_end = 0, best = 0, best_dist = 0;
    int have_best = 0, have_prev = 0;

    snprintf(maps, sizeof(maps), "/proc/%d/maps", (int)in->pid);
    fh = fopen(maps, "re");
    if (!fh)
        return -1;
    while (fgets(line, sizeof(line), fh)) {
        unsigned long s = 0, e = 0;
        uint64_t cand, dist;

        if (sscanf(line, "%lx-%lx", &s, &e) < 2)
            continue;
        if (have_prev && s > prev_end) {
            cand = (prev_end + 0xFFFFull) & ~0xFFFFull;
            if (cand < lo)
                cand = (lo + 0xFFFFull) & ~0xFFFFull;
            if (cand + size <= (uint64_t)s && cand + size <= hi) {
                dist = cand > near ? cand - near : near - cand;
                if (!have_best || dist < best_dist) {
                    best = cand;
                    best_dist = dist;
                    have_best = 1;
                }
            }
        }
        prev_end = e;
        have_prev = 1;
    }
    fclose(fh);
    if (!have_best)
        return -1;
    *out = best;
    return 0;
}

int inj_map_of(struct inj *in, uint64_t addr, uint64_t *start, uint64_t *end, char *perms,
               size_t permslen, char *path, size_t pathlen)
{
    char maps[64], line[512];
    FILE *fh;
    int found = 0;

    snprintf(maps, sizeof(maps), "/proc/%d/maps", (int)in->pid);
    fh = fopen(maps, "re");
    if (!fh)
        return -1;
    while (fgets(line, sizeof(line), fh)) {
        unsigned long s = 0, e = 0, off = 0, ino = 0;
        unsigned int dmaj = 0, dmin = 0;
        char p[8] = { 0 }, rest[256] = { 0 };

        if (sscanf(line, "%lx-%lx %7s %lx %x:%x %lu %255s", &s, &e, p, &off, &dmaj, &dmin,
                   &ino, rest) < 7)
            continue;
        if (addr < s || addr >= e)
            continue;
        if (start)
            *start = s;
        if (end)
            *end = e;
        if (perms)
            snprintf(perms, permslen, "%s", p);
        if (path)
            snprintf(path, pathlen, "%s", rest);
        found = 1;
        break;
    }
    fclose(fh);
    return found ? 0 : -1;
}

/* ------------------------------------------------------------ remote calls */

static int remote_string(struct inj *in, uint64_t scratch, uint64_t scratch_len,
                         const char *text, uint64_t *addr, char *err, size_t errlen)
{
    size_t n = strlen(text) + 1;

    /* Two strings per scratch page: path at +0, symbol at +0x100. */
    if (n > 0x100 || scratch_len < 0x200) {
        inj_set_err(err, errlen, "scratch too small for %zu bytes", n);
        return -1;
    }
    if (inj_write(in, scratch, text, n, 1) != (ssize_t)n) {
        inj_set_err(err, errlen, "cannot write string into target: %s", strerror(errno));
        return -1;
    }
    *addr = scratch;
    return 0;
}

int inj_remote_dlopen(struct inj *in, uint64_t scratch, uint64_t scratch_len,
                      const char *lib_path, uint64_t *handle, char *err, size_t errlen)
{
    uint64_t fn = 0, arg = 0;
    uint64_t args[6] = { 0, 2 /* RTLD_NOW */, 0, 0, 0, 0 };

    if (inj_symbol_any(in, DL_MODULES, 3, "dlopen", &fn, err, errlen) < 0)
        return -1;
    if (remote_string(in, scratch, scratch_len, lib_path, &arg, err, errlen) < 0)
        return -1;
    args[0] = arg;
    if (inj_call(in, fn, args, handle, err, errlen) < 0)
        return -1;
    if (!*handle) {
        inj_set_err(err, errlen, "dlopen(\"%s\") returned NULL in the target", lib_path);
        return -1;
    }
    return 0;
}

int inj_remote_dlsym(struct inj *in, uint64_t scratch, uint64_t scratch_len, uint64_t handle,
                     const char *symbol, uint64_t *addr, char *err, size_t errlen)
{
    uint64_t fn = 0, arg = 0;
    uint64_t args[6] = { 0, 0, 0, 0, 0, 0 };

    if (inj_symbol_any(in, DL_MODULES, 3, "dlsym", &fn, err, errlen) < 0)
        return -1;
    if (strlen(symbol) + 1 > 0x100) {
        inj_set_err(err, errlen, "symbol name too long");
        return -1;
    }
    if (scratch_len < 0x300) {
        inj_set_err(err, errlen, "scratch too small for a symbol name");
        return -1;
    }
    if (inj_write(in, scratch + 0x100, symbol, strlen(symbol) + 1, 1) <= 0) {
        inj_set_err(err, errlen, "cannot write symbol name into target");
        return -1;
    }
    arg = scratch + 0x100;
    args[0] = handle;
    args[1] = arg;
    if (inj_call(in, fn, args, addr, err, errlen) < 0)
        return -1;
    if (!*addr) {
        inj_set_err(err, errlen, "dlsym(\"%s\") returned NULL", symbol);
        return -1;
    }
    return 0;
}