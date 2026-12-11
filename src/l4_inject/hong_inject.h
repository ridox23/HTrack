// SPDX-License-Identifier: GPL-2.0-only
#ifndef HONG_INJECT_H
#define HONG_INJECT_H

/*
 * Remote execution and patching, from outside the target.
 *
 * The mechanism is deliberately the oldest one that works: seize every thread,
 * borrow one of them for a function call, and give it a return address that
 * faults so control comes back. Two consequences worth stating up front:
 *
 *   - ld.so's own thread-safety assumptions are ours to keep: we stop every
 *     thread before calling dlopen, so no other thread can be inside the
 *     dynamic linker while we are;
 *   - a fault at address 0 is the return trap. ptrace reports the signal
 *     before delivery, so the target never runs a SIGSEGV handler because of
 *     us - we swallow it and restore the registers the thread had.
 *
 * Memory access prefers /dev/hongtrace (it can write executable pages with
 * FOLL_FORCE and journals nothing we do not ask for) and falls back to
 * /proc/PID/mem, which needs the same ptrace authority we already hold.
 */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define INJ_MAX_TIDS 512
#define INJ_MAX_RETRY 8

struct inj {
    pid_t pid;
    int mem; /* /proc/PID/mem, or -1 */
    int drv; /* /dev/hongtrace, or -1 */
    int ntids;
    pid_t tids[INJ_MAX_TIDS];
    int stopped;
};

/* Number of general purpose registers + sp + pc in NT_PRSTATUS on AArch64. */
#define INJ_NREGS 34
#define INJ_SP 31
#define INJ_PC 32
#define INJ_LR 30

int inj_open(struct inj *in, pid_t pid, char *err, size_t errlen);
void inj_close(struct inj *in);

int inj_stop_all(struct inj *in, char *err, size_t errlen);
int inj_resume_all(struct inj *in, char *err, size_t errlen);

ssize_t inj_read(struct inj *in, uint64_t addr, void *buf, size_t len);
/* Data writes. Do NOT use these for code: on AArch64 only the ptrace path
 * performs the cache maintenance that makes a new instruction visible. */
ssize_t inj_write(struct inj *in, uint64_t addr, const void *buf, size_t len, int allow_code);

/* Code/data write through ptrace, with the kernel's icache maintenance. */
int inj_poke(struct inj *in, uint64_t addr, const void *buf, size_t len);

/* One call, with x0..x5 as arguments; returns 0 and the result in *ret. */
int inj_call(struct inj *in, uint64_t fn, const uint64_t args[6], uint64_t *ret, char *err,
             size_t errlen);

/* First mapping of `name` in the target: base address and the backing path. */
int inj_module_base(struct inj *in, const char *name, uint64_t *base, char *path,
                    size_t pathlen);

/* dlopen/dlsym performed inside the target. `scratch` is target memory the
 * caller allocated (see inj_call to mmap). */
int inj_remote_dlopen(struct inj *in, uint64_t scratch, uint64_t scratch_len,
                      const char *lib_path, uint64_t *handle, char *err, size_t errlen);
int inj_remote_dlsym(struct inj *in, uint64_t scratch, uint64_t scratch_len, uint64_t handle,
                     const char *symbol, uint64_t *addr, char *err, size_t errlen);

/* Convenience: resolve a function in a loaded module by name. */
int inj_module_symbol(struct inj *in, const char *module, const char *symbol, uint64_t *addr,
                      char *err, size_t errlen);

/* Try several modules in order (libc imports what libdl defines). */
int inj_symbol_any(struct inj *in, const char *const *modules, size_t n, const char *symbol,
                   uint64_t *addr, char *err, size_t errlen);

/* First free gap of at least `size` in [lo, hi], closest to `near`. */
int inj_find_gap(struct inj *in, uint64_t near, uint64_t lo, uint64_t hi, uint64_t size,
                 uint64_t *out);

/* The mapping that contains `addr`, so a wrong address is visible as "r--" */
int inj_map_of(struct inj *in, uint64_t addr, uint64_t *start, uint64_t *end, char *perms,
               size_t permslen, char *path, size_t pathlen);

/* Format helper used by the CLI and the tests. */
void inj_set_err(char *err, size_t errlen, const char *fmt, ...);

#endif