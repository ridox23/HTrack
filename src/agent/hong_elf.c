// SPDX-License-Identifier: GPL-2.0-only
/* Minimal ELF64 reader for on-device symbol resolution (no libelf, no allocation
 * beyond one section buffer). */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hong_elf.h"

#define HONG_ELF_MAX_SECTION (32u * 1024u * 1024u)

static int read_at(int fd, void *buf, size_t len, off_t off)
{
    size_t done = 0;

    while (done < len) {
        ssize_t n = pread(fd, (char *)buf + done, len - done, off + (off_t)done);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        done += (size_t)n;
    }
    return 0;
}

int hong_elf_is_elf64(const char *path)
{
    Elf64_Ehdr eh;
    int fd = open(path, O_RDONLY | O_CLOEXEC), ok;

    if (fd < 0)
        return 0;
    ok = read_at(fd, &eh, sizeof(eh), 0) == 0 &&
         memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 && eh.e_ident[EI_CLASS] == ELFCLASS64 &&
         eh.e_ident[EI_DATA] == ELFDATA2LSB;
    close(fd);
    return ok;
}

/* Walk .symtab and .dynsym; calls back for every named symbol. */
typedef int (*sym_cb)(const struct hong_elf_symbol *sym, void *ctx);

static int elf_walk(const char *path, sym_cb cb, void *ctx)
{
    Elf64_Ehdr eh;
    Elf64_Shdr *sh = NULL;
    int fd = -1, rc = -1;
    size_t i;
    int scanned = 0;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (read_at(fd, &eh, sizeof(eh), 0) < 0)
        goto out;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_machine != EM_AARCH64) {
        errno = ENOEXEC;
        goto out;
    }
    if (eh.e_shnum == 0 || eh.e_shentsize != sizeof(Elf64_Shdr) || eh.e_shnum > 4096) {
        errno = ENOEXEC;
        goto out;
    }
    sh = calloc(eh.e_shnum, sizeof(*sh));
    if (!sh) {
        errno = ENOMEM;
        goto out;
    }
    if (read_at(fd, sh, (size_t)eh.e_shnum * sizeof(*sh), (off_t)eh.e_shoff) < 0)
        goto out;

    for (i = 0; i < eh.e_shnum; ++i) {
        const Elf64_Shdr *sym = &sh[i];
        const Elf64_Shdr *str;
        char *names = NULL;
        char *syms = NULL;
        size_t count, k;

        if (sym->sh_type != SHT_SYMTAB && sym->sh_type != SHT_DYNSYM)
            continue;
        if (sym->sh_link >= eh.e_shnum) {
            errno = ENOEXEC;
            goto out;
        }
        str = &sh[sym->sh_link];
        if (sym->sh_size == 0 || sym->sh_size > HONG_ELF_MAX_SECTION ||
            str->sh_size == 0 || str->sh_size > HONG_ELF_MAX_SECTION) {
            errno = ENOEXEC;
            goto out;
        }
        syms = malloc(sym->sh_size);
        names = malloc(str->sh_size);
        if (!syms || !names) {
            free(syms);
            free(names);
            errno = ENOMEM;
            goto out;
        }
        if (read_at(fd, syms, sym->sh_size, (off_t)sym->sh_offset) < 0 ||
            read_at(fd, names, str->sh_size, (off_t)str->sh_offset) < 0) {
            free(syms);
            free(names);
            goto out;
        }
        count = sym->sh_size / sizeof(Elf64_Sym);
        for (k = 0; k < count; ++k) {
            const Elf64_Sym *s = &((const Elf64_Sym *)syms)[k];
            struct hong_elf_symbol rec;
            size_t nlen;

            if (s->st_name == 0 || s->st_name >= str->sh_size)
                continue;
            nlen = strnlen(names + s->st_name, str->sh_size - s->st_name);
            if (!nlen || nlen >= sizeof(rec.name))
                continue;
            memset(&rec, 0, sizeof(rec));
            memcpy(rec.name, names + s->st_name, nlen);
            rec.value = s->st_value;
            rec.size = s->st_size;
            rec.type = ELF64_ST_TYPE(s->st_info);
            rec.bind = ELF64_ST_BIND(s->st_info);
            ++scanned;
            if (cb(&rec, ctx) != 0) { /* callback asked to stop */
                free(syms);
                free(names);
                rc = scanned;
                goto out;
            }
        }
        free(syms);
        free(names);
    }
    rc = scanned;
    if (!rc)
        errno = ENOENT;
out:
    free(sh);
    close(fd);
    return rc;
}

struct lookup_ctx {
    const char *name;
    struct hong_elf_symbol *out;
    int found;
};

static int lookup_cb(const struct hong_elf_symbol *sym, void *ctxp)
{
    struct lookup_ctx *ctx = ctxp;

    if (strcmp(sym->name, ctx->name) != 0)
        return 0;
    /*
     * A symbol with no address is an import, not a definition. Returning it
     * would hand the caller the module base, and "call dlopen" would then fault
     * at the base of libc - which is exactly how this was found on Android 17,
     * where libc.so imports dlopen and libdl.so defines it.
     */
    if (sym->value == 0)
        return 0;
    *ctx->out = *sym;
    ctx->found = 1;
    return 1;
}

int hong_elf_lookup(const char *path, const char *name, struct hong_elf_symbol *out)
{
    struct lookup_ctx ctx = { .name = name, .out = out, .found = 0 };

    if (!path || !name || !out || !*name) {
        errno = EINVAL;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (elf_walk(path, lookup_cb, &ctx) < 0 && !ctx.found)
        return -1;
    if (!ctx.found) {
        errno = ENOENT;
        return -1;
    }
    return 0;
}

struct list_ctx {
    const char *filter;
    struct hong_elf_symbol *out;
    size_t capacity;
    size_t count;
};

static int list_cb(const struct hong_elf_symbol *sym, void *ctxp)
{
    struct list_ctx *ctx = ctxp;

    if (sym->value == 0)
        return 0;
    if (ctx->filter && *ctx->filter && !strstr(sym->name, ctx->filter))
        return 0;
    if (ctx->count == ctx->capacity)
        return 1; /* full: stop */
    ctx->out[ctx->count++] = *sym;
    return 0;
}

int hong_elf_list(const char *path, const char *filter, struct hong_elf_symbol *out,
                  size_t capacity)
{
    struct list_ctx ctx = { .filter = filter, .out = out, .capacity = capacity, .count = 0 };

    if (!path || !out || !capacity) {
        errno = EINVAL;
        return -1;
    }
    if (elf_walk(path, list_cb, &ctx) < 0 && !ctx.count)
        return -1;
    return (int)ctx.count;
}