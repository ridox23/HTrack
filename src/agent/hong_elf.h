// SPDX-License-Identifier: GPL-2.0-only
#ifndef HONG_ELF_H
#define HONG_ELF_H

#include <stddef.h>
#include <stdint.h>

/*
 * On-device ELF64 (AArch64) reader. It only needs the file, never the process,
 * so symbol resolution works for a module that is mapped but already unlinked
 * from the filesystem as long as the path still resolves.
 */
struct hong_elf_symbol {
    char name[128];
    uint64_t value; /* st_value: virtual address, i.e. the file offset to add */
    uint64_t size;
    uint32_t type; /* STT_FUNC / STT_OBJECT ... */
    uint32_t bind;
};

/* Returns 0 and fills *out when the symbol exists in .symtab or .dynsym. */
int hong_elf_lookup(const char *path, const char *name, struct hong_elf_symbol *out);

/*
 * Lists symbols whose name contains `filter` (NULL or "" lists everything).
 * Returns the number written, or -1 with errno set.
 */
int hong_elf_list(const char *path, const char *filter, struct hong_elf_symbol *out,
                  size_t capacity);

/* True when the file starts with a 64-bit little-endian ELF header. */
int hong_elf_is_elf64(const char *path);

#endif