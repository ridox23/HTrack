/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HONGTRACE_STEALTH_H
#define HONGTRACE_STEALTH_H

#include <linux/device.h>
#include <linux/kprobes.h>
#include <linux/miscdevice.h>

#include "hongtrace_uapi.h"

/*
 * Stealth provider state. Every knob is an explicit ioctl: nothing here runs at
 * module init, because a wrong kernel assumption must not be able to reboot the
 * device during insmod.
 */
struct ht_stealth {
    struct miscdevice *misc;
    u32 active;            /* HT_STEALTH_* bits currently in force */
    u32 caps;              /* HT_STEALTH_* bits this build can provide */
    struct kobject *mkobj_parent;
    struct kprobe tp_probe;  /* seq_put_decimal_ull: TracerPid value */
    struct kprobe mod_probe; /* m_show: /proc/modules line suppression */
    struct kprobe map_probe; /* show_map_vma: /proc/PID/maps line suppression */
    int hidden_count;
    char hidden[HT_HIDE_MAX][HT_HIDE_SUFFIX_MAX];
};

int ht_stealth_init(struct miscdevice *misc);
void ht_stealth_exit(void);
long ht_stealth_ioctl(unsigned int cmd, unsigned long arg);
u32 ht_stealth_caps(void);

#endif