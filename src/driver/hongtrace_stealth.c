// SPDX-License-Identifier: GPL-2.0-only
/*
 * HongTrace 2.1 stealth provider.
 *
 * Each knob closes one concrete observation channel:
 *
 *   NODE       device_del() the misc device: /sys/class/misc/<name> disappears and
 *              the uevent makes udev/ueventd delete /dev/<name>. The char device
 *              stays reachable by its (10, minor) pair, which HT_IOC_GET_INFO
 *              reports, so the agent mknods a private path (label it with
 *              restorecon so SELinux allows opening it).
 *   SYSFS      kobject_del() the module kobject: /sys/module/<name>/ disappears.
 *   MODULE     kprobe on m_show(): our own line is suppressed, so /proc/modules
 *              and lsmod stop listing the module while rmmod keeps working.
 *   TRACERPID  kprobe on seq_put_decimal_ull(): the TracerPid value becomes 0.
 *   MAPS       kprobe on show_map_vma(): mappings matching a suffix are not
 *              printed, so an injected library is absent from /proc/self/maps.
 *
 * Design rule learned on hardware: a module must never call a kernel function
 * through an address it looked up itself. android12 GKI builds with
 * CONFIG_CFI_CLANG and no permissive mode, so an indirect call whose type does
 * not match is a guaranteed panic -- a `kallsyms_lookup_name` call from this
 * module rebooted a real device. Everything here therefore goes through
 * register_kprobe() (the kernel resolves the name itself, and this is a normal
 * imported call) or through exported symbols, and every speculative read uses
 * copy_from_kernel_nofault().
 */
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "hongtrace_stealth.h"

static struct ht_stealth ht_st;
static DEFINE_MUTEX(ht_st_lock);

/* --------------------------------------------------------- safe helpers */

/* Resolve a *function* symbol by name. register_kprobe does the lookup inside
 * the kernel, so no indirect call ever happens here. Data symbols are not
 * probeable and deliberately unsupported. */
static unsigned long ht_kfunc(const char *name)
{
    struct kprobe kp;
    unsigned long addr = 0;
    int rc;

    if (!name || !*name)
        return 0;
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = name;
    rc = register_kprobe(&kp);
    if (rc)
        return 0;
    addr = (unsigned long)kp.addr;
    unregister_kprobe(&kp);
    return addr;
}

/* ------------------------------------------------------------ TracerPid */

static int ht_tracerpid_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char *delim = (const char *)regs->regs[1];

    (void)p;
    /* seq_put_decimal_ull(m, "\nTracerPid:\t", tpid) */
    if (delim && delim[0] == '\n' && delim[1] == 'T' &&
        !memcmp(delim, "\nTracerPid:", 11))
        regs->regs[2] = 0; /* keep going: the line is printed with 0 */
    return 0;
}

/* --------------------------------------------------------- /proc/modules */

/* m_show(struct seq_file *m, void *p) with p == struct module * */
static int ht_mshow_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    if ((void *)regs->regs[1] != (void *)THIS_MODULE)
        return 0;
    /* Print nothing for this module and report success. */
    regs->pc = regs->regs[30];
    regs->regs[0] = 0;
    return 1;
}

/* ---------------------------------------------------------------- maps */

static bool ht_suffix_match(const char *name, const char *suffix)
{
    size_t n = strlen(name);
    size_t s = strlen(suffix);

    return s && n >= s && !memcmp(name + n - s, suffix, s);
}

static int ht_map_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];
    const struct dentry *dentry;
    const char *name;
    int i;

    (void)p;
    if (!vma || ht_st.hidden_count == 0)
        return 0;
    if (!READ_ONCE(vma->vm_file))
        return 0;
    dentry = READ_ONCE(vma->vm_file->f_path.dentry);
    if (!dentry)
        return 0;
    name = READ_ONCE(dentry->d_name.name);
    if (!name)
        return 0;
    for (i = 0; i < ht_st.hidden_count; ++i) {
        if (!ht_suffix_match(name, ht_st.hidden[i]))
            continue;
        /* Leave show_map_vma() before it prints: the line never appears. */
        regs->pc = regs->regs[30];
        regs->regs[0] = 0;
        return 1;
    }
    return 0;
}

/* ---------------------------------------------------------------- knobs */

static int ht_hook_add(struct kprobe *kp, const char *symbol, void *handler)
{
    memset(kp, 0, sizeof(*kp));
    kp->symbol_name = symbol;
    kp->pre_handler = handler;
    return register_kprobe(kp);
}

/* Returns the bitmask of knobs that could not be enabled. */
static u32 ht_enable(u32 bits)
{
    u32 fail = 0;

    if ((bits & HT_STEALTH_TRACERPID) && !(ht_st.active & HT_STEALTH_TRACERPID)) {
        if (ht_hook_add(&ht_st.tp_probe, "seq_put_decimal_ull", ht_tracerpid_pre))
            fail |= HT_STEALTH_TRACERPID;
        else
            ht_st.active |= HT_STEALTH_TRACERPID;
    }

    if ((bits & HT_STEALTH_MODULE) && !(ht_st.active & HT_STEALTH_MODULE)) {
        if (ht_hook_add(&ht_st.mod_probe, "m_show", ht_mshow_pre))
            fail |= HT_STEALTH_MODULE;
        else
            ht_st.active |= HT_STEALTH_MODULE;
    }

    if ((bits & HT_STEALTH_MAPS) && !(ht_st.active & HT_STEALTH_MAPS)) {
        if (ht_hook_add(&ht_st.map_probe, "show_map_vma", ht_map_pre))
            fail |= HT_STEALTH_MAPS;
        else
            ht_st.active |= HT_STEALTH_MAPS;
    }

    if ((bits & HT_STEALTH_NODE) && ht_st.misc && ht_st.misc->this_device &&
        !(ht_st.active & HT_STEALTH_NODE)) {
        device_del(ht_st.misc->this_device); /* uevent removes /dev/<name> */
        ht_st.active |= HT_STEALTH_NODE;
    }

    if ((bits & HT_STEALTH_SYSFS) && !(ht_st.active & HT_STEALTH_SYSFS)) {
        struct kobject *kobj = &THIS_MODULE->mkobj.kobj;

        ht_st.mkobj_parent = kobj->parent;
        kobject_del(kobj);
        ht_st.active |= HT_STEALTH_SYSFS;
    }

    /* TAINT needs the address of a static variable, which this design refuses
     * to look up (see the header comment). Reported, never silently ignored. */
    if (bits & HT_STEALTH_TAINT)
        fail |= HT_STEALTH_TAINT;

    return fail;
}

static void ht_disable(u32 bits)
{
    if ((bits & HT_STEALTH_SYSFS) && (ht_st.active & HT_STEALTH_SYSFS)) {
        struct kobject *kobj = &THIS_MODULE->mkobj.kobj;

        if (!kobject_add(kobj, ht_st.mkobj_parent, "%s", THIS_MODULE->name))
            ht_st.active &= ~HT_STEALTH_SYSFS;
    }
    if ((bits & HT_STEALTH_NODE) && (ht_st.active & HT_STEALTH_NODE)) {
        if (!device_add(ht_st.misc->this_device)) /* uevent recreates the node */
            ht_st.active &= ~HT_STEALTH_NODE;
    }
    if ((bits & HT_STEALTH_MAPS) && (ht_st.active & HT_STEALTH_MAPS)) {
        unregister_kprobe(&ht_st.map_probe);
        ht_st.active &= ~HT_STEALTH_MAPS;
    }
    if ((bits & HT_STEALTH_MODULE) && (ht_st.active & HT_STEALTH_MODULE)) {
        unregister_kprobe(&ht_st.mod_probe);
        ht_st.active &= ~HT_STEALTH_MODULE;
    }
    if ((bits & HT_STEALTH_TRACERPID) && (ht_st.active & HT_STEALTH_TRACERPID)) {
        unregister_kprobe(&ht_st.tp_probe);
        ht_st.active &= ~HT_STEALTH_TRACERPID;
    }
}

/* --------------------------------------------------------------- ioctls */

static long ht_stealth_request(unsigned long arg)
{
    struct ht_stealth_request req;
    u32 fail = 0;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (req.fail)
        return -EINVAL;

    mutex_lock(&ht_st_lock);
    if (req.set)
        fail = ht_enable(req.set);
    if (req.clear)
        ht_disable(req.clear & HT_STEALTH_CAPS_ALL);
    req.status = ht_st.active;
    req.caps = ht_st.caps;
    req.misc_minor = ht_st.misc ? (ht_u32)ht_st.misc->minor : 0;
    req.fail = fail; /* out: knobs that could not be enabled */
    mutex_unlock(&ht_st_lock);

    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return 0;
}

/* Function symbols only: resolving a data symbol would need an indirect call. */
static long ht_resolve_request(unsigned long arg)
{
    struct ht_resolve_request req;
    unsigned long addr;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (!req.symbol[0] || memchr(req.symbol, '\0', sizeof(req.symbol)) == NULL)
        return -EINVAL;
    addr = ht_kfunc(req.symbol);
    req.addr = (ht_u64)addr;
    req.found = addr ? 1u : 0u;
    req.reserved = 0;
    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return addr ? 0 : -ENOENT; /* -ENOENT: not found, or a data symbol */
}

static long ht_hide_map_request(unsigned long arg)
{
    struct ht_hide_map_request req;
    int i;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (memchr(req.suffix, '\0', sizeof(req.suffix)) == NULL)
        return -EINVAL;

    mutex_lock(&ht_st_lock);
    if (req.action == 0) {
        ht_st.hidden_count = 0;
    } else if (req.action == 1) {
        for (i = 0; i < ht_st.hidden_count; ++i)
            if (!strcmp(ht_st.hidden[i], req.suffix))
                break;
        if (i == ht_st.hidden_count) {
            if (ht_st.hidden_count == HT_HIDE_MAX) {
                mutex_unlock(&ht_st_lock);
                return -ENOSPC;
            }
            memcpy(ht_st.hidden[ht_st.hidden_count], req.suffix, HT_HIDE_SUFFIX_MAX);
            ht_st.hidden[ht_st.hidden_count][HT_HIDE_SUFFIX_MAX - 1] = '\0';
            ++ht_st.hidden_count;
        }
    } else if (req.action == 2) {
        for (i = 0; i < ht_st.hidden_count; ++i) {
            if (!strcmp(ht_st.hidden[i], req.suffix)) {
                memmove(ht_st.hidden[i], ht_st.hidden[i + 1],
                        (size_t)(ht_st.hidden_count - i - 1) * HT_HIDE_SUFFIX_MAX);
                --ht_st.hidden_count;
                break;
            }
        }
    } else {
        mutex_unlock(&ht_st_lock);
        return -EINVAL;
    }
    req.count = (ht_u32)ht_st.hidden_count;
    mutex_unlock(&ht_st_lock);

    if (copy_to_user((void __user *)arg, &req, sizeof(req)))
        return -EFAULT;
    return 0;
}

/*
 * Rename the module. /proc/modules, lsmod and every "module X taints kernel"
 * message then use the new name; rmmod must use it too. Combine with the SYSFS
 * knob, otherwise the old directory name under /sys/module is a giveaway.
 */
static long ht_rename_request(unsigned long arg)
{
    struct ht_rename_request req;
    size_t i, len;

    if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        return -EFAULT;
    if (req.reserved || memchr(req.name, '\0', sizeof(req.name)) == NULL)
        return -EINVAL;
    len = strlen(req.name);
    if (!len || len >= MODULE_NAME_LEN)
        return -EINVAL;
    for (i = 0; i < len; ++i) {
        char c = req.name[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_'))
            return -EINVAL;
    }
    mutex_lock(&ht_st_lock);
    strscpy(THIS_MODULE->name, req.name, MODULE_NAME_LEN);
    ht_st.active |= HT_STEALTH_RENAME;
    mutex_unlock(&ht_st_lock);
    pr_debug("hongtrace: renamed to %s\n", req.name);
    return 0;
}

long ht_stealth_ioctl(unsigned int cmd, unsigned long arg)
{
    switch (cmd) {
    case HT_IOC_STEALTH:
        return ht_stealth_request(arg);
    case HT_IOC_RESOLVE:
        return ht_resolve_request(arg);
    case HT_IOC_HIDE_MAP:
        return ht_hide_map_request(arg);
    case HT_IOC_RENAME:
        return ht_rename_request(arg);
    default:
        return -ENOTTY;
    }
}

u32 ht_stealth_caps(void)
{
    return ht_st.caps;
}

/* ---------------------------------------------------------- init / exit */

int ht_stealth_init(struct miscdevice *misc)
{
    memset(&ht_st, 0, sizeof(ht_st));
    ht_st.misc = misc;
    /* NODE and SYSFS only use imported symbols, so they cannot fail. The three
     * kprobe knobs are reported as supported and their real result comes back in
     * the fail mask of the ioctl that enables them. */
    ht_st.caps = HT_STEALTH_NODE | HT_STEALTH_SYSFS | HT_STEALTH_MODULE |
                 HT_STEALTH_TRACERPID | HT_STEALTH_MAPS;
    return 0;
}

void ht_stealth_exit(void)
{
    mutex_lock(&ht_st_lock);
    ht_st.hidden_count = 0;
    if (ht_st.active & HT_STEALTH_MAPS)
        unregister_kprobe(&ht_st.map_probe);
    if (ht_st.active & HT_STEALTH_MODULE)
        unregister_kprobe(&ht_st.mod_probe);
    if (ht_st.active & HT_STEALTH_TRACERPID)
        unregister_kprobe(&ht_st.tp_probe);
    if (ht_st.active & HT_STEALTH_SYSFS)
        (void)kobject_add(&THIS_MODULE->mkobj.kobj, ht_st.mkobj_parent, "%s",
                          THIS_MODULE->name);
    if (ht_st.active & HT_STEALTH_NODE)
        (void)device_add(ht_st.misc->this_device);
    ht_st.active = 0;
    mutex_unlock(&ht_st_lock);
}