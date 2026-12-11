#!/system/bin/sh
# On-device export audit: an exported symbol has a ksymtab/kstrtab entry.
for s in access_process_vm find_vpid get_pid_task __put_task_struct \
         register_kprobe unregister_kprobe kvmalloc_node misc_register \
         misc_deregister ktime_get_ns wake_up_interruptible \
         uprobe_register uprobe_unregister kallsyms_lookup_name ulong_oops; do
    n=$(grep -c "ksymtab.*$s\$\|ksymtab_gpl_$s\$\|__ksymtab_.*$s\$\|__kstrtab_$s\$" /proc/kallsyms 2>/dev/null)
    v=$(grep " $s\$" /proc/kallsyms | head -n 1 | cut -d' ' -f1)
    printf '%-24s ksymtab_entries=%s address=%s\n' "$s" "${n:-0}" "${v:-none}"
done