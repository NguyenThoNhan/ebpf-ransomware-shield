#!/usr/bin/env bash
# Kiểm tra nhân cho mốc M0. Chạy: bash check.sh
echo "== 1. Nhân và kiến trúc =="
uname -r; uname -m; grep PRETTY_NAME /etc/os-release

echo "== 2. BTF =="
ls -l /sys/kernel/btf/vmlinux

echo "== 3. LSM =="
[ -f /sys/kernel/security/lsm ] || sudo mount -t securityfs securityfs /sys/kernel/security
cat /sys/kernel/security/lsm; echo

echo "== 4. Cờ cấu hình nhân =="
if [ -r /proc/config.gz ]; then
  zcat /proc/config.gz | grep -E '^CONFIG_(BPF|BPF_SYSCALL|BPF_JIT|BPF_EVENTS|BPF_LSM|KPROBES|FTRACE|DEBUG_INFO_BTF|SECURITY|DYNAMIC_FTRACE_WITH_DIRECT_CALLS)='
else
  echo "Không có /proc/config.gz"
fi

echo "== 5. Hàm nhân sẽ hook =="
for f in security_file_open vfs_write vfs_rename vfs_unlink do_truncate; do
  if sudo grep -qE " [tT] ${f}(\.[a-z0-9_.]+)?$" /proc/kallsyms; then echo "OK    $f"; else echo "THIEU $f"; fi
done

echo "== 6. PID namespace và filesystem =="
sudo readlink /proc/self/ns/pid
findmnt -no TARGET,FSTYPE --target /tmp