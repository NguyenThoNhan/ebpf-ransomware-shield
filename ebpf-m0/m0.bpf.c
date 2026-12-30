// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define SIGSTOP_NUM 19

/* Loader gán trước khi nạp */
const volatile __u64 ns_dev = 0;
const volatile __u64 ns_ino = 0;
const volatile __u32 target_tgid = 0;   /* PID nhìn thấy trong máy ảo */

/* Kết quả, loader đọc lại */
__u32 hits = 0;
__s64 signal_ret = -999;
__u32 root_tgid = 0;                    /* PID nhìn từ nhân gốc */
__u32 file_dev = 0;
__u64 file_ino = 0;

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096 * 16);
} events SEC(".maps");

static __always_inline int handle_write(struct file *file)
{
    struct bpf_pidns_info ns = {};

    if (bpf_get_ns_current_pid_tgid(ns_dev, ns_ino, &ns, sizeof(ns)))
        return 0;
    if (ns.tgid != target_tgid)         /* chỉ đụng tới tiến trình thử */
        return 0;

    hits++;
    root_tgid = bpf_get_current_pid_tgid() >> 32;
    file_ino = BPF_CORE_READ(file, f_inode, i_ino);
    file_dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
    signal_ret = bpf_send_signal(SIGSTOP_NUM);

    __u32 msg = ns.tgid;
    bpf_ringbuf_output(&events, &msg, sizeof(msg), 0);
    return 0;
}

SEC("kprobe/vfs_write")
int BPF_KPROBE(kp_vfs_write, struct file *file)
{
    return handle_write(file);
}

SEC("fentry/vfs_write")
int BPF_PROG(fe_vfs_write, struct file *file)
{
    return handle_write(file);
}

char LICENSE[] SEC("license") = "GPL";