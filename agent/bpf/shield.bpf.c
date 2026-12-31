// SPDX-License-Identifier: GPL-2.0
// Sprint 1: ghi vào tệp canary -> SIGSTOP -> đẩy sự kiện qua ring buffer.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

#define SIGSTOP_NUM   19
#define MAY_WRITE_BIT 0x2
#define MODE_TYPE     0170000
#define MODE_REG      0100000

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct file_key);
    __type(value, __u8);
} canary_files SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u8);
} self_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} frozen_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_counter SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct shield_config);
} shield_cfg SEC(".maps");

static __always_inline void handle_file(struct file *file, __u8 event_type)
{
    __u32 zero = 0, tgid, tid;
    struct bpf_pidns_info ns = {};
    struct file_key key = {};
    struct shield_config *cfg;
    struct task_struct *task;
    struct fs_event_t *e;
    __u64 start, *frozen;
    __u8 action = ACT_NONE;

    cfg = bpf_map_lookup_elem(&shield_cfg, &zero);
    if (!cfg)
        return;
    /* PID theo namespace của agent; lỗi = tiến trình ở namespace khác */
    if (bpf_get_ns_current_pid_tgid(cfg->ns_dev, cfg->ns_ino, &ns, sizeof(ns)))
        return;
    tgid = ns.tgid;
    tid = ns.pid;
    if (tgid == 1 || bpf_map_lookup_elem(&self_pids, &tgid))
        return;
    if ((BPF_CORE_READ(file, f_inode, i_mode) & MODE_TYPE) != MODE_REG)
        return;

    task = bpf_get_current_task_btf();
    start = BPF_CORE_READ(task, group_leader, start_boottime);

    /* Tiến trình đã bị đóng băng mà lại chạy: dừng tiếp */
    frozen = bpf_map_lookup_elem(&frozen_pids, &tgid);
    if (frozen && *frozen == start && cfg->enforce)
        bpf_send_signal(SIGSTOP_NUM);

    key.inode = BPF_CORE_READ(file, f_inode, i_ino);
    key.dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
    if (!bpf_map_lookup_elem(&canary_files, &key))
        return;

    if (cfg->enforce) {
        if (bpf_send_signal(SIGSTOP_NUM) == 0) {
            action = ACT_SIGSTOP_SENT;
            bpf_map_update_elem(&frozen_pids, &tgid, &start, BPF_ANY);
        } else {
            action = ACT_SIGSTOP_FAILED;
        }
    }

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __u64 *drops = bpf_map_lookup_elem(&drop_counter, &zero);
        if (drops)
            (*drops)++;
        return;
    }

    /* Vùng reserve không được xóa sẵn: gán mọi trường */
    e->ts_ns = bpf_ktime_get_ns();
    e->inode = key.inode;
    e->parent_inode = BPF_CORE_READ(file, f_path.dentry, d_parent, d_inode, i_ino);
    e->new_parent_inode = 0;
    e->file_offset = BPF_CORE_READ(file, f_pos);
    e->proc_start_ns = start;
    e->exe_inode = BPF_CORE_READ(task, mm, exe_file, f_inode, i_ino);
    e->dev = key.dev;
    e->exe_dev = BPF_CORE_READ(task, mm, exe_file, f_inode, i_sb, s_dev);
    e->pid = tgid;
    e->tid = tid;
    e->write_len = 0;
    e->flags = FLAG_CANARY;
    e->sample_len = 0;
    e->event_type = event_type;
    e->kernel_action = action;
    e->_pad = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_probe_read_kernel_str(e->filename, sizeof(e->filename),
                              BPF_CORE_READ(file, f_path.dentry, d_name.name));
    e->new_filename[0] = 0;
    bpf_ringbuf_submit(e, 0);
}

SEC("lsm/file_permission")
int BPF_PROG(shield_file_permission, struct file *file, int mask)
{
    if (mask & MAY_WRITE_BIT)
        handle_file(file, EVT_WRITE);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";