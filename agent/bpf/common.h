#ifndef __SHIELD_COMMON_H__
#define __SHIELD_COMMON_H__

/* Phía BPF: include "vmlinux.h" trước file này. Phía user-space: dùng <linux/types.h>. */
#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define MAX_COMM_LEN      16
#define MAX_FILENAME_LEN  256
#define SAMPLE_BUF_LEN    1024
#define MAX_DIR_DEPTH     16
#define RINGBUF_SIZE      (16 * 1024 * 1024)

enum event_type {
    EVT_OPEN     = 1,  /* mở tệp với quyền ghi */
    EVT_WRITE    = 2,
    EVT_RENAME   = 3,
    EVT_UNLINK   = 4,
    EVT_TRUNCATE = 5,
};

enum kernel_action {
    ACT_NONE            = 0,
    ACT_SIGSTOP_SENT    = 1,
    ACT_SIGSTOP_FAILED  = 2,
};

enum event_flag {
    FLAG_CANARY      = 1 << 0,  /* đối tượng là tệp bẫy */
    FLAG_TRUSTED_EXE = 1 << 1,  /* exe nằm trong whitelist */
    FLAG_NAME_TRUNC  = 1 << 2,  /* tên tệp bị cắt */
    FLAG_SAMPLE_FAIL = 1 << 3,  /* không đọc được buffer user */
};

struct shield_config {
    __u64 ns_dev;    /* stat("/proc/self/ns/pid").st_dev */
    __u64 ns_ino;    /* ... .st_ino */
    __u8  enforce;   /* 0 = dry-run, 1 = chặn */
    __u8  _pad[7];
};

struct file_key {
    __u64 inode;
    __u32 dev;
    __u32 _pad;   /* luôn = 0, vì map so khớp theo từng byte */
};

struct fs_event_t {
    __u64 ts_ns;
    __u64 inode;              /* 0 nếu không xác định */
    __u64 parent_inode;       /* thư mục cha (nguồn) */
    __u64 new_parent_inode;   /* chỉ EVT_RENAME */
    __u64 file_offset;
    __u64 proc_start_ns;      /* group_leader->start_boottime */
    __u64 exe_inode;
    __u32 dev;
    __u32 exe_dev;
    __u32 pid;
    __u32 tid;
    __u32 write_len;
    __u32 flags;              /* enum event_flag */
    __u16 sample_len;         /* 0..SAMPLE_BUF_LEN */
    __u8  event_type;
    __u8  kernel_action;
    __u32 _pad;
    char  comm[MAX_COMM_LEN];
    char  filename[MAX_FILENAME_LEN];
    char  new_filename[MAX_FILENAME_LEN];
    __u8  sample[SAMPLE_BUF_LEN];
};

_Static_assert(sizeof(struct fs_event_t) == 1640, "fs_event_t layout changed");
_Static_assert(sizeof(struct file_key) == 16, "file_key layout changed");

#endif