// SPDX-License-Identifier: GPL-2.0
// Dùng: sudo ./build/shield-agent [--enforce]     (mặc định: dry-run)
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "alert.h"
#include "canary.h"
#include "shield.skel.h"

#define HOST_ID "ebpf-lab-arm64"

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

static int on_event(void *ctx, void *data, size_t len)
{
    const struct fs_event_t *e = data;
    const char *path;

    (void)ctx;
    if (len != sizeof(*e))
        return 0;
    path = canary_path(e->dev, e->inode);
    alert_print(e, HOST_ID, path ? path : "");
    return 0;
}

static int setup_maps(struct shield *skel, int enforce)
{
    struct shield_config cfg = {0};
    struct stat st;
    __u32 zero = 0, self = getpid();
    __u8 one = 1;

    if (stat("/proc/self/ns/pid", &st))
        return -1;
    cfg.ns_dev = st.st_dev;
    cfg.ns_ino = st.st_ino;
    cfg.enforce = enforce;
    if (bpf_map_update_elem(bpf_map__fd(skel->maps.shield_cfg), &zero, &cfg, BPF_ANY))
        return -1;
    return bpf_map_update_elem(bpf_map__fd(skel->maps.self_pids), &self, &one, BPF_ANY);
}

int main(int argc, char **argv)
{
    struct ring_buffer *rb = NULL;
    struct shield *skel;
    int enforce = 0, rc = 1;

    if (argc == 2 && !strcmp(argv[1], "--enforce")) {
        enforce = 1;
    } else if (argc != 1) {
        fprintf(stderr, "Dùng: sudo %s [--enforce]\n", argv[0]);
        return 2;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "Cần chạy bằng sudo\n");
        return 1;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    skel = shield__open_and_load();
    if (!skel) {
        fprintf(stderr, "không nạp được BPF: %s\n", strerror(errno));
        return 1;
    }
    /* Thứ tự: cấu hình -> canary -> gắn hook */
    if (setup_maps(skel, enforce)) {
        fprintf(stderr, "không ghi được map cấu hình\n");
        goto out;
    }
    if (canary_init(bpf_map__fd(skel->maps.canary_files))) {
        fprintf(stderr, "không tạo được canary: %s\n", strerror(errno));
        goto out;
    }
    if (shield__attach(skel)) {
        fprintf(stderr, "không gắn được hook: %s\n", strerror(errno));
        goto out;
    }
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "không tạo được ring buffer\n");
        goto out;
    }
    fprintf(stderr, "shield-agent sẵn sàng (%s). Ctrl+C để thoát.\n",
            enforce ? "enforce" : "dry-run");

    while (!stop) {
        int n = ring_buffer__poll(rb, 500);
        if (n < 0 && n != -EINTR) {
            fprintf(stderr, "lỗi ring buffer: %d\n", n);
            goto out;
        }
        canary_refresh();
    }
    rc = 0;
    fprintf(stderr, "đã thoát; tiến trình đang bị đóng băng vẫn giữ trạng thái T\n");
out:
    ring_buffer__free(rb);
    shield__destroy(skel);
    canary_close();
    return rc;
}