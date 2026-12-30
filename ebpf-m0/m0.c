// SPDX-License-Identifier: GPL-2.0
// Dùng: sudo ./m0 kprobe   hoặc   sudo ./m0 fentry
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include "m0.skel.h"

#define DIR_PATH  "/tmp/sandbox_victim"
#define FILE_PATH DIR_PATH "/m0.txt"

static int ring_count;

static int on_event(void *ctx, void *data, size_t len)
{
    (void)ctx; (void)data; (void)len;
    ring_count++;
    return 0;
}

int main(int argc, char **argv)
{
    int use_fentry, fd, go[2], status = 0, stopped = 0, rc = 1;
    struct stat st_ns, st_file;
    struct m0_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    pid_t child, got = 0;

    if (argc != 2 || (strcmp(argv[1], "kprobe") && strcmp(argv[1], "fentry"))) {
        fprintf(stderr, "Dùng: sudo %s kprobe|fentry\n", argv[0]);
        return 2;
    }
    use_fentry = !strcmp(argv[1], "fentry");

    mkdir(DIR_PATH, 0755);
    fd = open(FILE_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd < 0 || fstat(fd, &st_file) || stat("/proc/self/ns/pid", &st_ns) || pipe(go)) {
        perror("chuẩn bị");
        return 1;
    }

    child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }
    if (child == 0) {
        char c;
        close(go[1]);
        if (read(go[0], &c, 1) != 1)    /* chờ cha nạp xong BPF */
            _exit(1);
        if (write(fd, "hello", 5) != 5)
            _exit(1);
        _exit(0);                       /* tới đây nghĩa là không bị dừng kịp */
    }
    close(go[0]);

    skel = m0_bpf__open();
    if (!skel) {
        fprintf(stderr, "FAIL: không mở được BPF object\n");
        goto out;
    }
    skel->rodata->ns_dev = st_ns.st_dev;
    skel->rodata->ns_ino = st_ns.st_ino;
    skel->rodata->target_tgid = child;
    bpf_program__set_autoload(skel->progs.kp_vfs_write, !use_fentry);
    bpf_program__set_autoload(skel->progs.fe_vfs_write, use_fentry);

    if (m0_bpf__load(skel)) {
        fprintf(stderr, "FAIL: nạp %s thất bại: %s\n", argv[1], strerror(errno));
        goto out;
    }
    if (m0_bpf__attach(skel)) {
        fprintf(stderr, "FAIL: gắn %s thất bại: %s\n", argv[1], strerror(errno));
        goto out;
    }
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "FAIL: không tạo được ring buffer\n");
        goto out;
    }

    if (write(go[1], "x", 1) != 1)
        goto out;

    for (int i = 0; i < 300; i++) {     /* tối đa khoảng 3 giây */
        got = waitpid(child, &status, WNOHANG | WUNTRACED);
        if (got == child)
            break;
        usleep(10000);
    }
    stopped = got == child && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP;
    ring_buffer__poll(rb, 200);

    unsigned int kdev = (major(st_file.st_dev) << 20) | minor(st_file.st_dev);

    printf("hook              : %s/vfs_write\n", argv[1]);
    printf("số lần hook trúng : %u\n", skel->bss->hits);
    printf("bpf_send_signal   : %lld (0 = thành công)\n", (long long)skel->data->signal_ret);
    printf("tiến trình con    : %s\n", stopped ? "BỊ DỪNG bằng SIGSTOP" : "KHÔNG bị dừng");
    printf("ring buffer       : %d sự kiện\n", ring_count);
    printf("PID trong máy ảo  : %d | PID trong nhân gốc: %u\n", child, skel->bss->root_tgid);
    printf("inode             : nhân %llu | stat %llu\n",
           (unsigned long long)skel->bss->file_ino, (unsigned long long)st_file.st_ino);
    printf("dev               : nhân %u | stat %u -> %s\n", skel->bss->file_dev, kdev,
           skel->bss->file_dev == kdev ? "KHỚP" : "LỆCH");

    rc = !(stopped && skel->data->signal_ret == 0 && ring_count == 1);
    printf("KẾT QUẢ           : %s\n", rc ? "FAIL" : "PASS");

out:
    if (got != child || WIFSTOPPED(status)) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
    ring_buffer__free(rb);
    m0_bpf__destroy(skel);
    close(go[1]);
    close(fd);
    unlink(FILE_PATH);
    return rc;
}