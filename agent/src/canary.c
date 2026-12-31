// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "canary.h"

#define CONTENT "SHIELD CANARY - du lieu gia, khong sua tep nay\n"

struct canary {
    const char *name;
    char path[256];
    struct file_key key;
    int loaded;
};

static struct canary canaries[] = {
    { .name = "00_tai_chinh.docx" },
    { .name = "zz_sao_luu.xlsx" },
};
#define N_CANARY (sizeof(canaries) / sizeof(canaries[0]))

static int dir_fd = -1;
static int bpf_map = -1;

static int canary_create(struct canary *c)
{
    size_t len = strlen(CONTENT);
    struct stat st;
    int fd;

    if (c->loaded) {
        bpf_map_delete_elem(bpf_map, &c->key);
        c->loaded = 0;
    }
    if (unlinkat(dir_fd, c->name, 0) && errno != ENOENT)
        return -1;
    fd = openat(dir_fd, c->name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0666);
    if (fd < 0)
        return -1;
    /* 0666 để giả lập chạy bằng user thường cũng ghi được */
    if (fchmod(fd, 0666) || write(fd, CONTENT, len) != (ssize_t)len || fstat(fd, &st)) {
        close(fd);
        return -1;
    }
    close(fd);

    memset(&c->key, 0, sizeof(c->key));
    c->key.inode = st.st_ino;
    c->key.dev = ((__u32)major(st.st_dev) << 20) | minor(st.st_dev);
    __u8 one = 1;
    if (bpf_map_update_elem(bpf_map, &c->key, &one, BPF_ANY))
        return -1;
    c->loaded = 1;
    return 0;
}

static int canary_intact(const struct canary *c)
{
    char buf[sizeof(CONTENT) + 1];
    struct stat st;
    ssize_t n;
    int fd;

    fd = openat(dir_fd, c->name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_ino != c->key.inode) {
        close(fd);
        return 0;
    }
    n = read(fd, buf, sizeof(buf));
    close(fd);
    return n == (ssize_t)strlen(CONTENT) && !memcmp(buf, CONTENT, n);
}

int canary_init(int map_fd)
{
    bpf_map = map_fd;
    if (mkdir(SANDBOX_DIR, 0777) && errno != EEXIST)
        return -1;
    /* O_NOFOLLOW: từ chối nếu sandbox là symlink trỏ đi nơi khác */
    dir_fd = open(SANDBOX_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dir_fd < 0 || fchmod(dir_fd, 0777))
        return -1;
    for (size_t i = 0; i < N_CANARY; i++) {
        snprintf(canaries[i].path, sizeof(canaries[i].path), "%s/%s",
                 SANDBOX_DIR, canaries[i].name);
        if (canary_create(&canaries[i]))
            return -1;
        fprintf(stderr, "canary: %s\n", canaries[i].path);
    }
    return 0;
}

void canary_refresh(void)
{
    for (size_t i = 0; i < N_CANARY; i++) {
        if (canaries[i].loaded && canary_intact(&canaries[i]))
            continue;
        if (canary_create(&canaries[i]))
            fprintf(stderr, "không tạo lại được %s: %s\n",
                    canaries[i].path, strerror(errno));
    }
}

const char *canary_path(__u32 dev, __u64 inode)
{
    for (size_t i = 0; i < N_CANARY; i++)
        if (canaries[i].loaded && canaries[i].key.dev == dev &&
            canaries[i].key.inode == inode)
            return canaries[i].path;
    return NULL;
}

void canary_close(void)
{
    if (dir_fd >= 0)
        close(dir_fd);
    dir_fd = -1;
}