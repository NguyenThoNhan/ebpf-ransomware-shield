// SPDX-License-Identifier: GPL-2.0
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "alert.h"

/* Độ dài chuỗi UTF-8 hợp lệ bắt đầu tại s, 0 nếu không hợp lệ */
static int utf8_len(const unsigned char *s)
{
    unsigned int cp, min;
    int n;

    if (s[0] < 0x80)
        return 1;
    if ((s[0] & 0xe0) == 0xc0) { n = 2; cp = s[0] & 0x1f; min = 0x80; }
    else if ((s[0] & 0xf0) == 0xe0) { n = 3; cp = s[0] & 0x0f; min = 0x800; }
    else if ((s[0] & 0xf8) == 0xf0) { n = 4; cp = s[0] & 0x07; min = 0x10000; }
    else return 0;
    for (int i = 1; i < n; i++) {
        if ((s[i] & 0xc0) != 0x80)
            return 0;
        cp = (cp << 6) | (s[i] & 0x3f);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
        return 0;
    return n;
}

void json_escape(char *dst, size_t size, const char *src)
{
    const unsigned char *s = (const unsigned char *)src;
    size_t o = 0;

    while (*s && o + 7 < size) {
        int n = utf8_len(s);
        if (n == 0) {
            o += snprintf(dst + o, size - o, "\\ufffd");
            s++;
        } else if (*s == '"' || *s == '\\') {
            dst[o++] = '\\';
            dst[o++] = *s++;
        } else if (*s < 0x20) {
            o += snprintf(dst + o, size - o, "\\u%04x", *s++);
        } else {
            memcpy(dst + o, s, n);
            o += n;
            s += n;
        }
    }
    dst[o] = '\0';
}

struct proc_info {
    int ppid, pgid;
    unsigned int uid;
    char exe[4096];
};

/* Đọc /proc/<pid>; bỏ qua nếu tiến trình đã thoát hoặc PID đã bị dùng lại */
static void read_proc(unsigned int pid, unsigned long long ticks, struct proc_info *p)
{
    char path[64], buf[1024], *r;
    unsigned long long start = 0;
    int ppid = 0, pgid = 0;
    ssize_t n;
    FILE *f;

    memset(p, 0, sizeof(*p));
    snprintf(path, sizeof(path), "/proc/%u/stat", pid);
    f = fopen(path, "r");
    if (!f)
        return;
    r = fgets(buf, sizeof(buf), f);
    fclose(f);
    if (!r || !(r = strrchr(buf, ')')))
        return;
    /* trường 3..5, bỏ 16 trường, rồi starttime (trường 22) */
    if (sscanf(r + 1, " %*c %d %d %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %llu",
               &ppid, &pgid, &start) != 3)
        return;
    if (start + 1 < ticks || start > ticks + 1)
        return;
    p->ppid = ppid;
    p->pgid = pgid;

    snprintf(path, sizeof(path), "/proc/%u/status", pid);
    f = fopen(path, "r");
    if (f) {
        while (fgets(buf, sizeof(buf), f))
            if (sscanf(buf, "Uid: %u", &p->uid) == 1)
                break;
        fclose(f);
    }
    snprintf(path, sizeof(path), "/proc/%u/exe", pid);
    n = readlink(path, p->exe, sizeof(p->exe) - 1);
    if (n > 0)
        p->exe[n] = '\0';
}

static void new_uuid(char out[37])
{
    FILE *f = fopen("/proc/sys/kernel/random/uuid", "r");

    if (!f || fscanf(f, "%36s", out) != 1)
        strcpy(out, "00000000-0000-4000-8000-000000000000");
    if (f)
        fclose(f);
}

/* Cùng một tiến trình dùng cùng một event_id */
static const char *event_id_for(unsigned int pid, unsigned long long start)
{
    static struct { unsigned int pid; unsigned long long start; char id[37]; } tab[64];
    static unsigned int next;

    for (int i = 0; i < 64; i++)
        if (tab[i].pid == pid && tab[i].start == start)
            return tab[i].id;
    unsigned int i = next++ % 64;
    tab[i].pid = pid;
    tab[i].start = start;
    new_uuid(tab[i].id);
    return tab[i].id;
}

void alert_print(const struct fs_event_t *e, const char *host_id, const char *path)
{
    unsigned long long ticks =
        e->proc_start_ns / (1000000000ULL / (unsigned long long)sysconf(_SC_CLK_TCK));
    char comm_raw[MAX_COMM_LEN + 1] = {0};
    char host[128], comm[128], exe[8192], file[2048], msg_id[37], when[32];
    struct proc_info p;
    struct timespec ts;
    struct tm tm;

    read_proc(e->pid, ticks, &p);
    memcpy(comm_raw, e->comm, MAX_COMM_LEN);
    json_escape(host, sizeof(host), host_id);
    json_escape(comm, sizeof(comm), comm_raw);
    json_escape(exe, sizeof(exe), p.exe);
    json_escape(file, sizeof(file), path);
    new_uuid(msg_id);
    clock_gettime(CLOCK_REALTIME, &ts);
    gmtime_r(&ts.tv_sec, &tm);
    strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%S", &tm);

    printf("{\"schema_version\":2,\"msg_type\":\"alert\",\"msg_id\":\"%s\","
           "\"event_id\":\"%s\",\"host_id\":\"%s\",\"detected_at\":\"%s.%03ldZ\","
           "\"process\":{\"pid\":%u,\"ppid\":%d,\"pgid\":%d,\"uid\":%u,"
           "\"proc_start_ticks\":%llu,\"comm\":\"%s\",\"exe_path\":\"%s\"},"
           "\"state\":\"%s\",\"trigger_reason\":\"CANARY_HIT\",\"risk_score\":1.0,"
           "\"sample_paths\":[\"%s\"]}\n",
           msg_id, event_id_for(e->pid, e->proc_start_ns), host, when, ts.tv_nsec / 1000000,
           e->pid, p.ppid, p.pgid, p.uid, ticks, comm, exe,
           e->kernel_action == ACT_SIGSTOP_SENT ? "FROZEN" : "MONITORING", file);
    fflush(stdout);
}