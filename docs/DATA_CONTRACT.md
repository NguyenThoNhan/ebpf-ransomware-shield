# DATA CONTRACT — eBPF Ransomware Shield

Tài liệu này là **nguồn sự thật duy nhất** cho mọi giao tiếp giữa các tầng. Muốn đổi trường, sửa file này trước rồi mới sửa code.

## 0. Quy ước chung

| Mục | Quy ước |
|---|---|
| Thời gian trong nhân | `bpf_ktime_get_ns()`, chỉ dùng để đo khoảng cách giữa các sự kiện |
| Thời gian ra ngoài | ISO 8601 UTC, ví dụ `2026-12-30T02:26:00.123Z` |
| Định danh tệp | cặp `(dev, inode)`; chỉ riêng inode là không đủ |
| Định danh tiến trình | cặp `(pid, proc_start_ticks)` để chống PID tái sử dụng |
| `pid`, `tid`, `ppid`, `pgid` | theo **PID namespace của agent** (số nhìn thấy trong `ebpf-lab`); xem mục PID bên dưới |
| `event_id`, `msg_id`, `command_id` | UUID v4 |
| Phiên bản giao thức | `"schema_version": 2` trong mọi bản tin |

**PID namespace (bắt buộc):** các máy OrbStack dùng chung một nhân, nên `bpf_get_current_pid_tgid()` có thể trả PID khác với PID trong `ebpf-lab`.

- Agent `stat("/proc/self/ns/pid")` rồi ghi `ns_dev`, `ns_ino` vào map `shield_cfg`.
- BPF luôn lấy `pid`/`tid` bằng `bpf_get_ns_current_pid_tgid()`. Lỗi trả về nghĩa là tiến trình ở namespace khác: **bỏ qua**.
- `self_pids`, `frozen_pids`, alert và command đều dùng PID này.
- `ppid`, `pgid`, `uid`, `proc_start_ticks`, `exe_path` do agent đọc từ `/proc/<pid>/` sau khi nhận sự kiện.
- Tiến trình trong namespace con (container Docker chạy trong máy ảo) **không được giám sát** trong MVP.

**Mã hóa `dev`:** nhân dùng `(major << 20) | minor`, khác với `st_dev` của `stat()`. User-space phải tự đổi trước khi ghi vào BPF map:

```c
__u32 kdev = ((__u32)major(st.st_dev) << 20) | minor(st.st_dev);
```

**Cảnh báo filesystem:** trên btrfs, `st_dev` có thể khác `i_sb->s_dev` mà nhân nhìn thấy. Ngày đầu phải kiểm tra `findmnt /tmp`. Nếu không khớp, mount `/tmp/sandbox_victim` bằng tmpfs.

---

## Hợp đồng 1: Kernel eBPF → Agent C

### 1A. `agent/bpf/common.h`

```c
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
```

`struct fs_event_t` lớn hơn giới hạn stack BPF (512 byte): **bắt buộc** dùng `bpf_ringbuf_reserve()`. Vùng reserve không được xóa sẵn, nên phải gán mọi trường và chỉ đọc `sample[0..sample_len)`.

### 1B. BPF maps (Agent C ghi, nhân đọc)

| Map | Loại | Key → Value | Mục đích |
|---|---|---|---|
| `events` | RINGBUF | — | Gửi `fs_event_t` |
| `protected_dirs` | HASH | `file_key` → `__u8` | Gốc thư mục được giám sát |
| `canary_files` | HASH | `file_key` → `__u8` | Tệp bẫy |
| `trusted_exes` | HASH | `file_key` → `__u8` | Whitelist |
| `self_pids` | HASH | `__u32 tgid` → `__u8` | Agent và forwarder, không bao giờ chặn |
| `frozen_pids` | HASH | `__u32 tgid` → `__u64 proc_start_ns` | Gửi lại SIGSTOP nếu bị đánh thức trái phép |
| `drop_counter` | PERCPU_ARRAY | `0` → `__u64` | Đếm sự kiện rớt |
| `shield_cfg` | ARRAY | `0` → `struct shield_config` | PID namespace và chế độ chặn |

### 1C. Luật trong nhân (theo đúng thứ tự)

1. Lấy PID theo namespace của agent; lỗi thì bỏ. Bỏ qua nếu tgid thuộc `self_pids` hoặc bằng 1.
2. Chỉ xét tệp thường (`S_ISREG`); bỏ pipe, socket, thiết bị.
3. Đi ngược `d_parent` tối đa `MAX_DIR_DEPTH`; không gặp `protected_dirs` thì bỏ. Với rename, xét cả thư mục nguồn và đích.
4. Nếu tiến trình nằm trong `frozen_pids` và `enforce = 1`: gửi lại `SIGSTOP`.
5. Nếu chạm canary bằng ghi/đổi tên/xóa/truncate, hoặc mở để ghi, và exe **không** thuộc `trusted_exes`, và `enforce = 1`: `bpf_send_signal(SIGSTOP)`.
6. Đẩy sự kiện vào ring buffer. Reserve thất bại thì tăng `drop_counter` (việc chặn canary ở bước 5 vẫn đã xảy ra).

**Giới hạn của `SIGSTOP`:** tín hiệu có hiệu lực khi tiến trình rời nhân, nên thao tác đang chạy (ghi, xóa, đổi tên canary) **vẫn hoàn tất**. Canary có thể bị hỏng hoặc mất; agent phải tạo lại và cập nhật `canary_files`.

### 1D. Điểm hook (MVP): BPF LSM

Kết quả đo trên nhân `7.3.7-orbstack` (aarch64): kprobe/fentry vào `vfs_write` và `ksys_write` **không được gọi** khi `write()` (nhiều khả năng do inline); `security_file_permission` và `lsm/file_permission` được gọi, `dev`/`inode` khớp `stat`.

| Sự kiện | Hook | Đối tượng so với canary |
|---|---|---|
| `EVT_WRITE` | `lsm/file_permission` (mask có `MAY_WRITE`) | inode của file |
| `EVT_OPEN` | `lsm/file_open` (mở để ghi) | inode của file |
| `EVT_RENAME` | `lsm/inode_rename` | cả nguồn **và đích bị ghi đè** |
| `EVT_UNLINK` | `lsm/inode_unlink` | inode bị xóa |
| `EVT_TRUNCATE` | `lsm/path_truncate`, `lsm/file_truncate` | inode bị cắt |

Sprint 1 nhánh 1 chỉ hiện thực `file_permission`; các hook còn lại ở SP1-06 và phải được đo lại khi thêm.

LSM không cung cấp buffer ghi: ở Sprint 1, `write_len = 0` và `sample_len = 0`. Sprint 2 dự kiến lấy con trỏ buffer tại `tracepoint/syscalls/sys_enter_write` rồi đọc mẫu trong `file_permission` (cần thử nghiệm trước). `mmap` vẫn chưa được phủ.

Hook trả về 0 (không từ chối thao tác); việc chặn dùng `SIGSTOP`.

### 1E. Dựng đường dẫn (user-space)

Riêng Sprint 1 chỉ cần bảng `file_key → đường dẫn canary`; `dir_index` và `baseline` làm ở Sprint 2.

Khi khởi động, Agent C quét các thư mục được bảo vệ và lập:

- `dir_index`: `(dev, inode thư mục)` → đường dẫn
- `baseline`: `(dev, inode tệp)` → `{ entropy, magic_type, size }`, tính trên tối đa 1024 byte đầu

Đường dẫn sự kiện = `dir_index[parent] + "/" + filename`. Nếu thư mục cha chưa có trong chỉ mục (mới tạo), quét lại thư mục gốc.

---

## Phạm vi hợp đồng theo sprint

| Sprint | Phần hợp đồng được hiện thực |
|---|---|
| 1 | 1A, map `events`, `canary_files`, `self_pids`, `frozen_pids`, `drop_counter`, `shield_cfg`; hook 1D; `alert` rút gọn in ra stdout |
| 2 | `protected_dirs`, `dir_index`, `baseline`, luật phát hiện, đóng băng con cháu |
| 3 | Hợp đồng 2, 3, 4 (socket, forwarder, backend), `trusted_exes`, whitelist |
| 4 | WebSocket và giao diện |
| 5 | Không thêm trường mới; chỉ kiểm thử, demo, phát hành |

**Alert rút gọn của Sprint 1** (một dòng NDJSON ra stdout): `schema_version`, `msg_type`, `msg_id`, `event_id`, `host_id`, `detected_at`, `process.{pid, ppid, pgid, uid, proc_start_ticks, comm, exe_path}`, `state`, `trigger_reason`, `risk_score`, `sample_paths`. Chưa có `exe_sha256`, `frozen_pids`, `metrics`.

---

## Luật phát hiện khởi điểm (Agent C)

Các con số dưới đây là **giá trị ban đầu**, phải hiệu chỉnh bằng benchmark và đặt trong file cấu hình.

**Entropy theo độ dài mẫu.** Entropy kỳ vọng của dữ liệu ngẫu nhiên là `H_rand(n)`: 256 byte ≈ 7,17; 512 byte ≈ 7,6; 1024 byte ≈ 7,81. Dùng `H_norm = H / H_rand(n)` (chặn trên bằng 1). Mẫu dưới 256 byte thì không tính.

**Cửa sổ trượt 5 giây**, gom theo cây tiến trình, chỉ chấm khi chạm từ 5 tệp khác nhau:

| Tín hiệu | Điều kiện | Điểm |
|---|---|---|
| Entropy cao | ≥ 60% mẫu ghi có `H_norm ≥ 0,96` | 0,25 |
| Delta Entropy | trung bình `H_mới − H_baseline ≥ 2,0` | 0,20 |
| Sai Magic Bytes | ≥ 3 tệp ghi tại offset 0 mất magic đúng với đuôi | 0,25 |
| Đổi đuôi | ≥ 5 lần rename sang đuôi khác | 0,20 |
| Xóa hàng loạt | ≥ 5 lần unlink | 0,10 |

`risk_score` ≥ 0,60 → `FROZEN` (`BEHAVIOR_RULE`); ≥ 0,35 → `MONITORING`. Chạm canary → `risk_score = 1.0`.

Tệp mới tạo (kiểu ghi `.locked` rồi xóa bản gốc) không có baseline, nên dựa vào entropy, magic và unlink.

---

## Hợp đồng 2: Agent C ↔ Forwarder (Unix Domain Socket, NDJSON)

| Mục | Quy định |
|---|---|
| Đường dẫn | `/run/ebpf-shield/agent.sock` (dev cũng dùng đường dẫn này) |
| Loại | `SOCK_STREAM`; Agent C là server, forwarder tự kết nối lại |
| Quyền | socket `0660`, chủ `root`, nhóm `shield`; kiểm tra `SO_PEERCRED` đúng UID được cấu hình |
| Khung tin | mỗi dòng một JSON UTF-8, kết thúc `\n`, tối đa 64 KB |
| Không chặn | Agent C gửi non-blocking; forwarder chết không được làm chậm việc phát hiện |

**Bắt buộc escape chuỗi.** Tên tệp do kẻ tấn công đặt có thể chứa `"`, `\` hoặc xuống dòng. Viết hàm `json_escape()` trước khi `snprintf`; byte không phải UTF-8 thay bằng `\ufffd`.

### A. `alert` (Agent → Forwarder)

```json
{
  "schema_version": 2,
  "msg_type": "alert",
  "msg_id": "0b6f2a0e-4c1d-4a53-9d55-0a4f3b1c2d01",
  "event_id": "7d1c9a44-2f0b-4e8e-b7a1-5c9e1f3a9b10",
  "host_id": "ebpf-lab-arm64",
  "detected_at": "2026-12-30T02:26:00.123Z",
  "process": {
    "pid": 4821, "ppid": 4100, "pgid": 4821, "uid": 1000,
    "proc_start_ticks": 1234567,
    "comm": "sim_ransom",
    "exe_path": "/tmp/sandbox_victim/sim_ransom",
    "exe_sha256": "64 ký tự hex"
  },
  "frozen_pids": [{ "pid": 4821, "proc_start_ticks": 1234567 }],
  "state": "FROZEN",
  "trigger_reason": "CANARY_HIT",
  "risk_score": 1.0,
  "metrics": {
    "avg_entropy": 7.79,
    "avg_delta_entropy": 3.1,
    "magic_mismatch_count": 3,
    "write_rate_mbps": 42.5,
    "rename_count": 5,
    "files_affected": 6
  },
  "sample_paths": ["/tmp/sandbox_victim/00_tai_chinh_2026.docx"]
}
```

- Một cây tiến trình nghi ngờ dùng **một** `event_id`. Cập nhật (ví dụ `MONITORING` → `FROZEN`) gửi lại cùng `event_id`, `msg_id` mới.
- Agent gửi `state`: `MONITORING`, `FROZEN`, `EXITED`.
- `trigger_reason`: `CANARY_HIT`, `BEHAVIOR_RULE`, `ML_SCORE` (mở rộng).
- `sample_paths` tối đa 10 phần tử.
- Ở dry-run (`enforce = 0`), mọi cảnh báo có `state = MONITORING`.

### B. `telemetry` (mỗi 1 giây, kể cả khi rảnh, đồng thời là heartbeat)

```json
{
  "schema_version": 2,
  "msg_type": "telemetry",
  "msg_id": "uuid",
  "host_id": "ebpf-lab-arm64",
  "ts": "2026-12-30T02:26:01Z",
  "events_per_sec": 1240,
  "avg_write_entropy": 4.12,
  "write_mbps": 8.4,
  "rename_per_sec": 2,
  "ringbuf_drops": 0,
  "frozen_pids_count": 1
}
```

`ringbuf_drops` là số rớt trong 1 giây vừa qua. Số liệu chỉ tính trong `protected_dirs`.

### C. `command` (Forwarder → Agent)

```json
{
  "schema_version": 2,
  "msg_type": "command",
  "command_id": "uuid",
  "host_id": "ebpf-lab-arm64",
  "event_id": "7d1c9a44-2f0b-4e8e-b7a1-5c9e1f3a9b10",
  "action": "KILL",
  "pid": 4821,
  "proc_start_ticks": 1234567,
  "exe_sha256": "64 ký tự hex"
}
```

| `action` | Agent thực hiện |
|---|---|
| `KILL` | `SIGKILL` mọi PID đang đóng băng của `event_id`, xóa khỏi `frozen_pids` |
| `RESUME` | Xóa khỏi `frozen_pids` **trước**, rồi `SIGCONT`; miễn chấm lại PID đó 60 giây (canary vẫn chặn) |
| `WHITELIST_AND_RESUME` | Lưu exe vào whitelist, thêm vào `trusted_exes`, rồi `RESUME` |

Quy tắc an toàn:

- Chỉ tác động lên PID mà **chính agent** đã đóng băng cho `event_id` đó. Không gửi tín hiệu theo PID tùy ý.
- Kiểm tra lại `proc_start_ticks` trước khi gửi tín hiệu.
- Không dùng `kill(-pgid)`. Đóng băng từng tiến trình: tiến trình vi phạm và các tiến trình con cháu.
- **Từ chối whitelist trình thông dịch và shell** (`python*`, `perl`, `ruby`, `node`, `java`, `sh`, `bash`, `dash`, `zsh`).
- Whitelist lưu tại `/var/lib/ebpf-shield/whitelist.json` gồm `exe_path` và `exe_sha256`; khi khởi động chỉ nạp mục có hash còn khớp. Tệp exe trong whitelist bị ghi đè thì gỡ ngay.
- Danh sách đang đóng băng lưu tại `/var/lib/ebpf-shield/frozen.json` để khôi phục sau khi agent khởi động lại.

### D. `command_ack` (Agent → Forwarder)

```json
{
  "schema_version": 2,
  "msg_type": "command_ack",
  "msg_id": "uuid",
  "host_id": "ebpf-lab-arm64",
  "command_id": "uuid",
  "status": "EXECUTED",
  "detail": "Sent SIGKILL to 1 process"
}
```

`status`: `EXECUTED`, `PROCESS_NOT_FOUND`, `REJECTED`, `FAILED`. Nhận lại lệnh đã thực thi thì **không chạy lại**, chỉ gửi lại ack cũ.

---

## Hợp đồng 3: Đệm offline SQLite (`agent/forwarder/buffer.db`)

```sql
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS outbound_queue (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id       TEXT UNIQUE NOT NULL,
    msg_type     TEXT NOT NULL CHECK (msg_type IN ('alert','telemetry','command_ack')),
    payload_json TEXT NOT NULL,
    retry_count  INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executed_commands (
    command_id   TEXT PRIMARY KEY,
    action       TEXT NOT NULL,
    status       TEXT,               -- NULL = đã giao cho agent, chưa có ack
    detail       TEXT,
    received_at  TEXT NOT NULL
);
```

- Mọi bản tin ghi vào `outbound_queue` trước, gửi sau.
- Thứ tự gửi: `command_ack` và `alert` trước, `telemetry` sau; cùng loại theo `id`. Tối đa 100 bản tin mỗi lô.
- Chỉ xóa dòng khi backend trả `msg_id` trong `accepted`. Bản tin trong `rejected` thì ghi log rồi xóa, tránh kẹt hàng đợi.
- Giữ tối đa **5.000 dòng telemetry mới nhất** (xóa dòng cũ nhất). Không tự xóa `alert` và `command_ack`.
- Lỗi mạng: thử lại theo backoff 1s, 2s, 4s… tối đa 30s.

---

## Hợp đồng 4: PostgreSQL và API

### A. Schema

```sql
CREATE TABLE users (
    id            SERIAL PRIMARY KEY,
    username      VARCHAR(50) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          VARCHAR(20) NOT NULL CHECK (role IN ('admin','viewer')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE incidents (
    id                   BIGSERIAL PRIMARY KEY,
    event_id             UUID UNIQUE NOT NULL,
    host_id              VARCHAR(64) NOT NULL,
    detected_at          TIMESTAMPTZ NOT NULL,
    pid                  INTEGER NOT NULL,
    ppid                 INTEGER NOT NULL,
    pgid                 INTEGER NOT NULL,
    uid                  BIGINT NOT NULL,
    proc_start_ticks     BIGINT NOT NULL,
    comm                 VARCHAR(64) NOT NULL,
    exe_path             TEXT NOT NULL,
    exe_sha256           CHAR(64),
    frozen_pids          JSONB NOT NULL DEFAULT '[]'::jsonb,
    state                VARCHAR(20) NOT NULL
                         CHECK (state IN ('MONITORING','FROZEN','KILLED','RESUMED','EXITED')),
    trigger_reason       VARCHAR(32) NOT NULL,
    risk_score           REAL NOT NULL,
    avg_entropy          REAL NOT NULL,
    avg_delta_entropy    REAL,
    magic_mismatch_count INTEGER NOT NULL DEFAULT 0,
    write_rate_mbps      REAL NOT NULL DEFAULT 0,
    rename_count         INTEGER NOT NULL DEFAULT 0,
    files_affected       INTEGER NOT NULL DEFAULT 0,
    sample_paths         JSONB NOT NULL DEFAULT '[]'::jsonb,
    resolved_by          INTEGER REFERENCES users(id),
    resolved_at          TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE response_commands (
    command_id    UUID PRIMARY KEY,
    incident_id   BIGINT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    host_id       VARCHAR(64) NOT NULL,
    action        VARCHAR(32) NOT NULL
                  CHECK (action IN ('KILL','RESUME','WHITELIST_AND_RESUME')),
    status        VARCHAR(24) NOT NULL DEFAULT 'PENDING'
                  CHECK (status IN ('PENDING','DISPATCHED','EXECUTED',
                                    'PROCESS_NOT_FOUND','REJECTED','FAILED','EXPIRED')),
    issued_by     INTEGER NOT NULL REFERENCES users(id),
    detail        TEXT,
    dispatched_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX uq_one_open_command ON response_commands (incident_id)
    WHERE status IN ('PENDING','DISPATCHED');

CREATE TABLE telemetry_points (
    id                BIGSERIAL PRIMARY KEY,
    host_id           VARCHAR(64) NOT NULL,
    ts                TIMESTAMPTZ NOT NULL,
    events_per_sec    INTEGER NOT NULL,
    avg_write_entropy REAL NOT NULL,
    write_mbps        REAL NOT NULL,
    rename_per_sec    INTEGER NOT NULL,
    ringbuf_drops     INTEGER NOT NULL DEFAULT 0,
    frozen_pids_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE (host_id, ts)
);

CREATE TABLE whitelist_entries (
    id          SERIAL PRIMARY KEY,
    host_id     VARCHAR(64) NOT NULL,
    exe_path    TEXT NOT NULL,
    exe_sha256  CHAR(64) NOT NULL,
    reason      TEXT,
    added_by    INTEGER REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (host_id, exe_path, exe_sha256)
);
```

Bảng `whitelist_entries` chỉ ghi nhận sau khi ack `EXECUTED`. Gỡ whitelist trong MVP làm thủ công trên máy agent.

### B. API

| Endpoint | Method | Quyền | Mục đích |
|---|---|---|---|
| `/api/v1/health` | GET | Public | Kiểm tra sống |
| `/api/v1/auth/login` | POST | Public | Trả JWT và role |
| `/api/v1/agent/ingest` | POST | `X-Agent-Token` | Nhận lô bản tin |
| `/api/v1/agent/commands/pending?host_id=` | GET | `X-Agent-Token` | Polling mỗi 1–2 giây |
| `/api/v1/incidents` | GET | viewer, admin | `state`, `host_id`, `limit` (mặc định 50) |
| `/api/v1/incidents/{id}` | GET | viewer, admin | Chi tiết và lịch sử lệnh |
| `/api/v1/incidents/{id}/action` | POST | admin (viewer → 403) | Body `{"action":"KILL"}` |
| `/api/v1/telemetry?host_id=&limit=60` | GET | viewer, admin | Nạp biểu đồ khi mở trang |
| `/ws/live` | WS | viewer, admin | Đẩy realtime |

**Ingest**

```json
// Request
{ "host_id": "ebpf-lab-arm64", "messages": [ { "msg_type": "telemetry", "msg_id": "..." } ] }
// Response 200
{ "accepted": ["msg_id"], "rejected": [{ "msg_id": "...", "reason": "..." }] }
```

**Quy tắc backend**

- `X-Agent-Token` gắn với đúng một `host_id` (biến môi trường `AGENT_TOKEN`, `AGENT_HOST_ID`); sai host → 403.
- Ingest idempotent: upsert `incidents` theo `event_id`; telemetry `ON CONFLICT DO NOTHING`.
- Trạng thái `KILLED`, `RESUMED`, `EXITED` là kết thúc: alert gửi bù không được ghi đè.
- Chỉ tạo lệnh khi incident đang `FROZEN` và chưa có lệnh mở; ngược lại trả 409.
- Ack `EXECUTED`: `KILL` → `KILLED`; hai lệnh còn lại → `RESUMED`. `PROCESS_NOT_FOUND` → `EXITED`.
- `DISPATCHED` quá 30 giây chưa có ack thì được trả lại ở lần polling sau. Lệnh quá 10 phút → `EXPIRED`.
- Xóa telemetry cũ hơn 24 giờ. Điểm gửi bù cũ hơn 60 giây chỉ lưu, không phát WebSocket.

### C. WebSocket `/ws/live`

Không đặt JWT trên URL (dễ lọt vào log). Client gửi ngay sau khi kết nối, trong 5 giây:

```json
{ "type": "auth", "token": "<jwt>" }
```

Server phát theo khung `{"event": "...", "data": {...}}`:

| `event` | `data` |
|---|---|
| `telemetry_update` | đúng các cột của `telemetry_points` (giữ 60 điểm cuối) |
| `incident_created` | một bản ghi `incidents` |
| `incident_updated` | bản ghi `incidents` đầy đủ sau khi đổi |

Frontend coi host là **offline** khi quá 10 giây không có telemetry, và tự kết nối lại kèm gọi REST để bù dữ liệu.