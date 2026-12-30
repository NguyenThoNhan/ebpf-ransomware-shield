### Hợp đồng 1: Kernel eBPF → User-space Agent C (`BPF_MAP_TYPE_RINGBUF`)

Lưu chung trong file header `agent/bpf/common.h` để cả `agent/bpf/*.bpf.c` và `agent/src/*.c` cùng `#include`.

```c
#ifndef __SHIELD_COMMON_H__
#define __SHIELD_COMMON_H__

#define MAX_COMM_LEN     16
#define MAX_FILENAME_LEN 128
#define SAMPLE_BUF_LEN   256

enum event_type {
    EVT_WRITE      = 1,
    EVT_RENAME     = 2,
    EVT_UNLINK     = 3,
    EVT_CANARY_HIT = 4,
};

enum kernel_action {
    ACT_NONE           = 0,
    ACT_KERNEL_SIGSTOP = 1,  /* Đã gọi bpf_send_signal(SIGSTOP) ngay trong nhân */
};

/* Sắp xếp từ trường lớn -> nhỏ để tránh lệch padding giữa ARM64 và x86_64 */
struct fs_event_t {
    __u64 ts_ns;                          /* bpf_ktime_get_ns() */
    __u64 inode;                          /* Inode của tệp đích */
    __u64 file_offset;                    /* Vị trí ghi (offset = 0 rất quan trọng để check Magic Bytes) */
    __u32 pid;                            /* TGID (Process ID ở user-space) */
    __u32 tid;                            /* Thread ID */
    __u32 ppid;                           /* Parent PID */
    __u32 pgid;                           /* Process Group ID */
    __u32 uid;                            /* User ID */
    __u32 write_len;                      /* Số byte tiến trình yêu cầu ghi */
    __u16 sample_len;                     /* Độ dài thực tế đã đọc vào sample[] (tối đa 256) */
    __u8  event_type;                     /* enum event_type */
    __u8  kernel_action;                  /* enum kernel_action */
    char  comm[MAX_COMM_LEN];             /* Tên tiến trình (tối đa 16B) */
    char  filename[MAX_FILENAME_LEN];     /* Tên tệp hiện tại (dentry->d_name) */
    char  new_filename[MAX_FILENAME_LEN]; /* Chỉ dùng khi EVT_RENAME, còn lại để 0 */
    __u8  sample[SAMPLE_BUF_LEN];         /* 256 byte đầu của buffer ghi để tính Entropy & Magic Bytes */
};

#endif

Hợp đồng 2: Agent C ↔ Python Forwarder (Unix Domain Socket — NDJSON)
Đường dẫn socket: /run/ebpf-shield/agent.sock (hoặc /tmp/ebpf-shield.sock lúc dev).
Định dạng: NDJSON (mỗi bản tin là 1 dòng JSON duy nhất kết thúc bằng \n). Dùng NDJSON giúp phía C chỉ cần snprintf(...) không cần thư viện phức tạp.
A. Agent C → Forwarder: Cảnh báo sự cố (msg_type = "alert")
Gửi ngay lập tức khi Agent C phát hiện hành vi nghi ngờ hoặc đã gọi SIGSTOP.
{
  "msg_type": "alert",
  "event_id": "evt_1735526400_4821",
  "host_id": "ebpf-lab-arm64",
  "detected_at": "2026-12-30T02:26:00.123Z",
  "process": {
    "pid": 4821,
    "ppid": 4100,
    "pgid": 4821,
    "uid": 1000,
    "comm": "sim_ransom",
    "exe_path": "/tmp/sandbox_victim/sim_ransom"
  },
  "state": "FROZEN",
  "trigger_reason": "CANARY_HIT",
  "risk_score": 0.99,
  "metrics": {
    "avg_entropy": 7.94,
    "magic_mismatch_count": 3,
    "write_rate_mbps": 42.5,
    "rename_count": 5,
    "files_affected": 4
  },
  "sample_paths": [
    "/tmp/sandbox_victim/00_tai_chinh_2026.docx",
    "/tmp/sandbox_victim/report_01.pdf.locked"
  ]
}
Giá trị hợp lệ của state: FROZEN (đã dừng bằng SIGSTOP), MONITORING (cảnh báo mức thấp), KILLED, RESUMED.
Giá trị hợp lệ của trigger_reason: CANARY_HIT, BEHAVIOR_RULE, ML_SCORE.
B. Agent C → Forwarder: Telemetry thời gian thực (msg_type = "telemetry")
Gửi định kỳ 1 giây/lần để vẽ biểu đồ sống trên Recharts (chỉ giữ số liệu tổng hợp, không đẩy từng syscall lẻ lên mạng).
{
  "msg_type": "telemetry",
  "host_id": "ebpf-lab-arm64",
  "ts": "2026-12-30T02:26:01Z",
  "events_per_sec": 1240,
  "avg_write_entropy": 4.12,
  "write_mbps": 8.4,
  "rename_per_sec": 2,
  "ringbuf_drops": 0,
  "frozen_pids_count": 1
}
C. Forwarder → Agent C: Lệnh phản ứng từ Admin (msg_type = "command")
{
  "msg_type": "command",
  "command_id": "cmd_9f8a12",
  "incident_id": 12,
  "action": "KILL",
  "pid": 4821,
  "pgid": 4821,
  "exe_path": "/tmp/sandbox_victim/sim_ransom"
}
Giá trị hợp lệ của action: KILL (SIGKILL), RESUME (SIGCONT), WHITELIST_AND_RESUME (thêm exe_path vào whitelist cục bộ của Agent C rồi SIGCONT).
D. Agent C → Forwarder: Xác nhận thực thi lệnh (msg_type = "command_ack")
JSON
{
  "msg_type": "command_ack",
  "command_id": "cmd_9f8a12",
  "status": "EXECUTED",
  "detail": "Sent SIGKILL to pid 4821"
}
Giá trị hợp lệ của status: EXECUTED, PROCESS_NOT_FOUND, FAILED.

Hợp đồng 3: Đệm offline SQLite (agent/forwarder/buffer.db)
Chỉ cần 2 bảng tối giản để đảm bảo mất mạng không mất log và không thực thi trùng lệnh:
CREATE TABLE IF NOT EXISTS outbound_queue (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_type     TEXT NOT NULL,          -- 'alert' | 'telemetry' | 'command_ack'
    payload_json TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'PENDING', -- 'PENDING' | 'SENT'
    retry_count  INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executed_commands (
    command_id   TEXT PRIMARY KEY,       -- Chống thực thi lặp nếu mạng chập chờn
    action       TEXT NOT NULL,
    status       TEXT NOT NULL,
    executed_at  TEXT NOT NULL
);
Quy tắc dọn dẹp: Khi mất mạng kéo dài, ưu tiên đẩy alert và command_ack trước khi có mạng lại; giới hạn bảng outbound_queue tối đa 5.000 dòng telemetry cũ nhất để không phình dung lượng ổ đĩa.

Hợp đồng 4: PostgreSQL Schema & API Backend (FastAPI ↔ Forwarder / React)
A. Schema PostgreSQL (ransomware_shield — 5 bảng cốt lõi)
-- 1. Tài khoản người dùng (seed sẵn 2 user: admin và viewer)
CREATE TABLE users (
    id            SERIAL PRIMARY KEY,
    username      VARCHAR(50) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,               -- Argon2 từ pwdlib
    role          VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'viewer')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Danh sách sự cố ransomware
CREATE TABLE incidents (
    id                   BIGSERIAL PRIMARY KEY,
    event_id             VARCHAR(64) UNIQUE NOT NULL,
    host_id              VARCHAR(64) NOT NULL,
    detected_at          TIMESTAMPTZ NOT NULL,
    pid                  INTEGER NOT NULL,
    ppid                 INTEGER NOT NULL,
    pgid                 INTEGER NOT NULL,
    uid                  INTEGER NOT NULL,
    comm                 VARCHAR(64) NOT NULL,
    exe_path             TEXT NOT NULL,
    state                VARCHAR(20) NOT NULL CHECK (state IN ('FROZEN', 'MONITORING', 'KILLED', 'RESUMED')),
    trigger_reason       VARCHAR(32) NOT NULL,
    risk_score           REAL NOT NULL,
    avg_entropy          REAL NOT NULL,
    magic_mismatch_count INTEGER NOT NULL DEFAULT 0,
    write_rate_mbps      REAL NOT NULL DEFAULT 0,
    rename_count         INTEGER NOT NULL DEFAULT 0,
    files_affected       INTEGER NOT NULL DEFAULT 0,
    sample_paths         JSONB NOT NULL DEFAULT '[]'::jsonb,
    resolved_by          INTEGER REFERENCES users(id),
    resolved_at          TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Hàng đợi và lịch sử lệnh điều khiển Agent (Kill / Resume / Whitelist)
CREATE TABLE response_commands (
    command_id   VARCHAR(64) PRIMARY KEY,
    incident_id  BIGINT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    host_id      VARCHAR(64) NOT NULL,
    action       VARCHAR(32) NOT NULL CHECK (action IN ('KILL', 'RESUME', 'WHITELIST_AND_RESUME')),
    pid          INTEGER NOT NULL,
    pgid         INTEGER NOT NULL,
    exe_path     TEXT NOT NULL,
    status       VARCHAR(24) NOT NULL DEFAULT 'PENDING'
                 CHECK (status IN ('PENDING', 'DISPATCHED', 'EXECUTED', 'PROCESS_NOT_FOUND', 'FAILED')),
    issued_by    INTEGER NOT NULL REFERENCES users(id),
    detail       TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Chuỗi thời gian Telemetry (vẽ biểu đồ Recharts & tính Overhead)
CREATE TABLE telemetry_points (
    id                BIGSERIAL PRIMARY KEY,
    host_id           VARCHAR(64) NOT NULL,
    ts                TIMESTAMPTZ NOT NULL,
    events_per_sec    INTEGER NOT NULL,
    avg_write_entropy REAL NOT NULL,
    write_mbps        REAL NOT NULL,
    rename_per_sec    INTEGER NOT NULL,
    ringbuf_drops     INTEGER NOT NULL DEFAULT 0,
    frozen_pids_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_telemetry_host_ts ON telemetry_points (host_id, ts DESC);

-- 5. Danh sách ngoại lệ (Whitelist)
CREATE TABLE whitelist_entries (
    id          SERIAL PRIMARY KEY,
    host_id     VARCHAR(64) NOT NULL,
    exe_path    TEXT NOT NULL,
    reason      TEXT,
    added_by    INTEGER REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (host_id, exe_path)
);
B. Bảng API Endpoints & Phân quyền RBAC
Endpoint	Method	Ai gọi	Quyền yêu cầu	Mục đích
/api/v1/health	GET	Render / Script	Public	Kiểm tra sống & giữ ấm server trước khi demo
/api/v1/auth/login	POST	Frontend	Public	Đăng nhập, trả JWT Access Token + role
/api/v1/agent/ingest	POST	Forwarder	Header X-Agent-Token	Nhận lô alert / telemetry / command_ack (hỗ trợ đẩy bù từ SQLite)
/api/v1/agent/commands/pending	GET	Forwarder	Header X-Agent-Token	Forwarder polling lệnh PENDING mỗi 1–2s (xuyên NAT ổn định hơn WSS trên Render Free)
/api/v1/incidents	GET	Frontend	viewer, admin	Lấy danh sách sự cố mới nhất (lọc theo state, host_id)
/api/v1/incidents/{id}	GET	Frontend	viewer, admin	Xem chi tiết sự cố, metric và lịch sử lệnh
/api/v1/incidents/{id}/action	POST	Frontend	Chỉ admin (viewer → 403)	Tạo lệnh KILL / RESUME / WHITELIST_AND_RESUME
/ws/live?token=<jwt>	WS	Frontend	viewer, admin	Đẩy realtime telemetry_update, incident_created, incident_updated lên React
C. Định dạng gói tin WebSocket (/ws/live → React Frontend)
Dùng chung 1 vỏ bọc {"event": "...", "data": {...}} để React chỉ cần 1 hàm switch (msg.event) duy nhất:
telemetry_update: data khớp 100% trường của bảng telemetry_points → nối thẳng vào mảng state của Recharts (giữ tối đa 60 điểm cuối = 1 phút).
incident_created: data là 1 bản ghi incidents → bật thông báo và chèn lên đầu bảng.
incident_updated: data chứa {"id": 12, "state": "KILLED", "resolved_at": "..."} → cập nhật trạng thái nút bấm ngay lập tức mà không cần reload trang.