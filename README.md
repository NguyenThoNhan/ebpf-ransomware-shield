# eBPF Ransomware Shield

Hệ thống phát hiện và ngăn chặn hành vi mã hóa tống tiền (ransomware) theo thời gian thực trên Linux, dùng **eBPF (libbpf + CO-RE)**, tách **Data Plane (C)** và **Control Plane (Python, FastAPI, React)**.

Đối tượng: máy chủ Linux của bệnh viện, trường học, cơ quan địa phương và SME. Phát hiện theo hành vi, không phụ thuộc chữ ký, không dùng LLM hay API AI trả phí. Việc chặn diễn ra cục bộ, không cần mạng.

> **Trạng thái:** đang phát triển, chưa có mã chạy được. Các chỉ số trong tài liệu là **mục tiêu**, chưa phải kết quả đo.

## 1. Kiến trúc

```text
[ Linux Kernel ]
  kprobe: security_file_open, vfs_write, vfs_rename, vfs_unlink, do_truncate
     │  lọc theo thư mục bảo vệ
     │  chạm canary ──► bpf_send_signal(SIGSTOP)
     ▼  BPF ring buffer (metadata + tối đa 1 KB mẫu ghi)
[ Agent C ]            agent/src
  entropy, delta entropy, magic bytes, cửa sổ trượt ──► SIGSTOP
     ▲│ Unix socket (NDJSON)
     │▼
[ Forwarder Python ]   agent/forwarder
  đệm SQLite, chỉ mở kết nối đi ra (HTTPS)
     ▲│ REST: ingest + polling lệnh
     │▼
[ Backend ]            backend/app (FastAPI + PostgreSQL 16)
  JWT (pyjwt + argon2), RBAC admin/viewer
     ▲│ REST + WebSocket /ws/live
     │▼
[ Frontend ]           frontend (Vite + React + Tailwind + Recharts)
  Live Detection Console, Chi tiết sự cố (Kill / Resume / Whitelist)
```

Chi tiết giao tiếp giữa các tầng: [docs/DATA_CONTRACT.md](docs/DATA_CONTRACT.md).

## 2. Cấu trúc monorepo

```text
ebpf-ransomware-shield/
├── agent/
│   ├── bpf/          # Chương trình eBPF và common.h
│   ├── src/          # Agent C
│   └── forwarder/    # Forwarder Python + buffer.db
├── backend/app/      # FastAPI, SQLAlchemy
├── frontend/         # React + Vite
├── benchmarks/       # Giả lập ransomware và workload hợp lệ
├── deploy/           # docker-compose.yml, .env.example
├── docs/             # DATA_CONTRACT.md, báo cáo benchmark
└── .github/workflows/
```

## 3. Phạm vi

**MVP (bắt buộc)**

- Theo dõi mở, ghi, đổi tên, xóa, truncate tệp trong thư mục được bảo vệ.
- Phát hiện: canary, entropy, delta entropy, magic bytes, tốc độ ghi, đổi đuôi.
- Đóng băng bằng `SIGSTOP` (tiến trình và con cháu), admin quyết định Kill / Resume / Whitelist.
- Chế độ dry-run (chỉ cảnh báo).
- Backend, SQLite đệm offline, 2 màn hình React, Docker Compose, CI.

**Mở rộng (nếu dư thời gian):** LightGBM; kịch bản mã hóa từng phần hoặc chậm; mTLS hoặc token xoay vòng; màn hình chính sách và benchmark.

**Ngoài phạm vi:** Kubernetes, Windows, viết lại bằng Rust/Go, API AI trả phí, landing page, đăng ký hay quên mật khẩu.

## 4. Lộ trình

| Mốc | Nội dung | Điều kiện đạt |
|---|---|---|
| M0 | Kiểm tra nhân OrbStack | Có BTF; nạp được kprobe; `bpf_send_signal` chạy |
| M1 | Canary → SIGSTOP → in log | Tiến trình giả lập bị dừng khi chạm canary |
| M2 | Ring buffer, đường dẫn, entropy, cửa sổ trượt | Bắt được giả lập không chạm canary |
| M3 | Socket, forwarder, SQLite | Ngắt mạng không mất alert |
| M4 | Backend và PostgreSQL | RBAC trả 403 đúng; lệnh đi đủ vòng |
| M5 | Frontend | Kill và Resume từ web |
| M6 | Benchmark, ablation, CI, deploy | Có số liệu tái lập được |

Lệnh build, chạy và test sẽ được bổ sung khi từng mốc hoàn thành.

## 5. Threat Model và giới hạn

**Bảo vệ trước:** tiến trình của user thường hoặc service bị chiếm, mã hóa/ghi đè tệp trong thư mục được bảo vệ.

**Không bảo vệ được:**

- Kẻ tấn công có quyền `root` (gỡ eBPF, giết agent).
- Ghi qua `mmap`, `io_uring`, `writev`, `splice`, `copy_file_range` (MVP chưa phủ; canary vẫn bắt được khi mở để ghi, đổi tên hoặc xóa).
- Tệp đã bị mã hóa trước khi đóng băng **không được khôi phục**. Hệ thống giới hạn thiệt hại, không thay thế sao lưu.
- Mã hóa rất chậm hoặc chia cho nhiều tiến trình không cùng cây có thể lọt cửa sổ trượt.
- Tiến trình cùng user có thể gửi `SIGCONT`; agent chỉ dừng lại ở thao tác tệp kế tiếp.
- Mất sự kiện khi ring buffer đầy (được đếm trong `ringbuf_drops`).

**Quyền của agent:** dev chạy bằng `sudo`. Mục tiêu khi đóng gói: `CAP_BPF`, `CAP_PERFMON`, `CAP_KILL`, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` (xác minh lại bằng thực nghiệm). Forwarder không chạy bằng root.

## 6. Đánh giá

Mọi mã giả lập **chỉ** thao tác trong `/tmp/sandbox_victim` với dữ liệu giả, và phải từ chối chạy nếu đường dẫn đích nằm ngoài thư mục này.

| Chỉ số | Cách tính | Mục tiêu |
|---|---|---|
| Time-to-Detect | từ thao tác phá hoại đầu tiên đến SIGSTOP (ms) | đo và báo cáo p50, p95 |
| Blast Radius | số tệp bị hỏng trên 2.000 tệp | dưới 10–15 |
| Recall | lần chạy giả lập bị chặn / tổng lần chạy giả lập | báo cáo kèm tử số, mẫu số |
| FPR | lần chạy workload hợp lệ bị đóng băng / tổng lần chạy hợp lệ | dưới 0,5% (cần ít nhất vài trăm lần chạy) |
| Precision, F1 | từ cùng bảng nhầm lẫn theo lần chạy | báo cáo |
| Overhead | `fio`, độ trễ syscall, CPU, RAM khi bật và tắt agent | đo và báo cáo |

- **Kịch bản:** 15–20 biến thể (AES-256, ChaCha20; toàn phần, từng phần, chậm, giữ đuôi, đa tiến trình).
- **Workload hợp lệ:** `tar.gz`, `zip`, `7z`, `make`, `fio`, MySQL/PostgreSQL, `rsync`, `docker build`, thao tác ngay trong thư mục được bảo vệ.
- **Ablation:** Tốc độ → + Entropy → + Delta Entropy và Canary → + LightGBM.
- `make bench` để tái lập (bổ sung ở M6).

## 7. Môi trường phát triển

- macOS (Apple Silicon M1) + OrbStack, máy ảo Ubuntu ARM64 `ebpf-lab`, VS Code Remote-SSH (`ebpf-lab@orb`).
- Không cài `linux-headers-$(uname -r)`; sinh `vmlinux.h` từ `/sys/kernel/btf/vmlinux`.
- PostgreSQL 16 chạy bằng Docker từ terminal macOS. Chỉ mở cổng trên `127.0.0.1`; mật khẩu nằm trong `deploy/.env` (không commit).
- CI biên dịch kiểm tra trên `x86_64` (`ubuntu-latest`). Biên dịch được chưa có nghĩa là đã chạy kiểm thử trên x86_64.

## 8. Quy trình Git

- `main`: ổn định, chỉ nhận Pull Request từ `dev`.
- `dev`: tích hợp tính năng đã kiểm thử.
- `feat/<ten-task>`, `fix/<ten-task>`: tách từ `dev`, merge về `dev` qua Pull Request.