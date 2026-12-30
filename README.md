# eBPF Ransomware Shield

- Hệ thống phát hiện và ngăn chặn hành vi mã hóa tống tiền (Ransomware) theo thời gian thực ở tầng nhân Linux dựa trên **eBPF (libbpf + CO-RE)**, kết hợp kiến trúc tách biệt **Data Plane (C)** và **Control Plane (Python/FastAPI/React)**.

- Dự án hướng tới bảo vệ máy chủ Linux của các tổ chức quy mô vừa và nhỏ (bệnh viện, trường học, SME) với chi phí tài nguyên thấp, phát hiện dựa trên hành vi thời gian thực (không phụ thuộc chữ ký tĩnh, không dùng LLM/API trả phí) và vận hành hoàn toàn chủ động ngay cả khi mất kết nối mạng.

---

## 1. Kiến trúc tổng quan

```text
[ Linux Kernel Space ]
  VFS Hooks (vfs_write / vfs_rename / vfs_unlink) — libbpf CO-RE
       │  ├─(Canary Hit)──► bpf_send_signal(SIGSTOP) ngay trong nhân
       │  └─(Metadata + 256B write sample)
       ▼ BPF_MAP_TYPE_RINGBUF
[ User-space Data Plane — agent/src (C) ]
  Lọc nhiễu -> Tính Entropy & Magic Bytes -> Cửa sổ trượt hành vi
  -> Gọi kill(pid/pgid, SIGSTOP) độc lập 100% không cần mạng
       │  ▲
       ▼  │ Unix Domain Socket (NDJSON)
[ User-space Control Plane — agent/forwarder (Python) ]
  Đệm offline SQLite (buffer.db) khi mất mạng
  Chủ động mở kết nối đi ra (HTTPS/WSS xuyên NAT)
       │  ▲
       ▼  │ REST API + Command Polling / WebSocket
[ Backend — backend/app (FastAPI + PostgreSQL 16) ]
  Auth JWT (pyjwt + argon2) | RBAC (admin / viewer)
       │
       ▼ WebSocket (/ws/live) & REST
[ Frontend — frontend (Vite + React + Tailwind + Recharts) ]
  Live Detection Console + Incident Detail (Kill / Resume / Whitelist)

```

## 2. Cấu trúc Monorepo
```
ebpf-ransomware-shield/
├── agent/
│   ├── bpf/             # Chương trình eBPF C (CO-RE, sinh vmlinux.h lúc build)
│   ├── src/             # User-space Agent C (đọc RingBuf, tính Entropy, SIGSTOP)
│   └── forwarder/       # Python Forwarder + SQLite đệm offline (buffer.db)
├── backend/
│   └── app/             # FastAPI, SQLAlchemy, PostgreSQL, RBAC (admin/viewer)
├── frontend/            # React + Vite + Tailwind + Recharts
├── benchmarks/          # Kịch bản giả lập ransomware (/tmp/sandbox_victim) & workload hợp lệ
├── deploy/              # docker-compose.yml, .env.example (PostgreSQL 16 cục bộ)
├── docs/                # Kiến trúc, DATA_CONTRACT.md, báo cáo Benchmark & Ablation Study
└── .github/   
```

## 3. Môi trường phát triển cục bộ
- Dự án được phát triển trên macOS (Apple Silicon M1) kết hợp OrbStack:
- Máy ảo Linux dev: Ubuntu ARM64 tên ebpf-lab, kết nối bằng VS Code Remote-SSH (ebpf-lab@orb).
- Header nhân Linux: Không cài linux-headers-$(uname -r); sinh trực tiếp vmlinux.h từ BTF của nhân
- Cơ sở dữ liệu cục bộ (PostgreSQL 16): Chạy bằng Docker trên Terminal macOS (không chạy Docker bên trong ebpf-lab)

## 4. Quy trình Git
- main: Nhánh ổn định, khóa bảo vệ (chỉ nhận Pull Request từ dev).
- dev: Nhánh tích hợp các tính năng đã kiểm thử cục bộ.
- feat/mãcv/..., Nhánh làm việc tách ra từ dev theo từng tác vụ nhỏ.
