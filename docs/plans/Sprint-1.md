# Sprint 1 (M1): Canary → SIGSTOP → Alert

## 1. Mục tiêu

Một tiến trình giả lập chạm vào tệp bẫy trong `/tmp/sandbox_victim` bị nhân đóng băng bằng `SIGSTOP`, và Agent C in ra một alert JSON.

**Trong phạm vi:** eBPF LSM, ring buffer, Agent C tối thiểu, dry-run, giả lập an toàn, test tự động, CI biên dịch.

**Chưa làm:** entropy, đường dẫn tổng quát, đóng băng con cháu, whitelist, socket, forwarder, backend, web.

## 2. Vị trí trong 5 sprint

| Sprint | Nội dung | Kết quả chính |
|---|---|---|
| **1** | Canary → SIGSTOP → alert | Chặn được trên máy local |
| 2 | Entropy, delta entropy, cửa sổ trượt | Bắt được giả lập không chạm canary |
| 3 | Forwarder, SQLite, backend, PostgreSQL | Lệnh đi đủ vòng, mất mạng không mất alert |
| 4 | Web React | Xem live, Kill/Resume từ trình duyệt |
| 5 | Kiểm thử, demo, phát hành | Số liệu benchmark, deploy, bản release |

LightGBM là phần mở rộng, không nằm trong DoD của sprint nào.

## 3. Kết quả M0

- [x] `lsm/file_permission` chạy, `bpf_send_signal` dừng được tiến trình.
- [x] PID trong máy ảo khác PID nhân gốc; `bpf_get_ns_current_pid_tgid()` trả đúng.
- [x] `dev`/`inode` khớp `stat` trên tmpfs.
- [x] kprobe/fentry `vfs_write` không chạy, nên dùng BPF LSM.

## 4. Nhánh và mã việc

Làm lần lượt; nhánh sau tách từ `dev` sau khi nhánh trước đã merge.

### Nhánh 1: `feat/sp1-bpf-canary` (nhân)

| Mã | Việc | File chính | DoD |
|---|---|---|---|
| SP1-01 | Khung build: `vmlinux.h`, skeleton, `make`, `make clean` | `agent/Makefile` | `make` từ repo sạch không lỗi, không warning |
| SP1-02 | `common.h` đúng hợp đồng 1A | `agent/bpf/common.h` | Hai `_Static_assert` qua |
| SP1-03 | BPF maps, lọc PID namespace, hook `lsm/file_permission` chạm canary → SIGSTOP → ring buffer | `agent/bpf/shield.bpf.c` | Verifier chấp nhận chương trình |

### Nhánh 2: `feat/sp1-agent-alert` (user-space)

| Mã | Việc | File chính | DoD |
|---|---|---|---|
| SP1-04 | Loader: ghi `shield_cfg`, `self_pids`; tạo canary, nạp `canary_files`; cờ `--enforce` (mặc định dry-run); thoát sạch bằng Ctrl+C | `agent/src/main.c`, `agent/src/canary.c`, `agent/src/canary.h` | Ghi vào canary ở enforce thì tiến trình ở trạng thái `T` |
| SP1-05 | Đọc ring buffer, đọc `/proc/<pid>/`, `json_escape()`, in alert NDJSON, tạo lại canary | `agent/src/alert.c`, `agent/src/alert.h` | Mỗi dòng alert qua được `python3 -m json.tool`, kể cả tên tiến trình chứa `"` |

### Nhánh 3: `feat/sp1-hooks-test` (phủ hook và kiểm thử)

| Mã | Việc | File chính | DoD |
|---|---|---|---|
| SP1-06 | Hook mở-để-ghi, rename, unlink, truncate | `agent/bpf/shield.bpf.c` | Mỗi thao tác trên canary đều bị dừng; chỉ đọc (`cat`) thì không |
| SP1-07 | Giả lập chạm canary, từ chối đường dẫn ngoài sandbox (kể cả qua symlink) | `benchmarks/sim_canary.py` | Truyền `/tmp` hoặc `$HOME` thì thoát với lỗi |
| SP1-08 | Test đầu-cuối, `make test`, CI biên dịch | `benchmarks/test_sp1.sh`, `.github/workflows/build.yml` | `make test` in `PASS`; CI xanh trên `x86_64` |

## 5. Kịch bản kiểm thử (SP1-08)

| # | Thao tác | Kỳ vọng |
|---|---|---|
| T1 | enforce, ghi vào canary | Tiến trình `T`, 1 alert `CANARY_HIT`, `state = FROZEN` |
| T2 | enforce, đổi tên / xóa / truncate canary | Như T1; canary được tạo lại |
| T3 | enforce, `cat` canary | Không dừng, không alert |
| T4 | enforce, ghi tệp thường trong sandbox | Không dừng, không alert |
| T5 | dry-run, ghi vào canary | Không dừng, alert `state = MONITORING` |
| T6 | Tắt agent, ghi vào canary | Không dừng (hook đã gỡ) |

Sau T1, kiểm tra tay `kill -CONT <pid>` và `kill -KILL <pid>`.

## 6. Definition of Done của sprint

- [ ] 8 mã việc đạt DoD riêng, 3 nhánh đã merge vào `dev` qua Pull Request.
- [ ] T1–T6 đạt, chạy 20 lần liên tiếp không lỗi.
- [ ] `drop_counter` bằng 0 khi chạy test.
- [ ] Agent chỉ nhận thư mục canary nằm trong `/tmp/sandbox_victim`.
- [ ] CI xanh. Biên dịch `x86_64` không được tính là đã kiểm thử chạy.
- [ ] `agent/README.md` ghi cách build, chạy, test và các giới hạn đã biết.

## 7. Rủi ro

| Rủi ro | Cách xử lý |
|---|---|
| Canary bị sửa hoặc xóa trước khi tiến trình dừng | Chấp nhận, ghi vào giới hạn; agent tạo lại canary |
| Chặn nhầm editor hoặc công cụ hệ thống | Mặc định dry-run; canary chỉ nằm trong sandbox |
| Tiến trình bị đóng băng còn sót sau test | Script test `kill -KILL` mọi PID nó tạo, kể cả khi fail |
| `dev` lệch trên btrfs | Sandbox trên tmpfs |