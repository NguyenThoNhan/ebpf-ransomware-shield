/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SHIELD_CANARY_H
#define SHIELD_CANARY_H

#include "common.h"

#define SANDBOX_DIR "/tmp/sandbox_victim"

/* Tạo thư mục sandbox, các tệp bẫy và nạp vào BPF map. 0 = thành công. */
int canary_init(int map_fd);
/* Tạo lại tệp bẫy bị xóa, đổi tên hoặc bị sửa nội dung. */
void canary_refresh(void);
/* Đường dẫn canary theo (dev, inode); NULL nếu không phải. */
const char *canary_path(__u32 dev, __u64 inode);
void canary_close(void);

#endif