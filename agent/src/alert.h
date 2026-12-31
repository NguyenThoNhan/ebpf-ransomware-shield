/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SHIELD_ALERT_H
#define SHIELD_ALERT_H

#include <stddef.h>
#include "common.h"

/* Escape chuỗi cho JSON; byte không phải UTF-8 thành \ufffd. */
void json_escape(char *dst, size_t size, const char *src);
/* In một dòng alert NDJSON ra stdout. */
void alert_print(const struct fs_event_t *e, const char *host_id, const char *path);

#endif