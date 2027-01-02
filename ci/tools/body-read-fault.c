/* Copyright (C) 2027 Thijs Eilander */
/* SPDX-License-Identifier: BSD-2-Clause */

#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

struct ngx_file_s;
ssize_t ngx_read_file(struct ngx_file_s *file, unsigned char *buf, size_t size, off_t offset);
ssize_t ngx_read_filX(struct ngx_file_s *file, unsigned char *buf, size_t size, off_t offset);

ssize_t
ngx_read_filX(struct ngx_file_s *file, unsigned char *buf, size_t size, off_t offset)
{
    static int fired;
    const char *fault = getenv("WAF_TEST_BODY_FAULT");

    if (fired || fault == NULL) {
        return ngx_read_file(file, buf, size, offset);
    }
    if (strcmp(fault, "eof") == 0) {
        /* Read real bytes first. The next read in the WAF sees premature EOF. */
        if (offset == 0 && size > 1) {
            return ngx_read_file(file, buf, 1, offset);
        }
        fired = 1;
        return 0;
    }
    fired = 1;
    return -1;
}
