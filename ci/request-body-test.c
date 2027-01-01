/*
 * Copyright (C) 2027 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

ngx_uint_t waf_body_complete(const ngx_http_request_t *r);

static void check(const ngx_http_request_t *r, ngx_uint_t expected, const char *name) {
    if (waf_body_complete(r) != expected) {
        fprintf(stderr, "%s: expected body %s\n", name, expected ? "complete" : "incomplete");
        exit(EXIT_FAILURE);
    }
}

int main(void) {
    ngx_http_request_t request = {0};
    ngx_http_request_body_t body = {0};
    ngx_buf_t buffer = {0};
    ngx_chain_t chain = { .buf = &buffer };
    ngx_temp_file_t file = {0};

    check(&request, 0, "no body state");

    request.request_body = &body;
    body.bufs = &chain;
    body.last_saved = 1;
    check(&request, 1, "saved body with a buffer chain");

    request.reading_body = 1;
    check(&request, 0, "read still in progress");
    request.reading_body = 0;

    body.last_saved = 0;
    check(&request, 0, "final buffer not saved at zero remaining");
    body.last_saved = 1;
    body.rest = 1;
    check(&request, 0, "body with bytes remaining");
    body.rest = 0;

    body.bufs = NULL;
    check(&request, 0, "no saved buffers or file");

    body.temp_file = &file;
    check(&request, 1, "saved empty file body without buffers");
    request.discard_body = 1;
    check(&request, 0, "discarded empty file body");
    request.discard_body = 0;
    file.offset = 1;
    check(&request, 0, "nonempty file without a buffer chain");

    puts("request-body completion states passed");
    return EXIT_SUCCESS;
}
