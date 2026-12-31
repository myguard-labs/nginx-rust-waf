/*
 * Copyright (C) 2026 Thijs Eilander
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The bit-fields that the module needs. bindgen can put a bit-field in the wrong place;
 * here the compiler places them.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

ngx_uint_t waf_chunked(const ngx_http_request_t *r);
ngx_str_t waf_variable(ngx_http_request_t *r, ngx_uint_t index);

/* Whether a body comes without its length. nginx sets this for HTTP/2 and HTTP/3 too. */
ngx_uint_t waf_chunked(const ngx_http_request_t *r) { return r->headers_in.chunked; }

/* The value of an indexed variable, whose length is a bit-field. Empty without a value. */
ngx_str_t waf_variable(ngx_http_request_t *r, ngx_uint_t index) {
    ngx_str_t text = ngx_null_string;
    const ngx_http_variable_value_t *value = ngx_http_get_indexed_variable(r, index);

    if (value != NULL && !value->not_found) {
        text.len = value->len;
        text.data = value->data;
    }
    return text;
}
