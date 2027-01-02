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

int64_t waf_seconds(void);
ngx_uint_t waf_chunked(const ngx_http_request_t *r);
ngx_str_t waf_variable(ngx_http_request_t *r, ngx_uint_t index);
ngx_int_t waf_alert_empty(ngx_http_request_t *r, ngx_http_variable_value_t *value, uintptr_t data);
void waf_alert_set(const ngx_http_request_t *r, ngx_uint_t index);
void waf_body_for_put(ngx_http_request_t *r);
const ngx_chain_t *waf_body(const ngx_http_request_t *r);
ngx_uint_t waf_body_complete(const ngx_http_request_t *r);
ngx_uint_t waf_in_file(const ngx_buf_t *buf);

/* The cached time of nginx, which it updates in the event loop. */
int64_t waf_seconds(void) { return (int64_t)ngx_time(); }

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

ngx_int_t waf_alert_empty(ngx_http_request_t *r, ngx_http_variable_value_t *value, uintptr_t data) {
    (void)r;
    (void)data;
    *value = ngx_http_variable_null_value;
    return NGX_OK;
}

/* A later alert replaces even an early read. The variable survives internal redirects. */
void waf_alert_set(const ngx_http_request_t *r, ngx_uint_t index) {
    r->variables[index] = ngx_http_variable_true_value;
}

/*
 * Call it before the body is read. nginx's dav module makes the temporary file of a PUT into
 * the new file, and answers with an error when the body was read before without these flags.
 * It never runs in a location with a content handler, like proxy_pass; whether it takes the
 * PUT elsewhere is not known here. It sets request_body_file_group_access too, which is not
 * needed: it gives the new file the mode of dav_access. With client_body_in_file_only there is
 * a file already, and that directive says whether it stays.
 */
void waf_body_for_put(ngx_http_request_t *r) {
    if (r->method != NGX_HTTP_PUT || r->content_handler != NULL || r->request_body_in_file_only) {
        return;
    }
    r->request_body_in_file_only = 1;
    r->request_body_in_persistent_file = 1;
    r->request_body_in_clean_file = 1;
    r->request_body_file_log_level = 0;
}

/*
 * The buffers of a body that was read. NULL when nginx has thrown it away, and when it has
 * only a part: a location where the module is off, with proxy_request_buffering off, does not
 * wait for the rest. When its backend refuses the connection, an error page gets here.
 */
const ngx_chain_t *waf_body(const ngx_http_request_t *r) {
    return r->request_body == NULL || r->reading_body ? NULL : r->request_body->bufs;
}

ngx_uint_t waf_body_complete(const ngx_http_request_t *r) {
    const ngx_http_request_body_t *body = r->request_body;

    if (body == NULL || r->reading_body) {
        return 0;
    }

    /* A saved empty body can leave a zero-length file with no buffer chain. */
    return body->bufs != NULL
           || (!r->discard_body && body->last_saved && body->rest == 0
               && body->temp_file != NULL && body->temp_file->offset == 0);
}

/* Whether the bytes of a buffer are only in its file. */
ngx_uint_t waf_in_file(const ngx_buf_t *buf) { return buf->in_file && !ngx_buf_in_memory(buf); }
