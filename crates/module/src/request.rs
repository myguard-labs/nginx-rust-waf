// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The functions of request.c.

use nginx_sys::{
    ngx_buf_t, ngx_chain_t, ngx_http_request_t, ngx_http_variable_value_t, ngx_int_t, ngx_str_t,
    ngx_uint_t,
};

// All of them want a live request or buffer.
unsafe extern "C" {
    /// The seconds of nginx's cached time. Wants no request.
    pub fn waf_seconds() -> i64;
    pub fn waf_chunked(r: *const ngx_http_request_t) -> ngx_uint_t;
    pub fn waf_variable(r: *mut ngx_http_request_t, index: ngx_uint_t) -> ngx_str_t;
    pub fn waf_alert_empty(
        r: *mut ngx_http_request_t,
        value: *mut ngx_http_variable_value_t,
        data: usize,
    ) -> ngx_int_t;
    pub fn waf_alert_set(r: *const ngx_http_request_t, index: ngx_uint_t);
    pub fn waf_body_for_put(r: *mut ngx_http_request_t);
    pub fn waf_body(r: *const ngx_http_request_t) -> *const ngx_chain_t;
    pub fn waf_body_complete(r: *const ngx_http_request_t) -> ngx_uint_t;
    pub fn waf_in_file(buf: *const ngx_buf_t) -> ngx_uint_t;
}
