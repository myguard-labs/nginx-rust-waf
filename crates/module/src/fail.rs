// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Makes an allocation for a request fail, for the tests. Only with the Cargo feature
//! `test-alloc-failure`, which the shipped module does not have.

use nginx_sys::ngx_http_request_t;

use crate::request_line::RequestLine;

#[cfg(all(feature = "test-alloc-failure", not(debug_assertions)))]
compile_error!("the feature test-alloc-failure is for test builds only, not for a release");

/// Whether the request line asks for this failure. Without the feature it never does.
pub fn forced(request: &ngx_http_request_t, point: &[u8]) -> bool {
    cfg!(feature = "test-alloc-failure")
        && RequestLine::new(request.request_line.as_bytes())
            .target
            .windows(point.len())
            .any(|part| part == point)
}
