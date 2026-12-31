// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! libcoraza through its C API.

use std::ffi::{CStr, CString, c_char, c_int};
use std::path::Path;

use bench_harness::{Engine, Loaded, Request, worker};

unsafe extern "C" {
    fn coraza_new_waf_config() -> usize;
    fn coraza_rules_add_file(config: usize, file: *const c_char) -> c_int;
    fn coraza_new_waf(config: usize, error: *mut *mut c_char) -> usize;
    fn coraza_new_transaction(waf: usize) -> usize;
    fn coraza_process_connection(
        t: usize,
        client: *const c_char,
        cport: c_int,
        server: *const c_char,
        sport: c_int,
    ) -> c_int;
    fn coraza_process_uri(
        t: usize,
        uri: *const c_char,
        method: *const c_char,
        proto: *const c_char,
    ) -> c_int;
    fn coraza_add_request_header(
        t: usize,
        name: *const u8,
        name_len: c_int,
        value: *const u8,
        value_len: c_int,
    ) -> c_int;
    fn coraza_process_request_headers(t: usize) -> c_int;
    fn coraza_append_request_body(t: usize, data: *const u8, length: c_int) -> c_int;
    fn coraza_process_request_body(t: usize) -> c_int;
    fn coraza_intervention(t: usize) -> *mut std::ffi::c_void;
    fn coraza_free_intervention(it: *mut std::ffi::c_void) -> c_int;
    fn coraza_process_logging(t: usize) -> c_int;
    fn coraza_free_transaction(t: usize) -> c_int;
}

struct Coraza {
    waf: usize,
}

fn intervened(t: usize) -> bool {
    // SAFETY: t is a live transaction; a non-null result is owned by us.
    unsafe {
        let it = coraza_intervention(t);
        if !it.is_null() {
            coraza_free_intervention(it);
        }
        !it.is_null()
    }
}

impl Engine for Coraza {
    fn load(conf: &Path) -> Result<(Self, Loaded), String> {
        let file = CString::new(conf.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
        let mut error: *mut c_char = std::ptr::null_mut();
        // SAFETY: plain construction calls; error is set when the load fails.
        unsafe {
            let config = coraza_new_waf_config();
            if coraza_rules_add_file(config, file.as_ptr()) < 0 {
                return Err("coraza_rules_add_file failed".into());
            }
            let waf = coraza_new_waf(config, &mut error);
            if waf == 0 {
                return Err(if error.is_null() {
                    "coraza_new_waf failed".into()
                } else {
                    CStr::from_ptr(error).to_string_lossy().into_owned()
                });
            }
            Ok((Coraza { waf }, Loaded::default()))
        }
    }

    fn inspect(&self, request: &Request) -> Result<bool, String> {
        let c = |s: &str| CString::new(s).map_err(|e| e.to_string());
        let len = |n: usize| c_int::try_from(n).map_err(|e| e.to_string());
        let (uri, method) = (c(&request.uri)?, c(&request.method)?);
        let body_len = len(request.body.len())?;
        // SAFETY: every pointer is valid for its call and the given length; the
        // library copies what it keeps. The transaction is freed exactly once.
        unsafe {
            let t = coraza_new_transaction(self.waf);
            coraza_process_connection(t, c"127.0.0.1".as_ptr(), 40000, c"127.0.0.1".as_ptr(), 443);
            coraza_process_uri(t, uri.as_ptr(), method.as_ptr(), c"HTTP/1.1".as_ptr());
            for (n, v) in &request.headers {
                coraza_add_request_header(t, n.as_ptr(), len(n.len())?, v.as_ptr(), len(v.len())?);
            }
            coraza_process_request_headers(t);
            let mut flagged = intervened(t);
            if !flagged {
                if body_len > 0 {
                    coraza_append_request_body(t, request.body.as_ptr(), body_len);
                }
                coraza_process_request_body(t);
                flagged = intervened(t);
            }
            coraza_process_logging(t);
            coraza_free_transaction(t);
            Ok(flagged)
        }
    }
}

fn main() {
    worker::<Coraza>();
}
