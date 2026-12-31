// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! libmodsecurity through its C API.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;

use bench_harness::{Engine, Loaded, Request, worker};

#[repr(C)]
struct Intervention {
    status: c_int,
    pause: c_int,
    url: *mut c_char,
    log: *mut c_char,
    disruptive: c_int,
}

unsafe extern "C" {
    fn msc_init() -> *mut c_void;
    fn msc_who_am_i(msc: *mut c_void) -> *const c_char;
    fn msc_set_log_cb(msc: *mut c_void, cb: extern "C" fn(*mut c_void, *const c_void));
    fn msc_create_rules_set() -> *mut c_void;
    fn msc_rules_add_file(
        rules: *mut c_void,
        file: *const c_char,
        error: *mut *const c_char,
    ) -> c_int;
    fn msc_new_transaction(msc: *mut c_void, rules: *mut c_void, log: *mut c_void) -> *mut c_void;
    fn msc_process_connection(
        t: *mut c_void,
        client: *const c_char,
        cport: c_int,
        server: *const c_char,
        sport: c_int,
    ) -> c_int;
    fn msc_process_uri(
        t: *mut c_void,
        uri: *const c_char,
        method: *const c_char,
        version: *const c_char,
    ) -> c_int;
    fn msc_add_n_request_header(
        t: *mut c_void,
        key: *const u8,
        key_len: usize,
        value: *const u8,
        value_len: usize,
    ) -> c_int;
    fn msc_process_request_headers(t: *mut c_void) -> c_int;
    fn msc_append_request_body(t: *mut c_void, body: *const u8, size: usize) -> c_int;
    fn msc_process_request_body(t: *mut c_void) -> c_int;
    fn msc_intervention(t: *mut c_void, it: *mut Intervention) -> c_int;
    fn msc_process_logging(t: *mut c_void) -> c_int;
    fn msc_transaction_cleanup(t: *mut c_void);
}

/// Matches are formatted by the library either way; nothing is written out.
extern "C" fn discard_log(_: *mut c_void, _: *const c_void) {}

struct ModSecurity {
    msc: *mut c_void,
    rules: *mut c_void,
}

fn intervened(t: *mut c_void) -> bool {
    let mut it = Intervention {
        status: 200,
        pause: 0,
        url: std::ptr::null_mut(),
        log: std::ptr::null_mut(),
        disruptive: 0,
    };
    // SAFETY: t is live and it is writable; url and log are malloc'd or null.
    unsafe {
        let hit = msc_intervention(t, &mut it) != 0;
        libc::free(it.url.cast());
        libc::free(it.log.cast());
        hit
    }
}

impl Engine for ModSecurity {
    fn load(conf: &Path) -> Result<(Self, Loaded), String> {
        let file = CString::new(conf.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
        let mut error: *const c_char = std::ptr::null();
        // SAFETY: plain construction calls; error is set when the load fails.
        unsafe {
            let msc = msc_init();
            msc_set_log_cb(msc, discard_log);
            let rules = msc_create_rules_set();
            if msc_rules_add_file(rules, file.as_ptr(), &mut error) < 0 {
                return Err(CStr::from_ptr(error).to_string_lossy().into_owned());
            }
            eprintln!("{}", CStr::from_ptr(msc_who_am_i(msc)).to_string_lossy());
            Ok((ModSecurity { msc, rules }, Loaded::default()))
        }
    }

    fn inspect(&self, request: &Request) -> Result<bool, String> {
        let c = |s: &str| CString::new(s).map_err(|e| e.to_string());
        let (uri, method) = (c(&request.uri)?, c(&request.method)?);
        // SAFETY: every pointer is valid for its call and the given length; the
        // library copies what it keeps. The transaction is freed exactly once.
        unsafe {
            let t = msc_new_transaction(self.msc, self.rules, std::ptr::null_mut());
            msc_process_connection(t, c"127.0.0.1".as_ptr(), 40000, c"127.0.0.1".as_ptr(), 443);
            msc_process_uri(t, uri.as_ptr(), method.as_ptr(), c"1.1".as_ptr());
            for (n, v) in &request.headers {
                msc_add_n_request_header(t, n.as_ptr(), n.len(), v.as_ptr(), v.len());
            }
            msc_process_request_headers(t);
            let mut flagged = intervened(t);
            if !flagged {
                if !request.body.is_empty() {
                    msc_append_request_body(t, request.body.as_ptr(), request.body.len());
                }
                msc_process_request_body(t);
                flagged = intervened(t);
            }
            msc_process_logging(t);
            msc_transaction_cleanup(t);
            Ok(flagged)
        }
    }
}

fn main() {
    worker::<ModSecurity>();
}
