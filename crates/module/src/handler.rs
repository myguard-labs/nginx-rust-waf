// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Runs the rules on live requests. It only detects: whatever happens here, nginx goes on
//! with the request.
//!
//! The handler is in the preaccess phase. In the access phase, `satisfy any` lets another
//! module end the phase before this one runs.

use core::ffi::c_void;
use core::fmt;
use core::{ptr, slice};
use std::iter;
use std::sync::Arc;

use nginx_sys::{
    NGX_DECLINED, NGX_LOG_ERR, NGX_LOG_WARN, ngx_http_request_t, ngx_int_t, ngx_log_t,
    ngx_pool_cleanup_add, ngx_pool_t, ngx_str_t, ngx_table_elt_t, ngx_uint_t,
};
use ngx::http::{
    HttpModuleLocationConf, HttpModuleMainConf, HttpPhase, HttpRequestHandler, Request,
};
use ngx::ngx_log_error;
use waf_engine::request::Head;
use waf_engine::transaction::{Event, Transaction};

use crate::conf::{Location, Switch};
use crate::event::{Line, is_body_error};
use crate::request_line::RequestLine;
use crate::{Module, contained};

// src/request.c
unsafe extern "C" {
    fn waf_chunked(r: *const ngx_http_request_t) -> ngx_uint_t;
    fn waf_variable(r: *mut ngx_http_request_t, index: ngx_uint_t) -> ngx_str_t;
}

impl HttpRequestHandler for Module {
    const PHASE: HttpPhase = HttpPhase::Preaccess;
    type Output = ngx_int_t;

    fn handler(request: &mut Request) -> ngx_int_t {
        let failure = match contained(|| inspect(request)) {
            Some(Ok(())) => None,
            Some(Err(reason)) => Some(reason),
            None => Some("internal error, see the message on stderr"),
        };
        if let Some(reason) = failure {
            let log = log_of(request.as_ref());
            // SAFETY: the log of a live request.
            unsafe { write(log, NGX_LOG_ERR, format_args!("not inspected: {reason}")) };
        }
        NGX_DECLINED as ngx_int_t
    }
}

/// Runs the rules on the request and logs what they report, if the location says so and it
/// was not done before. The error is why it could not.
fn inspect(request: &mut Request) -> Result<(), &'static str> {
    // A subrequest is made by nginx, out of a request that was here already.
    if !request.is_main() {
        return Ok(());
    }
    let Some(Location {
        switch: Some(Switch { on: true, .. }),
        rules: Some(engine),
    }) = Module::location_conf(request)
    else {
        return Ok(());
    };
    // SAFETY: the pool of a live request.
    if !unsafe { first_time(request.as_ref().pool) }? {
        return Ok(());
    }
    let id = Module::main_conf(request).ok_or("no configuration of the http block")?;
    // SAFETY: the request is live and the index comes from nginx. The text is in the pool of
    // the request.
    let id = unsafe { waf_variable(request.into(), id.request_id) };

    let request = request.as_ref();
    let line = RequestLine::new(request.request_line.as_bytes());
    let head = Head {
        method: line.method,
        target: line.target,
        protocol: line.protocol,
        // SAFETY: a live request has a connection.
        remote_addr: unsafe { &*request.connection }.addr_text.as_bytes(),
        unique_id: id.as_bytes(),
    };
    let mut transaction = Transaction::new(Arc::clone(engine), &head, headers(request));
    #[cfg(feature = "test-panic")]
    assert!(!line.target.starts_with(b"/panic"), "a panic for the test");
    transaction.request_headers();
    // Rules on the arguments of the query are in phase 2 as well.
    transaction.request_body(&[]);

    let log = log_of(request);
    let rules = engine.program().rules();
    let unread = has_body(request);
    for event in transaction.events() {
        // Such a rule has "nolog"; the engine reports it because of "multiMatch".
        let quiet = matches!(event, Event::Rule(message) if !message.log);
        if quiet || unread && is_body_error(event, rules) {
            continue;
        }
        let line = Line {
            event,
            rules,
            uri: line.target,
        };
        // SAFETY: the log of a live request.
        unsafe { write(log, NGX_LOG_WARN, format_args!("{line}")) };
    }
    if unread {
        let text = format_args!("the request body is not inspected yet");
        // SAFETY: as above.
        unsafe { write(log, NGX_LOG_WARN, text) };
    }
    Ok(())
}

/// Whether this is the first call for the request; the next one gets `false`. An internal
/// redirect clears the context that a module has in the request, so the mark is an entry
/// without a handler in the cleanup list of its pool, which stays.
///
/// # Safety
///
/// `pool` is live.
unsafe fn first_time(pool: *mut ngx_pool_t) -> Result<bool, &'static str> {
    /// Only its address counts: nothing else in nginx can have it.
    static MARK: u8 = 0;
    let mark: *mut c_void = ptr::addr_of!(MARK).cast_mut().cast();

    // SAFETY: the pool is live, says the caller, and so is every entry of its list.
    unsafe {
        let mut next = (*pool).cleanup;
        while let Some(cleanup) = next.as_ref() {
            if cleanup.data == mark {
                return Ok(false);
            }
            next = cleanup.next;
        }
        let cleanup = ngx_pool_cleanup_add(pool, 0).as_mut();
        cleanup.ok_or("no memory")?.data = mark;
    }
    Ok(true)
}

/// All headers in the order in which they came, each one of a repeated header too.
fn headers(request: &ngx_http_request_t) -> impl Iterator<Item = (&[u8], &[u8])> {
    let first = &request.headers_in.headers.part;
    // SAFETY: `next` is null or the next part of the list, which lives as long as the request.
    let parts = iter::successors(Some(first), |part| unsafe { part.next.as_ref() });
    parts.flat_map(|part| {
        let headers: &[ngx_table_elt_t] = if part.nelts == 0 {
            &[]
        } else {
            // SAFETY: this list has headers, and a part has `nelts` of them.
            unsafe { slice::from_raw_parts(part.elts.cast(), part.nelts) }
        };
        headers
            .iter()
            .map(|header| (header.key.as_bytes(), header.value.as_bytes()))
    })
}

/// Whether the client sends a body, also when nginx has thrown it away since: then the
/// header still has its length.
fn has_body(request: &ngx_http_request_t) -> bool {
    // SAFETY: the pointer is null or a header of this live request.
    let length = unsafe { request.headers_in.content_length.as_ref() };
    let sized = length.is_some_and(|length| length.value.as_bytes().iter().any(|&b| b != b'0'));
    // SAFETY: the request is live.
    sized || unsafe { waf_chunked(request) } != 0
}

fn log_of(request: &ngx_http_request_t) -> *mut ngx_log_t {
    // SAFETY: a live request has a connection, and that has a log.
    unsafe { (*request.connection).log }
}

/// Writes a line to the error log. Not inlined: the macro puts a buffer of 2 KiB on the stack
/// of its function.
///
/// # Safety
///
/// `log` is live.
#[inline(never)]
unsafe fn write(log: *mut ngx_log_t, level: ngx_uint_t, text: fmt::Arguments<'_>) {
    ngx_log_error!(level, log, "waf: {text}");
}
