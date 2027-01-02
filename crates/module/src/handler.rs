// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Runs the rules on live requests. It only detects: whatever happens here, nginx goes on
//! with the request.
//!
//! The handler is in the preaccess phase. In the access phase, `satisfy any` lets another
//! module end the phase before this one runs. It has nginx read the whole body first, and
//! goes on with the phases when that is done, like the mirror module of nginx.
//!
//! The functions that nginx calls keep no reference to the request: what they call can end it
//! and free its memory.

use core::ffi::c_void;
use core::fmt;
use core::{ptr, slice};
use std::iter;
use std::sync::Arc;

use nginx_sys::{
    NGX_DECLINED, NGX_DONE, NGX_HTTP_SPECIAL_RESPONSE, NGX_LOG_ERR, NGX_LOG_WARN,
    ngx_http_core_run_phases, ngx_http_finalize_request, ngx_http_read_client_request_body,
    ngx_http_request_t, ngx_int_t, ngx_log_t, ngx_pool_cleanup_add, ngx_pool_t, ngx_table_elt_t,
    ngx_uint_t,
};
use ngx::http::{HttpModule, HttpModuleLocationConf, HttpModuleMainConf};
use ngx::ngx_log_error;
use waf_engine::request::Head;
use waf_engine::transaction::{Engine, Event, Transaction};

use crate::body::{self, Body};
use crate::conf::{Location, Switch};
use crate::event::{Line, is_body_error};
use crate::fail::forced;
use crate::limit;
use crate::request::{
    waf_alert_set, waf_body_complete, waf_body_for_put, waf_chunked, waf_variable,
};
use crate::request_line::RequestLine;
use crate::{Module, contained, in_pool};

/// The handler of the phase.
///
/// # Safety
///
/// For nginx, which passes a live request.
pub unsafe extern "C" fn preaccess(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: the request is live until the body is asked for. nginx counts who uses it:
    // reading the body adds one, which the finalize call here takes off again. After that
    // call the request can be gone, and nothing touches it.
    unsafe {
        let wants_body = contained(|| start(r));
        if !log_failure(r, wants_body) {
            return NGX_DECLINED as ngx_int_t;
        }
        waf_body_for_put(r);
        let status = ngx_http_read_client_request_body(r, Some(body_ready));
        if status >= NGX_HTTP_SPECIAL_RESPONSE as ngx_int_t {
            // Here nginx has taken it off itself.
            return status;
        }
        ngx_http_finalize_request(r, NGX_DONE as ngx_int_t);
    }
    NGX_DONE as ngx_int_t
}

/// nginx has the whole body. It never calls this when the client leaves or sends an error.
///
/// # Safety
///
/// For nginx, which passes the live request of [`preaccess`].
unsafe extern "C" fn body_ready(r: *mut ngx_http_request_t) {
    // SAFETY: the request is live. The phases go on where they were, so with `preaccess`,
    // which has nothing to do the second time. They can end the request: nothing touches it
    // after them.
    unsafe {
        let done = contained(|| finish(r).map(|()| false));
        log_failure(r, done);
        (*r).write_event_handler = Some(ngx_http_core_run_phases);
        ngx_http_core_run_phases(r);
    }
}

/// The result, or `false` after a line in the log about why there is none.
///
/// # Safety
///
/// The request is live.
unsafe fn log_failure(
    r: *const ngx_http_request_t,
    result: Option<Result<bool, &'static str>>,
) -> bool {
    let reason = match result {
        Some(Ok(result)) => return result,
        Some(Err(reason)) => reason,
        None => "internal error, see the message on stderr",
    };
    // SAFETY: the request is live, and so is its log.
    unsafe {
        write(
            log_of(&*r),
            NGX_LOG_ERR,
            true,
            format_args!("not inspected: {reason}"),
        )
    };
    false
}

/// A request between phase 1 and phase 2.
struct Inspection {
    transaction: Transaction,
    engine: Arc<Engine>,
    /// How many of the events are in the log.
    logged: usize,
}

/// Runs phase 1 on the request, if the location says so and it was not done before, and
/// phase 2 when there is no body to wait for. The result is whether there is one; then the
/// inspection waits in the context of the module. The error is why it could not.
///
/// # Safety
///
/// The request is live.
unsafe fn start(r: *mut ngx_http_request_t) -> Result<bool, &'static str> {
    // SAFETY: the request is live.
    let request = unsafe { &*r };
    // A subrequest is made by nginx, out of a request that was here already.
    if !ptr::eq(r, request.main) {
        return Ok(false);
    }
    let Some(Location {
        switch: Some(Switch { on: true, .. }),
        rules: Some(engine),
    }) = Module::location_conf(request)
    else {
        return Ok(false);
    };
    // SAFETY: the pool of a live request.
    if !unsafe { first_time(request.pool, forced(request, b"fail-mark")) }? {
        return Ok(false);
    }
    let id = Module::main_conf(request).ok_or("no configuration of the http block")?;
    // SAFETY: the request is live and the index comes from nginx. The text is in the pool of
    // the request.
    let id = unsafe { waf_variable(r, id.request_id) };

    // SAFETY: the request is live. A new reference, because nginx has written to it.
    let request = unsafe { &*r };
    let line = RequestLine::new(request.request_line.as_bytes());
    let head = Head {
        method: line.method,
        target: line.target,
        protocol: line.protocol,
        // SAFETY: a live request has a connection.
        remote_addr: unsafe { &*request.connection }.addr_text.as_bytes(),
        unique_id: id.as_bytes(),
    };
    let mut inspection = Inspection {
        transaction: Transaction::new(Arc::clone(engine), &head, headers(request)),
        engine: Arc::clone(engine),
        logged: 0,
    };
    #[cfg(feature = "test-panic")]
    assert!(!line.target.starts_with(b"/panic"), "a panic for the test");
    inspection.transaction.request_headers();

    // When nginx has thrown the body away, a read is done at once, with nothing.
    // SAFETY: the request is live.
    if request.headers_in.content_length_n <= 0 && unsafe { waf_chunked(r) } == 0 {
        // Rules on the arguments of the query are in phase 2 as well.
        inspection.phase_2(request, &Ok(Body::default()));
        return Ok(false);
    }
    // Now, because the rest of the body may never come.
    inspection.log(request, true);
    // SAFETY: the pool is live, and nginx has a place for each module in `ctx`.
    unsafe {
        let waiting = if forced(request, b"fail-state") {
            ptr::null_mut()
        } else {
            in_pool(request.pool, Some(inspection))
        };
        if waiting.is_null() {
            return Err("no memory");
        }
        *request.ctx.add(Module::module().ctx_index) = waiting;
    }
    Ok(true)
}

/// Runs phase 2 on the request that waited for its body.
///
/// # Safety
///
/// The request is live, and [`start`] gave `true` for it.
unsafe fn finish(r: *const ngx_http_request_t) -> Result<(), &'static str> {
    // SAFETY: the request is live.
    let request = unsafe { &*r };
    // SAFETY: `start` has put it there, and nothing else has a reference to it. nginx clears
    // the contexts for another location only, and the phases stood still since then.
    let waiting = unsafe {
        let waiting = *request.ctx.add(Module::module().ctx_index);
        waiting.cast::<Option<Inspection>>().as_mut()
    };
    // Taken out, to free it now and not when a slow backend is done.
    let mut inspection = waiting.and_then(Option::take).ok_or("its state is gone")?;
    #[cfg(feature = "test-panic")]
    {
        let target = RequestLine::new(request.request_line.as_bytes()).target;
        assert!(!target.starts_with(b"/body-panic"), "a panic for the test");
    }
    // SAFETY: the request is live, and nginx does not run until this function is done.
    let body = unsafe { body::read(request) };
    if let Err(reason) = &body {
        let text = format_args!("the body is not inspected: {reason}");
        // SAFETY: the log of a live request.
        unsafe { write(log_of(request), NGX_LOG_ERR, true, text) };
    }
    inspection.phase_2(request, &body);
    Ok(())
}

impl Inspection {
    /// Runs phase 2, without a body when that could not be read, and logs the events.
    fn phase_2(&mut self, request: &ngx_http_request_t, body: &Result<Body<'_>, &'static str>) {
        let (bytes, cut): (&[u8], bool) = match body {
            Ok(body) => (&body.bytes, body.cut),
            Err(_) => (&[], false),
        };
        if cut {
            self.transaction.body_cut();
        }
        self.transaction.request_body(bytes);
        // SAFETY: the request is live.
        let read = unsafe { waf_body_complete(request) } != 0;
        let whole = body.is_ok() && !cut && (read || !has_body(request));
        self.log(request, whole);
    }

    /// Logs the events that are not in the log yet. `whole` is whether the engine has the
    /// body as the client sent it.
    fn log(&mut self, request: &ngx_http_request_t, whole: bool) {
        let rules = self.engine.program().rules();
        let uri = RequestLine::new(request.request_line.as_bytes()).target;
        let events = self.transaction.events();
        let mut rule_alert = false;
        for event in &events[self.logged..] {
            // Such a rule has "nolog"; the engine reports it because of "multiMatch".
            let quiet = matches!(event, Event::Rule(message) if !message.log);
            if quiet || !whole && is_body_error(event, rules) {
                continue;
            }
            let line = Line { event, rules, uri };
            let keep = matches!(event, Event::Flag { .. });
            rule_alert |= !keep;
            // SAFETY: the log of a live request.
            unsafe {
                write(log_of(request), NGX_LOG_WARN, keep, format_args!("{line}"));
            }
        }
        self.logged = events.len();
        if rule_alert && let Some(main) = Module::main_conf(request) {
            // SAFETY: this live request has an indexed slot registered by postconfiguration.
            unsafe { waf_alert_set(request, main.request_alert) };
        }
    }
}

/// Whether this is the first call for the request; the next one gets `false`. An internal
/// redirect clears the context that a module has in the request, so the mark is an entry
/// without a handler in the cleanup list of its pool, which stays.
///
/// # Safety
///
/// `pool` is live.
unsafe fn first_time(pool: *mut ngx_pool_t, fail: bool) -> Result<bool, &'static str> {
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
        let cleanup = if fail {
            None
        } else {
            ngx_pool_cleanup_add(pool, 0).as_mut()
        };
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

/// Writes a line to the error log, within the limit of lines per second; `keep` for one about
/// something that was not inspected, see [`limit::admit`]. Not inlined: the
/// macro puts a buffer of 2 KiB on the stack of its function.
///
/// # Safety
///
/// `log` is live.
#[inline(never)]
unsafe fn write(log: *mut ngx_log_t, level: ngx_uint_t, keep: bool, text: fmt::Arguments<'_>) {
    // SAFETY: the log is live, says the caller.
    if unsafe { limit::admit(log, level, keep) } {
        ngx_log_error!(level, log, "waf: {text}");
    }
}
