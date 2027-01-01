// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Runs the rules on live requests. A decision ends the request with its status,
//! before a content handler or a backend sees it. A failure here never does: nginx goes on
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
    ngx_http_request_t, ngx_int_t, ngx_list_push, ngx_log_t, ngx_pnalloc, ngx_pool_cleanup_add,
    ngx_pool_t, ngx_str_t, ngx_table_elt_t, ngx_uint_t,
};
use ngx::http::{HttpModule, HttpModuleLocationConf, HttpModuleMainConf};
use ngx::{ngx_log_error, ngx_string};
use waf_engine::request::Head;
use waf_engine::transaction::{Decision, Engine, Event, Transaction};

use crate::answer::Answer;
use crate::body::{self, Body};
use crate::conf::{Location, Switch};
use crate::event::{Line, Refusal, is_body_error};
use crate::fail::forced;
use crate::limit;
use crate::request::{waf_body, waf_body_for_put, waf_chunked, waf_variable};
use crate::request_line::RequestLine;
use crate::{Module, contained, in_pool};

const NOT_REFUSED: &str = "no memory to refuse it";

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
        let next = contained(|| start(r));
        match log_failure(r, next) {
            None | Some(Next::Phases) => return NGX_DECLINED as ngx_int_t,
            // nginx makes the answer, with the page of `error_page` if there is one.
            Some(Next::Refuse(status)) => return status,
            Some(Next::Body) => {}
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

/// Completes the inspection and resumes nginx if preaccess is still waiting for the body.
///
/// # Safety
///
/// For nginx, which passes the live request of [`preaccess`].
unsafe extern "C" fn body_ready(r: *mut ngx_http_request_t) {
    // SAFETY: the request is live. Preaccess releases its reference even when this callback
    // runs inline. Here nginx either finalizes the response or resumes the phases at
    // preaccess, which has nothing to do a second time. Neither path uses the request again.
    unsafe {
        // nginx clears the module context on a redirect. The body callback can still be
        // pending, but the destination now owns the request's continuation.
        let waiting = *(*r).ctx.add(Module::module().ctx_index);
        // A populated slot wraps start's inspection in the live request pool. Taking it
        // releases the inspection after phase 2, before nginx continues the request.
        let Some(inspection) = waiting
            .cast::<Option<Inspection>>()
            .as_mut()
            .and_then(Option::take)
        else {
            return;
        };
        let done = contained(|| finish(r, inspection));
        if let Some(Some(status)) = log_failure(r, done) {
            ngx_http_finalize_request(r, status);
            return;
        }
        (*r).write_event_handler = Some(ngx_http_core_run_phases);
        ngx_http_core_run_phases(r);
    }
}

/// The result, or `None` after a line in the log about why there is none.
///
/// # Safety
///
/// The request is live.
unsafe fn log_failure<T>(
    r: *const ngx_http_request_t,
    result: Option<Result<T, &'static str>>,
) -> Option<T> {
    let reason = match result {
        Some(Ok(result)) => return Some(result),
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
    None
}

/// What nginx has to do after phase 1.
enum Next {
    /// Go on with the request.
    Phases,
    /// Read the body, for phase 2.
    Body,
    /// End the request with this status.
    Refuse(ngx_int_t),
}

/// A request between phase 1 and phase 2.
struct Inspection {
    transaction: Transaction,
    engine: Arc<Engine>,
    /// How many of the events are in the log.
    logged: usize,
}

/// Runs phase 1 on the request, if the location says so and it was not done before with the
/// same rules, and phase 2 when there is no body to wait for. When there is one, the inspection
/// waits in the context of the module. The error is why it could not; the request goes on then.
///
/// # Safety
///
/// The request is live.
unsafe fn start(r: *mut ngx_http_request_t) -> Result<Next, &'static str> {
    // SAFETY: the request is live.
    let request = unsafe { &*r };
    // A subrequest is made by nginx, out of a request that was here already.
    if !ptr::eq(r, request.main) {
        return Ok(Next::Phases);
    }
    let Some(Location {
        switch: Some(Switch { on: true, .. }),
        rules: Some(engine),
    }) = Module::location_conf(request)
    else {
        return Ok(Next::Phases);
    };
    // SAFETY: the pool of a live request.
    unsafe {
        // The error page of a refused request is not refused again, whatever its location says.
        let rules = Arc::as_ptr(engine).cast();
        if marked(request.pool, &[refused(), rules]) {
            return Ok(Next::Phases);
        }
        mark(request.pool, rules, forced(request, b"fail-mark"))?;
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
    if let Some(decision) = inspection.transaction.request_headers().cloned() {
        inspection.log(request, true);
        // SAFETY: the request is live, and the reference to it is not used after this.
        return unsafe { refuse(r, &decision) }.map(Next::Refuse);
    }

    // When nginx has thrown the body away, a read is done at once, with nothing.
    // SAFETY: the request is live.
    if request.headers_in.content_length_n <= 0 && unsafe { waf_chunked(r) } == 0 {
        // Rules on the arguments of the query are in phase 2 as well.
        if let Some(decision) = inspection.phase_2(request, &Ok(Body::default())) {
            // SAFETY: the request is live, and the reference to it is not used after this.
            return unsafe { refuse(r, &decision) }.map(Next::Refuse);
        }
        return Ok(Next::Phases);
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
    Ok(Next::Body)
}

/// Prepares the answer to a request that a rule refuses, and logs it. The result is the
/// status for nginx. After an error the request is not refused.
///
/// # Safety
///
/// The request is live, and nothing has a reference to it.
unsafe fn refuse(
    r: *mut ngx_http_request_t,
    decision: &Decision,
) -> Result<ngx_int_t, &'static str> {
    let answer = Answer::new(decision);
    // SAFETY: the request is live, says the caller. A header is nginx's as long as that.
    unsafe {
        let location = match answer.address {
            Some(address) => Some(new_location(r, address)?),
            None => None,
        };
        mark((*r).pool, refused(), forced(&*r, b"fail-refuse")).map_err(|_| NOT_REFUSED)?;
        // Nothing can fail from here on.
        if let Some(location) = location {
            let out = &mut (*r).headers_out;
            // An error page can come here with one.
            if let Some(old) = out.location.as_mut() {
                old.hash = 0;
            }
            (*location).hash = 1;
            out.location = location;
        }
    }
    // SAFETY: the request is live, and nothing writes to it while this is used.
    let request = unsafe { &*r };
    let line = Refusal {
        status: answer.status,
        rule: decision.id,
        not_sent: answer.not_sent,
        uri: RequestLine::new(request.request_line.as_bytes()).target,
    };
    // SAFETY: the log of a live request.
    unsafe { write(log_of(request), NGX_LOG_ERR, false, format_args!("{line}")) };
    Ok(answer.status as ngx_int_t)
}

/// A `Location` header in the list of the answer. nginx does not send it as long as its hash
/// is 0. It sends the bytes as they are, but puts its scheme and host before a path, see
/// `absolute_redirect`.
///
/// # Safety
///
/// The request is live, and nothing has a reference to it. The address has no control
/// characters.
unsafe fn new_location(
    r: *mut ngx_http_request_t,
    address: &[u8],
) -> Result<*mut ngx_table_elt_t, &'static str> {
    // SAFETY: the request is live, with its pool and its list of headers. nginx returns null
    // or memory of the asked size, and null or a new header at the end of the list.
    unsafe {
        let data = if forced(&*r, b"fail-location") {
            ptr::null_mut()
        } else {
            ngx_pnalloc((*r).pool, address.len()).cast::<u8>()
        };
        if data.is_null() {
            return Err(NOT_REFUSED);
        }
        ptr::copy_nonoverlapping(address.as_ptr(), data, address.len());
        let header = ngx_list_push(&mut (*r).headers_out.headers).cast::<ngx_table_elt_t>();
        if header.is_null() {
            return Err(NOT_REFUSED);
        }
        header.write(ngx_table_elt_t {
            hash: 0,
            key: ngx_string!("Location"),
            value: ngx_str_t {
                len: address.len(),
                data,
            },
            lowcase_key: ptr::null_mut(),
            next: ptr::null_mut(),
        });
        Ok(header)
    }
}

/// Runs phase 2 on the request that waited for its body.
///
/// # Safety
///
/// The request is live, and `inspection` is its pending inspection from [`start`].
unsafe fn finish(
    r: *mut ngx_http_request_t,
    mut inspection: Inspection,
) -> Result<Option<ngx_int_t>, &'static str> {
    // SAFETY: the request is live.
    let request = unsafe { &*r };
    #[cfg(feature = "test-panic")]
    {
        let target = RequestLine::new(request.request_line.as_bytes()).target;
        assert!(!target.starts_with(b"/body-panic"), "a panic for the test");
    }
    let decision = {
        // SAFETY: the request is live, and nginx does not run until this function is done.
        let body = unsafe { body::read(request) };
        if let Err(reason) = &body {
            let text = format_args!("the body is not inspected: {reason}");
            // SAFETY: the log of a live request.
            unsafe { write(log_of(request), NGX_LOG_ERR, true, text) };
        }
        inspection.phase_2(request, &body)
    };
    // SAFETY: the request is live. The body and the reference to the request are no longer used.
    decision
        .as_ref()
        .map(|decision| unsafe { refuse(r, decision) })
        .transpose()
}

impl Inspection {
    /// Runs phase 2 and logs the events. An internal read failure reaches the rules as
    /// incomplete input, but can never refuse the request.
    fn phase_2(
        &mut self,
        request: &ngx_http_request_t,
        body: &Result<Body<'_>, &'static str>,
    ) -> Option<Decision> {
        let (bytes, cut): (&[u8], bool) = match body {
            Ok(body) => (&body.bytes, body.cut),
            Err(_) => (&[], false),
        };
        if cut || body.is_err() {
            self.transaction.body_cut();
        }
        // A body of no bytes that nginx has read still has a buffer, which marks its end. One
        // that nginx has thrown away has none.
        // SAFETY: the request is live.
        let read = !unsafe { waf_body(request) }.is_null();
        let can_refuse = body.is_ok() && (read || !has_body(request));
        let decision = self
            .transaction
            .request_body(bytes)
            .filter(|_| can_refuse)
            .cloned();
        self.log(request, can_refuse && !cut);
        decision
    }

    /// Logs the events that are not in the log yet. `whole` is whether the engine has the
    /// body as the client sent it.
    fn log(&mut self, request: &ngx_http_request_t, whole: bool) {
        let rules = self.engine.program().rules();
        let uri = RequestLine::new(request.request_line.as_bytes()).target;
        let events = self.transaction.events();
        for event in &events[self.logged..] {
            // Such a rule has "nolog"; the engine reports it because of "multiMatch".
            let quiet = matches!(event, Event::Rule(message) if !message.log);
            if quiet || !whole && is_body_error(event, rules) {
                continue;
            }
            let line = Line { event, rules, uri };
            let keep = matches!(event, Event::Flag { .. });
            // SAFETY: the log of a live request.
            unsafe {
                write(log_of(request), NGX_LOG_WARN, keep, format_args!("{line}"));
            }
        }
        self.logged = events.len();
    }
}

/// The mark of a refused request. Its address is what counts: nothing else in nginx can have
/// it.
fn refused() -> *const c_void {
    static MARK: u8 = 0;
    ptr::addr_of!(MARK).cast()
}

/// Whether the request has one of these marks. An internal redirect clears the context that a
/// module has in the request, so a mark is an entry without a handler in the cleanup list of
/// its pool, which stays. The mark of rules is their address: they live as long as the
/// configuration, and that as long as its requests.
///
/// # Safety
///
/// `pool` is live.
unsafe fn marked(pool: *const ngx_pool_t, marks: &[*const c_void]) -> bool {
    // SAFETY: the pool is live, says the caller, and so is every entry of its list.
    let entries =
        unsafe { iter::successors((*pool).cleanup.as_ref(), |entry| entry.next.as_ref()) };
    entries
        .map(|entry| entry.data.cast_const())
        .any(|data| marks.contains(&data))
}

/// Gives the request a mark.
///
/// # Safety
///
/// `pool` is live.
unsafe fn mark(pool: *mut ngx_pool_t, mark: *const c_void, fail: bool) -> Result<(), &'static str> {
    let cleanup = if fail {
        None
    } else {
        // SAFETY: the pool is live. nginx returns null or a new entry of its list.
        unsafe { ngx_pool_cleanup_add(pool, 0).as_mut() }
    };
    cleanup.ok_or("no memory")?.data = mark.cast_mut();
    Ok(())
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
