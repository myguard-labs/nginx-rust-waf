// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The limit of `rate` in a worker of nginx. Every line that a request can cause asks here
//! first. Lines about the configuration do not.

use std::cell::Cell;

use nginx_sys::{NGX_LOG_ERR, ngx_cycle_t, ngx_log_t, ngx_uint_t};
use ngx::ngx_log_error;

use crate::contained;
use crate::rate::{MAX_LINES_PER_SECOND, Rate};
use crate::request::waf_seconds;

thread_local! {
    // Only the thread of the event loop logs about requests, and a worker has one.
    static RATE: Cell<Rate> = const { Cell::new(Rate::NEW) };
}

/// Whether to write a line of this level to this log. Writes the count of the dropped lines
/// first, when it is time for that. `keep`: see [`Rate::line`].
///
/// # Safety
///
/// `log` is live.
pub unsafe fn admit(log: *mut ngx_log_t, level: ngx_uint_t, keep: bool) -> bool {
    // SAFETY: the log is live, says the caller. nginx would not write such a line, so it
    // does not count.
    if level > unsafe { (*log).log_level } {
        return false;
    }
    let mut rate = RATE.get();
    // SAFETY: nginx has its time before it starts a worker.
    let turn = rate.line(unsafe { waf_seconds() }, keep);
    RATE.set(rate);
    if turn.dropped > 0 {
        // SAFETY: the log is live.
        unsafe { report(log, turn.dropped) };
    }
    turn.write
}

/// Reports what is left when a worker ends.
///
/// # Safety
///
/// For nginx, which passes its live cycle.
pub unsafe extern "C" fn exit_process(cycle: *mut ngx_cycle_t) {
    contained(|| {
        let mut rate = RATE.get();
        let dropped = rate.take();
        RATE.set(rate);
        if dropped > 0 {
            // SAFETY: the cycle and its log are live.
            unsafe { report((*cycle).log, dropped) };
        }
    });
}

/// At level `error`, or at the level of the log when that takes only more severe lines: the
/// main log can be such a one, and the count must not get lost.
///
/// # Safety
///
/// `log` is live.
#[inline(never)]
unsafe fn report(log: *mut ngx_log_t, dropped: u64) {
    // SAFETY: the log is live, says the caller.
    let level = NGX_LOG_ERR.min(unsafe { (*log).log_level });
    ngx_log_error!(
        level,
        log,
        "waf: {dropped} log lines over the limit of {MAX_LINES_PER_SECOND} per second were dropped"
    );
}
