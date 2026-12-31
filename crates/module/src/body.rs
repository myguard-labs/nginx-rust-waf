// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The body of a request, as one piece, from where nginx has put it.

use std::borrow::Cow;
use std::{iter, slice};

use nginx_sys::{ngx_buf_t, ngx_chain_t, ngx_file_t, ngx_http_request_t, ngx_read_file, off_t};

use crate::fail::forced;
use crate::request::{waf_body, waf_in_file};

/// How many bytes of a body are read and inspected, `SecRequestBodyLimit` of the recommended
/// configuration of libmodsecurity. It also limits how long the worker is busy with a file.
const LIMIT: usize = 13_107_200;

#[derive(Default)]
pub struct Body<'a> {
    pub bytes: Cow<'a, [u8]>,
    /// There was more than the limit.
    pub cut: bool,
}

/// Up to [`LIMIT`] bytes of the body. They are copied only when they are in more than one
/// buffer or in a file. Empty when nginx has thrown the body away.
///
/// # Safety
///
/// The request is live, and nginx does not run while the result is used.
pub unsafe fn read(request: &ngx_http_request_t) -> Result<Body<'_>, &'static str> {
    // SAFETY: the request is live. A link is null or live, and so is its buffer.
    let first = unsafe { waf_body(request).as_ref() };
    let links = iter::successors(first, |link: &&ngx_chain_t| {
        // SAFETY: as above.
        unsafe { link.next.as_ref() }
    });
    let buffers = links
        .filter_map(|link| {
            // SAFETY: as above.
            unsafe { link.buf.as_ref() }
        })
        .map(|buffer| (buffer, length(buffer)))
        .filter(|&(_, length)| length > 0);

    let total = buffers
        .clone()
        .fold(0, |sum: u64, (_, n)| sum.saturating_add(n));
    let wanted = usize::try_from(total).unwrap_or(LIMIT).min(LIMIT);
    let cut = total > wanted as u64;
    let mut bytes = Vec::new();
    for (buffer, length) in buffers {
        let left = wanted - bytes.len();
        if left == 0 {
            break;
        }
        let length = usize::try_from(length).unwrap_or(left).min(left);
        // SAFETY: the buffer is live.
        let in_file = unsafe { waf_in_file(buffer) } != 0;
        if !in_file && length == wanted {
            // SAFETY: a buffer in memory has its bytes from `pos` to `last`, and `length` is
            // not more than that.
            let all = unsafe { slice::from_raw_parts(buffer.pos, length) };
            return Ok(Body {
                bytes: all.into(),
                cut,
            });
        }
        if bytes.capacity() == 0 {
            let room = !forced(request, b"fail-copy") && bytes.try_reserve_exact(wanted).is_ok();
            if !room {
                return Err("no memory for a copy of it");
            }
        }
        if in_file {
            // SAFETY: a buffer in a file has a live file.
            unsafe { append(&mut bytes, *buffer.file, buffer.file_pos, length) }?;
        } else {
            // SAFETY: as above.
            bytes.extend_from_slice(unsafe { slice::from_raw_parts(buffer.pos, length) });
        }
    }
    Ok(Body {
        bytes: bytes.into(),
        cut,
    })
}

fn length(buffer: &ngx_buf_t) -> u64 {
    // SAFETY: the reference is live.
    if unsafe { waf_in_file(buffer) } != 0 {
        u64::try_from(buffer.file_last - buffer.file_pos).unwrap_or(0)
    } else {
        // Both are null in a buffer that only marks the end.
        (buffer.last as u64).saturating_sub(buffer.pos as u64)
    }
}

/// Reads `length` bytes from `at` into the room that `bytes` has for them. `file` is a copy
/// with the same descriptor: nginx counts in it what it reads, and has other uses for that
/// number in its own.
///
/// # Safety
///
/// The file is open.
unsafe fn append(
    bytes: &mut Vec<u8>,
    mut file: ngx_file_t,
    mut at: off_t,
    length: usize,
) -> Result<(), &'static str> {
    let mut left = length;
    while left > 0 {
        let room = &mut bytes.spare_capacity_mut()[..left];
        // SAFETY: nginx writes at most `left` bytes, and there is room for them.
        let read = unsafe { ngx_read_file(&mut file, room.as_mut_ptr().cast(), left, at) };
        let read = match usize::try_from(read) {
            Ok(0) => return Err("its temporary file is too short"),
            Ok(read) => read,
            Err(_) => return Err("cannot read its temporary file"),
        };
        // SAFETY: nginx has written this many bytes there.
        unsafe { bytes.set_len(bytes.len() + read) };
        left -= read;
        at += read as off_t;
    }
    Ok(())
}
