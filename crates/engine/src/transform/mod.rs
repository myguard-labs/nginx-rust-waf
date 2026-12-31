// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The transformations (`t:`) that the Core Rule Set uses. Bytes go in and bytes come
//! out, never text, and the result equals that of libmodsecurity 3.0.19.
//!
//! "Changed" always means that the bytes differ, also where libmodsecurity reports a
//! change for equal bytes (`t:length` on "1").
//!
//! Known limits, as conditions:
//! - `t:urlDecodeUni` without a [`UnicodeMap`] (`SecUnicodeMapFile`), and for a code that
//!   the map does not have, gives the low byte of `%uHHHH`, and plain ASCII for the
//!   full-width characters U+FF01 to U+FF5E, as libmodsecurity does.
//! - Letters and white space are those of the C locale.
//! - A number in an HTML entity saturates at 64 bits on every platform.

mod base64;
mod decode;
mod encode;
mod html;
mod path;
mod scan;
mod strip;
mod unicode;

use std::borrow::Cow;

pub use unicode::{MAX_FILE, UnicodeMap};

/// One transformation, found by its SecLang name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transformation {
    /// Changes nothing. In a rule it also drops the transformations before it; that is up
    /// to whoever builds the chain.
    None,
    Base64Decode,
    CmdLine,
    CompressWhitespace,
    CssDecode,
    EscapeSeqDecode,
    HexEncode,
    HtmlEntityDecode,
    JsDecode,
    Length,
    Lowercase,
    NormalizePath,
    NormalizePathWin,
    RemoveCommentsChar,
    RemoveNulls,
    RemoveWhitespace,
    ReplaceComments,
    Sha1,
    UrlDecodeUni,
    Utf8ToUnicode,
}

impl Transformation {
    pub const ALL: [Self; 20] = [
        Self::None,
        Self::Base64Decode,
        Self::CmdLine,
        Self::CompressWhitespace,
        Self::CssDecode,
        Self::EscapeSeqDecode,
        Self::HexEncode,
        Self::HtmlEntityDecode,
        Self::JsDecode,
        Self::Length,
        Self::Lowercase,
        Self::NormalizePath,
        Self::NormalizePathWin,
        Self::RemoveCommentsChar,
        Self::RemoveNulls,
        Self::RemoveWhitespace,
        Self::ReplaceComments,
        Self::Sha1,
        Self::UrlDecodeUni,
        Self::Utf8ToUnicode,
    ];

    /// Looks up the name behind `t:`, in any mix of upper and lower case. `None` for a name
    /// this engine does not have.
    pub fn from_name(name: impl AsRef<[u8]>) -> Option<Self> {
        let name = name.as_ref();
        if name.eq_ignore_ascii_case(b"normalisePath") {
            return Some(Self::NormalizePath);
        }
        if name.eq_ignore_ascii_case(b"normalisePathWin") {
            return Some(Self::NormalizePathWin);
        }
        Self::ALL
            .into_iter()
            .find(|t| t.name().as_bytes().eq_ignore_ascii_case(name))
    }

    /// The name as the Core Rule Set writes it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Base64Decode => "base64Decode",
            Self::CmdLine => "cmdLine",
            Self::CompressWhitespace => "compressWhitespace",
            Self::CssDecode => "cssDecode",
            Self::EscapeSeqDecode => "escapeSeqDecode",
            Self::HexEncode => "hexEncode",
            Self::HtmlEntityDecode => "htmlEntityDecode",
            Self::JsDecode => "jsDecode",
            Self::Length => "length",
            Self::Lowercase => "lowercase",
            Self::NormalizePath => "normalizePath",
            Self::NormalizePathWin => "normalizePathWin",
            Self::RemoveCommentsChar => "removeCommentsChar",
            Self::RemoveNulls => "removeNulls",
            Self::RemoveWhitespace => "removeWhitespace",
            Self::ReplaceComments => "replaceComments",
            Self::Sha1 => "sha1",
            Self::UrlDecodeUni => "urlDecodeUni",
            Self::Utf8ToUnicode => "utf8toUnicode",
        }
    }

    /// Transforms `input`. Borrowed exactly when the bytes stay the same.
    pub fn apply(self, input: &[u8]) -> Cow<'_, [u8]> {
        let mut out = Vec::new();
        if self.apply_into(input, &mut out) {
            Cow::Owned(out)
        } else {
            Cow::Borrowed(input)
        }
    }

    /// Transforms `input` into `out`, replacing what was there but keeping its memory.
    /// Returns whether the bytes changed. If not, `out` holds nothing useful and `input`
    /// is the result.
    ///
    /// The result is at most three times as long as the input, or 20 bytes.
    pub fn apply_into(self, input: &[u8], out: &mut Vec<u8>) -> bool {
        self.apply_mapped(input, out, None)
    }

    /// [`Transformation::apply_into`] with the map of `SecUnicodeMapFile`, which only
    /// `urlDecodeUni` reads. So a result is only good for the same map.
    pub fn apply_mapped(self, input: &[u8], out: &mut Vec<u8>, map: Option<&UnicodeMap>) -> bool {
        match self {
            Self::None => false,
            Self::Base64Decode => base64::decode(input, out),
            Self::CmdLine => strip::cmd_line(input, out),
            Self::CompressWhitespace => strip::compress_whitespace(input, out),
            Self::CssDecode => decode::css(input, out),
            Self::EscapeSeqDecode => decode::escape_seq(input, out),
            Self::HexEncode => encode::hex(input, out),
            Self::HtmlEntityDecode => html::decode(input, out),
            Self::JsDecode => decode::js(input, out),
            Self::Length => encode::length(input, out),
            Self::Lowercase => strip::lowercase(input, out),
            Self::NormalizePath => path::normalize(input, out),
            Self::NormalizePathWin => path::normalize_win(input, out),
            Self::RemoveCommentsChar => strip::remove_comments_char(input, out),
            Self::RemoveNulls => strip::remove_nulls(input, out),
            Self::RemoveWhitespace => strip::remove_whitespace(input, out),
            Self::ReplaceComments => strip::replace_comments(input, out),
            Self::Sha1 => encode::sha1(input, out),
            Self::UrlDecodeUni => decode::url_uni(input, out, map),
            Self::Utf8ToUnicode => encode::utf8_to_unicode(input, out),
        }
    }
}

/// Two buffers that a chain of transformations takes turns in, so that its length does not
/// decide the number of allocations. They keep the size of the largest value seen: drop
/// this when the work is done, do not keep it for the life of a worker.
#[derive(Debug, Default)]
pub struct Buffers {
    current: Vec<u8>,
    next: Vec<u8>,
}

impl Buffers {
    /// Runs `value` through the whole chain. `None` when no step changed anything, so that
    /// `value` itself is the result.
    ///
    /// To keep the result of every step, call [`Transformation::apply_into`] per step.
    pub fn run(&mut self, chain: &[Transformation], value: &[u8]) -> Option<&[u8]> {
        let mut changed = false;
        for step in chain {
            let input = if changed { &self.current } else { value };
            if step.apply_into(input, &mut self.next) {
                std::mem::swap(&mut self.current, &mut self.next);
                changed = true;
            }
        }
        changed.then_some(&self.current)
    }
}
