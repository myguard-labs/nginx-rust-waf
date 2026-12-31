// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The values of a request that rules look at in phases 1 and 2: the request line and its
//! parts, headers, cookies and arguments. [`Request::new`] copies the head of a request
//! once; [`Request::view`] gives the values of a variable. The variables that rules change
//! (TX, `MATCHED_VAR`, `REQBODY_PROCESSOR`) and those about the body itself are not here.
//!
//! Of several `Content-Type` headers the last known one selects the body type, and the
//! last one gives the multipart boundary, as in 3.0.19. A second header sets
//! [`Flag::DuplicateContentType`].
//!
//! Values keep the order in which they came. Names that repeat or differ only in case all
//! stay. What is left out because of [`Limits`] sets a [`Flag`].
//!
//! Behaviour follows libmodsecurity 3.0.19. In these cases it leaves something out that a
//! server can use, and so does this module:
//!
//! - `REQUEST_URI`, `QUERY_STRING` and the arguments end at a raw `#`. nginx ends `$uri`
//!   and `$args` there too, but `$request_uri` has the rest, and `proxy_pass` without a
//!   URI sends it on. `REQUEST_LINE` and `REQUEST_URI_RAW` have all of it, which is where
//!   CRS rule 920610 looks, and [`Flag::Fragment`] is set.
//! - `REQUEST_BASENAME` is empty for a path that ends in `/`, and for one without a slash.
//! - A bad `%` escape in the name of an argument does not set [`Flag::UrlEncoded`].
//!
//! Differences: [`Limits`] bound cookies, headers and copied bytes, and what is left out
//! sets a [`Flag`]; 3.0.19 has no such limits, and says nothing about arguments over its
//! limit. It takes the method and the target as C strings, which a NUL ends; here they
//! are kept whole.

use std::io::Write;
use std::ops::Range;
use std::slice;

use memchr::memchr2_iter;

use crate::body::{self, Bytes, File, Processor, Sink, form};
use crate::seclang::{Id, Key, Var};

mod names;
mod uri;

pub use names::Names;

/// What is known of a request before its headers. No part has a limit of its own on its
/// length or its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Head<'a> {
    pub method: &'a [u8],
    /// The request target as it was received.
    pub target: &'a [u8],
    /// For example `HTTP/1.1`.
    pub protocol: &'a [u8],
    /// The address of the client as text.
    pub remote_addr: &'a [u8],
    pub unique_id: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Arguments of the query and the body together: `SecArgumentsLimit`.
    pub arguments: usize,
    pub cookies: usize,
    pub headers: usize,
    /// Bytes that are copied: the head, and every name and value that had to be decoded.
    /// A URI is only decoded when there is room for it as it came. More than 2 GiB counts
    /// as 2 GiB.
    pub bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            arguments: 1000,
            cookies: 1000,
            headers: 1000,
            bytes: 4 << 20,
        }
    }
}

/// Something about the request that a rule must be able to see.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Flag {
    /// Arguments over [`Limits::arguments`] were left out.
    ArgumentsLimit,
    /// Cookies over [`Limits::cookies`] were left out.
    CookiesLimit,
    /// Headers over [`Limits::headers`] were left out.
    HeadersLimit,
    /// Something was left out because of [`Limits::bytes`].
    BytesLimit,
    /// `URLENCODED_ERROR`: an argument of the query has a `%` without two hex digits in
    /// its value.
    UrlEncoded,
    /// The target has a `#`: what comes after it is only in `REQUEST_LINE` and
    /// `REQUEST_URI_RAW`.
    Fragment,
    /// There is more than one `Content-Type` header. [`Request::content_type`] tells which
    /// one counts.
    DuplicateContentType,
}

impl Flag {
    pub const ALL: [Self; 7] = [
        Self::ArgumentsLimit,
        Self::CookiesLimit,
        Self::HeadersLimit,
        Self::BytesLimit,
        Self::UrlEncoded,
        Self::Fragment,
        Self::DuplicateContentType,
    ];

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A place in the copied text or, with `IN_BODY` set in `start`, in the body.
#[derive(Clone, Copy, Debug, Default)]
struct Span {
    start: u32,
    len: u32,
}

const IN_BODY: u32 = 1 << 31;
/// The largest offset. Everything above has no `Span`, so an offset cannot wrap.
const MAX_OFFSET: usize = IN_BODY as usize - 1;

impl Span {
    fn new(range: Range<usize>) -> Option<Self> {
        if range.end > MAX_OFFSET {
            return None;
        }
        Some(Self {
            start: u32::try_from(range.start).ok()?,
            len: u32::try_from(range.len()).ok()?,
        })
    }

    fn in_body(range: Range<usize>) -> Option<Self> {
        let span = Self::new(range)?;
        Some(Self {
            start: span.start | IN_BODY,
            ..span
        })
    }

    /// A part of this span.
    fn part(self, range: Range<usize>) -> Self {
        debug_assert!(range.end <= self.len as usize);
        Self {
            start: self.start + range.start as u32,
            len: range.len() as u32,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    key: Option<Id<Key>>,
    name: Span,
    value: Span,
}

/// The entries of the variables with one value. The collections come after them.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Slot {
    Line,
    Method,
    Protocol,
    Uri,
    UriRaw,
    Filename,
    Basename,
    Query,
    RemoteAddr,
    UniqueId,
    /// `ARGS_COMBINED_SIZE` without a body, and with one. Two entries, so that a value
    /// never changes under its [`ValueId`].
    QuerySize,
    ArgsSize,
}
const SLOTS: usize = Slot::ArgsSize as usize + 1;
/// No limit on a number of items is above this, so that a `ValueId` cannot wrap.
const MAX_ITEMS: usize = 1 << 28;

/// The request head, ready for rules. It owns all it needs, except the body.
#[derive(Debug)]
pub struct Request {
    text: Text,
    /// `SLOTS` single values, then headers, cookies, arguments of the query and arguments
    /// of the body.
    entries: Vec<Entry>,
    headers_end: usize,
    cookies_end: usize,
    query_end: usize,
    /// Bytes in the names and values of all arguments.
    arguments_size: u64,
    arguments_limit: usize,
    content_type: Span,
    processor: Option<Processor>,
    flags: u8,
}

/// Bytes that only grow in number.
#[derive(Debug)]
struct Text {
    bytes: Vec<u8>,
    limit: usize,
}

impl Text {
    fn has_room(&self, more: usize) -> bool {
        // `bytes` is never longer than `limit`.
        more <= self.limit - self.bytes.len()
    }

    /// Adds the parts as one piece, or nothing.
    fn push(&mut self, parts: &[&[u8]]) -> Option<Span> {
        let more = parts
            .iter()
            .try_fold(0, |n: usize, p| n.checked_add(p.len()))?;
        if !self.has_room(more) {
            return None;
        }
        let start = self.bytes.len();
        self.bytes.reserve(more);
        for part in parts {
            self.bytes.extend_from_slice(part);
        }
        Span::new(start..start + more)
    }
}

impl Request {
    /// Reads a request head. `headers` are in the order in which they came.
    pub fn new<'a>(
        head: &Head<'_>,
        headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
        names: &Names,
        limits: &Limits,
    ) -> Self {
        let mut entries = Vec::with_capacity(SLOTS + 32);
        entries.resize(SLOTS, Entry::default());
        let mut request = Self {
            text: Text {
                bytes: Vec::with_capacity(2048.min(limits.bytes)),
                limit: limits.bytes.min(MAX_OFFSET),
            },
            entries,
            headers_end: SLOTS,
            cookies_end: SLOTS,
            query_end: SLOTS,
            arguments_size: 0,
            arguments_limit: limits.arguments.min(MAX_ITEMS),
            content_type: Span::default(),
            processor: None,
            flags: 0,
        };
        let query = request.line(head);
        request.single(Slot::RemoteAddr, head.remote_addr);
        request.single(Slot::UniqueId, head.unique_id);
        request.headers(headers, names, limits.headers.min(MAX_ITEMS));
        request.cookies(names, limits.cookies.min(MAX_ITEMS));
        request.query_end = request.cookies_end;
        if let Some(at) = query {
            request.query(head.target, at, names);
        }
        request
    }

    fn set(&mut self, flag: Flag) {
        self.flags |= flag.bit();
    }

    fn put(&mut self, slot: Slot, value: Span) {
        self.entries[slot as usize].value = value;
    }

    fn single(&mut self, slot: Slot, value: &[u8]) {
        match self.text.push(&[value]) {
            Some(span) => self.put(slot, span),
            None => self.set(Flag::BytesLimit),
        }
    }

    /// The request line and its parts. Returns where the target is in the text and where
    /// the query is in the target.
    fn line(&mut self, head: &Head<'_>) -> Option<(Span, Range<usize>)> {
        let target = head.target;
        let parts = uri::split(target, head.method);
        if parts.origin.end < target.len() {
            self.set(Flag::Fragment);
        }
        let line = [head.method, b" ", target, b" ", head.protocol];
        let Some(line) = self.text.push(&line) else {
            self.set(Flag::BytesLimit);
            return None;
        };
        let at = head.method.len() + 1;
        let raw = line.part(at..at + target.len());
        self.put(Slot::Line, line);
        self.put(Slot::Method, line.part(0..head.method.len()));
        self.put(Slot::UriRaw, raw);
        let length = line.len as usize;
        self.put(
            Slot::Protocol,
            line.part(length - head.protocol.len()..length),
        );
        let query = parts.origin.end.min(parts.path_end + 1)..parts.origin.end;
        self.put(Slot::Query, raw.part(query.clone()));

        let origin = &target[parts.origin.clone()];
        let path = &target[parts.origin.start..parts.path_end];
        let (uri, path_length) = if parts.implied.is_none() && !origin.contains(&b'%') {
            (raw.part(parts.origin.clone()), path.len())
        } else {
            // Decoding makes nothing longer.
            let implied = parts.implied.unwrap_or_default();
            if !self.text.has_room(implied.len() + origin.len()) {
                self.set(Flag::BytesLimit);
                return Some((raw, query));
            }
            let out = &mut self.text.bytes;
            let start = out.len();
            out.extend_from_slice(implied);
            // A `?` is not a hex digit, so no escape goes from the path into the query.
            uri::decode(path, out);
            let path_length = out.len() - start;
            uri::decode(&target[parts.path_end..parts.origin.end], out);
            (Span::new(start..out.len())?, path_length)
        };
        let filename = uri.part(0..path_length);
        let basename = uri::basename(slice(&self.text.bytes, filename));
        self.put(Slot::Uri, uri);
        self.put(Slot::Filename, filename);
        if basename.start > 0 {
            self.put(Slot::Basename, filename.part(basename));
        }
        Some((raw, query))
    }

    fn headers<'a>(
        &mut self,
        headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
        names: &Names,
        limit: usize,
    ) {
        // The last Content-Type, and where it is in the text when it was kept.
        let mut content_type = None;
        for (at, (name, value)) in headers.into_iter().enumerate() {
            // Blanks around the value are not a part of it (RFC 9110, section 5.5).
            let blank = |b: &u8| matches!(b, b' ' | b'\t');
            let start = value.iter().take_while(|b| blank(b)).count();
            let value = &value[start..];
            let end = value.iter().rposition(|b| !blank(b)).map_or(0, |at| at + 1);
            let value = &value[..end];
            // Also when the header is left out, so that the body is still read.
            let is_type = name.eq_ignore_ascii_case(b"content-type");
            if is_type {
                if content_type.is_some() {
                    self.set(Flag::DuplicateContentType);
                }
                content_type = Some((value, None));
                self.processor = Processor::from_content_type(value).or(self.processor);
            }
            if at >= limit {
                self.set(Flag::HeadersLimit);
                continue;
            }
            let Some(both) = self.text.push(&[name, value]) else {
                self.set(Flag::BytesLimit);
                continue;
            };
            let kept = both.part(name.len()..name.len() + value.len());
            if is_type {
                content_type = Some((value, Some(kept)));
            }
            self.entries.push(Entry {
                key: names.get(name),
                name: both.part(0..name.len()),
                value: kept,
            });
        }
        match content_type {
            Some((_, Some(kept))) => self.content_type = kept,
            // Left out as a header, but it still decides how the body is read.
            Some((value, None)) => match self.text.push(&[value]) {
                Some(kept) => self.content_type = kept,
                None => self.set(Flag::BytesLimit),
            },
            None => {}
        }
        self.headers_end = self.entries.len();
        self.cookies_end = self.headers_end;
    }

    /// The cookies are parts of the header values that are in the text already.
    fn cookies(&mut self, names: &Names, limit: usize) {
        let text = &self.text.bytes;
        let is_space = |b: &u8| matches!(b, b' ' | b'\t'..=b'\r');
        for header in SLOTS..self.headers_end {
            let Entry { name, value, .. } = self.entries[header];
            if !slice(text, name).eq_ignore_ascii_case(b"cookie") {
                continue;
            }
            let bytes = slice(text, value);
            let bytes = bytes.strip_suffix(b";").unwrap_or(bytes);
            let end = bytes.iter().rposition(|b| !is_space(b));
            let bytes = &bytes[..end.map_or(0, |at| at + 1)];
            let mut start = 0;
            let mut equals = None;
            for at in memchr2_iter(b';', b'=', bytes).chain([bytes.len()]) {
                if bytes.get(at) == Some(&b'=') {
                    equals = equals.or(Some(at));
                    continue;
                }
                let name_end = equals.unwrap_or(at);
                start += bytes[start..name_end]
                    .iter()
                    .take_while(|b| is_space(b))
                    .count();
                // Nothing but blanks is no cookie, `=` is one.
                if start < name_end || equals.is_some() {
                    if self.entries.len() - self.headers_end >= limit {
                        self.flags |= Flag::CookiesLimit.bit();
                        self.cookies_end = self.entries.len();
                        return;
                    }
                    self.entries.push(Entry {
                        key: names.get(&bytes[start..name_end]),
                        name: value.part(start..name_end),
                        value: value.part(at.min(name_end + 1)..at),
                    });
                }
                start = at + 1;
                equals = None;
            }
        }
        self.cookies_end = self.entries.len();
    }

    fn query(&mut self, target: &[u8], (raw, at): (Span, Range<usize>), names: &Names) {
        let query = &target[at.clone()];
        let limit = self.arguments_limit;
        let mut arguments = Query(Arguments {
            source: query,
            place: Place::Text(raw.part(at)),
            names,
            size: Slot::QuerySize,
            request: self,
        });
        // The error is about arguments over the limit; there is a flag for that.
        let _ = form::parse(query, limit, &mut arguments);
        drop(arguments);
        self.query_end = self.entries.len();
    }

    /// Takes the arguments that a parser finds in `body`. `ARGS_COMBINED_SIZE` is up to date
    /// when the returned value is dropped.
    ///
    /// For the one body of the request, before its values are read: a second call that adds
    /// arguments changes `ARGS_COMBINED_SIZE` under the same [`ValueId`].
    pub fn body_arguments<'r, 'b>(
        &'r mut self,
        body: &'b [u8],
        names: &'r Names,
    ) -> Arguments<'r, 'b> {
        Arguments {
            source: body,
            place: Place::Body,
            names,
            size: Slot::ArgsSize,
            request: self,
        }
    }

    /// How many more arguments fit: the limit for a body parser.
    #[must_use]
    pub fn arguments_left(&self) -> usize {
        let used = self.entries.len() - self.cookies_end;
        self.arguments_limit.saturating_sub(used)
    }

    /// The body type that the Content-Type header selects, also when that header was left
    /// out because of a limit.
    #[must_use]
    pub fn processor(&self) -> Option<Processor> {
        self.processor
    }

    /// The value of the last `Content-Type` header, empty without one. As in 3.0.19 it
    /// gives the multipart boundary, also when an earlier header selected the body type.
    #[must_use]
    pub fn content_type(&self) -> &[u8] {
        slice(&self.text.bytes, self.content_type)
    }

    #[must_use]
    pub fn has(&self, flag: Flag) -> bool {
        self.flags & flag.bit() != 0
    }

    /// The values, for reading. `body` is the slice that [`Request::body_arguments`] got,
    /// or an empty one when it was not called.
    #[must_use]
    pub fn view<'a>(&'a self, body: &'a [u8]) -> View<'a> {
        View {
            request: self,
            body,
        }
    }
}

fn slice(bytes: &[u8], span: Span) -> &[u8] {
    let start = span.start as usize;
    &bytes[start..start + span.len as usize]
}

/// Where the bytes that a parser borrows are.
#[derive(Clone, Copy)]
enum Place {
    /// `source` was copied to this place in the text.
    Text(Span),
    Body,
}

/// Adds the arguments of a body to a [`Request`].
pub struct Arguments<'r, 'b> {
    request: &'r mut Request,
    names: &'r Names,
    source: &'b [u8],
    place: Place,
    size: Slot,
}

impl<'b> Arguments<'_, 'b> {
    /// Adds one argument, or sets a flag when a limit is reached.
    pub fn add(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        if self.request.arguments_left() == 0 {
            self.request.set(Flag::ArgumentsLimit);
            return;
        }
        let copied = self.request.text.bytes.len();
        let (Some(name_span), Some(value_span)) = (self.span(name), self.span(value)) else {
            // A name without its value takes no room.
            self.request.text.bytes.truncate(copied);
            self.request.set(Flag::BytesLimit);
            return;
        };
        self.request.arguments_size += name.len() as u64 + value.len() as u64;
        self.request.entries.push(Entry {
            key: self.names.get(&name),
            name: name_span,
            value: value_span,
        });
    }

    /// What is in the source gets a place there, the rest is copied.
    fn span(&mut self, bytes: Bytes<'b, '_>) -> Option<Span> {
        let range = bytes.range_in(self.source);
        let span = range.and_then(|range| match self.place {
            Place::Text(source) => Some(source.part(range)),
            Place::Body => Span::in_body(range),
        });
        span.or_else(|| self.request.text.push(&[&bytes]))
    }
}

impl Drop for Arguments<'_, '_> {
    fn drop(&mut self) {
        let request = &mut *self.request;
        // For the query, `query_end` is still where its arguments start.
        if request.entries.len() > request.query_end {
            // 3.0.19 counts in a `double` and writes it like this.
            let mut size = [0; 27];
            let mut rest = &mut size[..];
            // 27 bytes hold every `u64` and the fraction.
            let _ = write!(rest, "{}.000000", request.arguments_size);
            let length = 27 - rest.len();
            request.single(self.size, &size[..length]);
        }
    }
}

/// Takes what the form parser finds in the query: only arguments and two flags.
struct Query<'r, 'b>(Arguments<'r, 'b>);

impl<'b> Sink<'b> for Query<'_, 'b> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        self.0.add(name, value);
    }

    fn file(&mut self, _: File<'b, '_>) {}

    fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}

    fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}

    fn flag(&mut self, flag: body::Flag) {
        match flag {
            body::Flag::UrlEncoded => self.0.request.set(Flag::UrlEncoded),
            body::Flag::ArgumentsLimit => self.0.request.set(Flag::ArgumentsLimit),
            _ => {}
        }
    }
}

/// Names one value for the life of a [`Request`]. The bytes under it never change, and the
/// name and the value of an argument have different ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueId(u32);

impl ValueId {
    /// Ids are small: they start at 0 and there are two for every entry.
    #[must_use]
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value<'a> {
    pub id: ValueId,
    /// The number of `name` in the rules, when they select by it.
    pub key: Option<Id<Key>>,
    /// Empty for a variable that is not a collection.
    pub name: &'a [u8],
    pub value: &'a [u8],
}

/// A [`Request`] with its body.
#[derive(Clone, Copy, Debug)]
pub struct View<'a> {
    request: &'a Request,
    body: &'a [u8],
}

impl<'a> View<'a> {
    /// All values of a variable. A variable that is not a collection has one, which can be
    /// empty. `None` for a variable that is not kept here.
    #[must_use]
    pub fn values(self, var: Var) -> Option<Values<'a>> {
        let request = self.request;
        let (headers, cookies) = (request.headers_end, request.cookies_end);
        let (query, end) = (request.query_end, request.entries.len());
        let (range, names) = match var {
            Var::Args => (cookies..end, false),
            Var::ArgsNames => (cookies..end, true),
            Var::ArgsGet => (cookies..query, false),
            Var::ArgsGetNames => (cookies..query, true),
            Var::ArgsPost => (query..end, false),
            Var::ArgsPostNames => (query..end, true),
            Var::RequestCookies => (headers..cookies, false),
            Var::RequestCookiesNames => (headers..cookies, true),
            Var::RequestHeaders => (SLOTS..headers, false),
            Var::RequestHeadersNames => (SLOTS..headers, true),
            _ => {
                let slot = match var {
                    Var::ArgsCombinedSize if end > query => Slot::ArgsSize,
                    Var::ArgsCombinedSize => Slot::QuerySize,
                    Var::QueryString => Slot::Query,
                    Var::RemoteAddr => Slot::RemoteAddr,
                    Var::RequestBasename => Slot::Basename,
                    Var::RequestFilename => Slot::Filename,
                    Var::RequestLine => Slot::Line,
                    Var::RequestMethod => Slot::Method,
                    Var::RequestProtocol => Slot::Protocol,
                    Var::RequestUri => Slot::Uri,
                    Var::RequestUriRaw => Slot::UriRaw,
                    Var::UniqueId => Slot::UniqueId,
                    _ => return None,
                } as usize;
                (slot..slot + 1, false)
            }
        };
        Some(Values {
            view: self,
            next: range.start,
            entries: request.entries[range].iter(),
            names,
            key: None,
        })
    }

    fn bytes(self, span: Span) -> &'a [u8] {
        let source = if span.start & IN_BODY == 0 {
            &self.request.text.bytes
        } else {
            self.body
        };
        let start = (span.start & !IN_BODY) as usize;
        let bytes = source.get(start..start + span.len as usize);
        debug_assert!(bytes.is_some(), "not the body of this request");
        bytes.unwrap_or_default()
    }
}

/// The values of one variable, in the order in which they came.
#[derive(Clone, Debug)]
pub struct Values<'a> {
    view: View<'a>,
    entries: slice::Iter<'a, Entry>,
    /// The index of the next entry.
    next: usize,
    /// Give the name as the value.
    names: bool,
    key: Option<Id<Key>>,
}

impl Values<'_> {
    /// Only the values with this name.
    #[must_use]
    pub fn with_key(self, key: Id<Key>) -> Self {
        Self {
            key: Some(key),
            ..self
        }
    }
}

impl<'a> Iterator for Values<'a> {
    type Item = Value<'a>;

    fn next(&mut self) -> Option<Value<'a>> {
        loop {
            let entry = self.entries.next()?;
            let index = self.next;
            self.next += 1;
            if self.key.is_some() && self.key != entry.key {
                continue;
            }
            let name = self.view.bytes(entry.name);
            return Some(Value {
                id: ValueId((index as u32) << 1 | u32::from(self.names)),
                key: entry.key,
                name,
                value: if self.names {
                    name
                } else {
                    self.view.bytes(entry.value)
                },
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Span;

    /// An offset that reaches the body bit has no span, so no offset is taken for one in
    /// the body.
    #[test]
    fn a_span_ends_below_the_body_bit() {
        const END: usize = 1 << 31;
        let last = Span::new(END - 2..END - 1).expect("the last byte");
        assert_eq!((last.start, last.len), (u32::try_from(END - 2).unwrap(), 1));
        let body = Span::in_body(END - 2..END - 1).expect("the last byte");
        assert_eq!(body.start, u32::MAX - 1);
        assert!(Span::new(END - 1..END).is_none());
        assert!(Span::in_body(END - 1..END).is_none());
        assert!(Span::new(0..usize::MAX).is_none());
    }
}
