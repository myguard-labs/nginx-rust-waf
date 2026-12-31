// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Request body parsers: the bytes of a body in, names, values and flags to a
//! [`Sink`] of the caller. Behaviour follows libmodsecurity 3.0.19; the cases where
//! it must not, as far as a vector shows them, are in
//! tests/vectors/body/known-differences. One is too large for a vector: more than
//! [`multipart::MAX_PARTS`] parts are an error here.
//!
//! A parser gets the whole body as one slice, so that what it reports can borrow
//! from it. [`gather`] makes that slice out of the pieces a body arrives in.
//! What a parser reported before an error stays valid.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

pub mod form;
pub mod json;
pub mod multipart;
pub mod xml;

/// The bytes of a name or value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bytes<'b, 't> {
    /// A part of the body: can be kept as long as the body, without a copy.
    Body(&'b [u8]),
    /// Built by the parser, for example decoded: only there during the call.
    Built(&'t [u8]),
}

impl Bytes<'_, '_> {
    /// Where a borrowed slice is in `body`, so that a caller can keep two numbers
    /// instead of the reference. `None` for built bytes and for a slice that is
    /// not all in `body`. An empty slice taken from `body` has its place too.
    pub fn range_in(&self, body: &[u8]) -> Option<Range<usize>> {
        let Bytes::Body(bytes) = self else {
            return None;
        };
        let start = bytes.as_ptr().addr().checked_sub(body.as_ptr().addr())?;
        let end = start.checked_add(bytes.len())?;
        (end <= body.len()).then_some(start..end)
    }
}

impl std::ops::Deref for Bytes<'_, '_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Bytes::Body(bytes) | Bytes::Built(bytes) => bytes,
        }
    }
}

/// Takes what a parser finds. Calls of `argument`, `file`, `filename` and
/// `part_header` are each in the order of the body; multipart reports arguments,
/// files and then flags after the file names and header lines.
pub trait Sink<'b> {
    /// One argument. Names can repeat and can be empty.
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>);

    /// One uploaded file of a multipart body: FILES, FILES_NAMES and FILES_SIZES.
    fn file(&mut self, file: File<'b, '_>);

    /// MULTIPART_FILENAME: a file name, also of a part that is a field or that has an
    /// error after it. `name` is the name of the part. When `filename` and
    /// `filename*` differ there are two calls.
    fn filename(&mut self, name: Bytes<'b, '_>, filename: Bytes<'b, '_>);

    /// MULTIPART_PART_HEADERS: a header line of the part with this name, folded lines
    /// joined. The name of an unfinished part is empty. Lines are left out once the
    /// copies of the name pass a limit; the body then ends in an error.
    fn part_header(&mut self, name: Bytes<'b, '_>, line: Bytes<'b, '_>);

    /// `XML:/*`: the text of an XML document, once, after the attributes. Also of the
    /// part before an error, unless that is in the first tag. A sink that does not take
    /// XML bodies can leave this out.
    fn xml_text(&mut self, _text: Bytes<'b, '_>) {}

    /// `XML://@*`: the value of one attribute.
    fn xml_attribute(&mut self, _value: Bytes<'b, '_>) {}

    /// Something a rule must be able to see. At most once per flag and body.
    fn flag(&mut self, flag: Flag);
}

/// A part of a multipart body with a file name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File<'b, 't> {
    /// The name of the form field.
    pub name: Bytes<'b, 't>,
    /// Never empty.
    pub filename: Bytes<'b, 't>,
    /// The name in `filename*` when it is another one. Backends disagree on which of
    /// the two counts, so FILES has both.
    pub filename_star: Option<Bytes<'b, 't>>,
    pub content: &'b [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Flag {
    /// URLENCODED_ERROR: a value has a `%` without two hex digits.
    UrlEncoded,
    /// INBOUND_DATA_ERROR: the body is larger than a limit.
    InboundData,
    /// Arguments over the limit were left out. 3.0.19 has no such flag.
    ArgumentsLimit,
    /// The rest was left out: names and values would be over [`Limits::built`].
    BuiltLimit,
    /// The rest was left out: it is nested deeper than [`Limits::depth`].
    DepthLimit,
    /// A key is twice in one JSON object. Backends use the first or the last; both are
    /// reported. Keys are compared after decoding, where a first half of a surrogate pair
    /// alone is a `?`, by a 64 bit hash: other keys with an equal hash also set this flag.
    /// Not set for an object that an error cuts off.
    JsonDuplicateKey,
    /// A JSON string has the escape for a NUL, where some backends end the text.
    JsonNul,
    /// A JSON string is not Unicode: half of a surrogate pair or invalid UTF-8. Backends
    /// keep, replace or refuse it.
    JsonInvalidText,
    /// The rest was left out: over [`Limits::xml_attributes`].
    XmlAttributesLimit,
    /// The DOCTYPE of an XML document has declarations. The document was not read.
    XmlInternalDtd,
    /// The DOCTYPE of an XML document names a DTD in another file. It is not loaded: a
    /// backend that loads it can see other text. An entity that is only known there is
    /// left out.
    XmlExternalDtd,
    /// An XML version other than 1.0. The document was not read.
    XmlVersion,
    /// An XML document in an encoding that is unknown or not compatible with ASCII. The
    /// document was not read.
    XmlEncoding,
    /// MULTIPART_STRICT_ERROR: the body is malformed, or has one of the MULTIPART_*
    /// flags except the two for an unmatched boundary. A missing last boundary,
    /// [`Limits::arguments`] and [`Limits::no_files`] do not set it.
    MultipartStrict,
    /// MULTIPART_DATA_BEFORE: text before the first boundary.
    DataBefore,
    /// MULTIPART_DATA_AFTER: text after the last boundary. It is not parsed.
    DataAfter,
    /// MULTIPART_DUPLICATE_PART_HEADER: a header or a parameter came twice.
    DuplicatePartHeader,
    /// MULTIPART_BOUNDARY_QUOTED
    BoundaryQuoted,
    /// MULTIPART_BOUNDARY_WHITESPACE: white space around its `=`.
    BoundaryWhitespace,
    /// MULTIPART_HEADER_FOLDING
    HeaderFolding,
    /// MULTIPART_INVALID_HEADER_FOLDING: folded with other white space than a space
    /// or a tab.
    InvalidHeaderFolding,
    /// MULTIPART_LF_LINE: a line that ends without CR.
    LfLine,
    /// MULTIPART_CRLF_LF_LINES: lines that end with and without CR.
    CrlfLfLines,
    /// MULTIPART_MISSING_SEMICOLON: none before the boundary parameter.
    MissingSemicolon,
    /// MULTIPART_INVALID_QUOTING: backends can read this value in different ways.
    InvalidQuoting,
    /// MULTIPART_INVALID_PART: backends can see other parts than this parser does.
    InvalidPart,
    /// MULTIPART_UNMATCHED_BOUNDARY is 1: a line starts with `--`, or has the boundary
    /// in it, and is not a boundary line.
    UnmatchedBoundary,
    /// MULTIPART_UNMATCHED_BOUNDARY is 2: the same, but a boundary line came after it.
    /// A line before the first boundary keeps the value 1.
    UnmatchedBoundaryInPart,
    /// TX:MSC_MULTIPART_FILENAME_MISMATCH: `filename` and `filename*` differ.
    FilenameMismatch,
}

/// Why a body was not read to its end: REQBODY_ERROR is 1. The text is
/// REQBODY_ERROR_MSG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The body is over [`Limits::no_files`]. A form, JSON or XML body is then not
    /// parsed. A multipart body is, and its parts are reported; this is also the error when the
    /// copies of part names pass 1 MiB and there is no such limit.
    NoFilesLimit,
    /// The body has more arguments than [`Limits::arguments`].
    ArgumentsLimit,
    /// The names and values built from the body are over [`Limits::built`].
    BuiltLimit,
    /// A JSON body is malformed or nested too deep. What is before that is reported.
    Json(&'static str),
    /// An XML body is malformed, refused or over a limit. What is before that is
    /// reported.
    Xml(&'static str),
    /// A multipart body, or its Content-Type, is malformed. No argument and no file
    /// is reported; the file names read before the error have been, and the header
    /// lines of the parts before the one with the error.
    Multipart(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoFilesLimit => {
                f.write_str("Request body excluding files is bigger than the maximum expected.")
            }
            Error::ArgumentsLimit => f.write_str("SecArgumentsLimit exceeded"),
            Error::BuiltLimit => f.write_str("Argument names and values exceed the limit"),
            Error::Json(why) => write!(f, "JSON parsing error: {why}"),
            Error::Xml(why) => write!(f, "XML parsing error: XML: {why}"),
            Error::Multipart(why) => write!(f, "Multipart parsing error: Multipart: {why}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// How many arguments the body may add. There is one limit for all arguments
    /// of a request, so this is SecArgumentsLimit less those of the query.
    pub arguments: usize,
    /// SecRequestBodyNoFilesLimit: bytes of the body, uploaded files not counted.
    /// `usize::MAX` is no limit. For multipart, header lines and the copies of part
    /// names count too; without a limit the copies are still held to 1 MiB.
    pub no_files: usize,
    /// SecRequestBodyJsonDepthLimit: how many objects and arrays can be in each other. Also
    /// XML elements, but not more than [`xml::MAX_DEPTH`].
    pub depth: usize,
    /// JSON and XML: how many bytes of names and values that are not a part of the body
    /// are reported. The name of a JSON value repeats all keys above it, so a small body
    /// can have very long names. The buffers of the parser are not counted; they grow at
    /// most in proportion to the body.
    pub built: usize,
    /// How many attributes an XML document can have. They are no arguments.
    pub xml_attributes: usize,
}

impl Default for Limits {
    /// The values of the recommended configuration of libmodsecurity.
    fn default() -> Self {
        Limits {
            arguments: 1000,
            no_files: 131_072,
            depth: 512,
            built: 1 << 20,
            xml_attributes: 10_000,
        }
    }
}

/// A body type with a parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Processor {
    Form,
    Json,
    Multipart,
    Xml,
}

impl Processor {
    /// The processor a Content-Type header selects by itself. Only the start of the
    /// value counts, so parameters and other text after the type do not matter. JSON and
    /// XML are selected by a rule.
    pub fn from_content_type(value: &[u8]) -> Option<Processor> {
        const TYPES: [(&[u8], Processor); 2] = [
            (b"application/x-www-form-urlencoded", Processor::Form),
            (multipart::TYPE, Processor::Multipart),
        ];
        let start = value.iter().position(|b| !matches!(b, b' ' | b'\t'))?;
        let is = |name| starts_with_ignore_case(&value[start..], name);
        TYPES.iter().find(|(name, _)| is(name)).map(|&(_, p)| p)
    }

    /// REQBODY_PROCESSOR
    pub fn name(self) -> &'static str {
        match self {
            Processor::Form => "URLENCODED",
            Processor::Json => "JSON",
            Processor::Multipart => "MULTIPART",
            Processor::Xml => "XML",
        }
    }
}

/// Parses a whole body. An error is about the body, never about the parser: the
/// caller sets REQBODY_ERROR and goes on with what the sink got. `content_type` is the
/// value of that header, empty when there is none.
pub fn parse<'b>(
    processor: Processor,
    content_type: &[u8],
    body: &'b [u8],
    limits: &Limits,
    sink: &mut impl Sink<'b>,
) -> Result<(), Error> {
    match processor {
        Processor::Form | Processor::Json | Processor::Xml if body.len() > limits.no_files => {
            sink.flag(Flag::InboundData);
            Err(Error::NoFilesLimit)
        }
        Processor::Form => form::parse(body, limits.arguments, sink),
        Processor::Json => json::parse(body, limits, sink),
        Processor::Multipart => multipart::parse(content_type, body, limits, sink),
        Processor::Xml => xml::parse(body, limits, sink),
    }
}

fn starts_with_ignore_case(text: &[u8], start: &[u8]) -> bool {
    text.get(..start.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(start))
}

/// The pieces of a body as one slice of at most `limit` bytes, and whether more came
/// than that. Copies only when the body has more than one piece that is not empty.
pub fn gather<'a>(pieces: &[&'a [u8]], limit: usize) -> (Cow<'a, [u8]>, bool) {
    let mut body = Cow::Borrowed(&[][..]);
    for (at, piece) in pieces.iter().enumerate() {
        let room = limit - body.len();
        let part = &piece[..piece.len().min(room)];
        if body.is_empty() {
            body = Cow::Borrowed(part);
        } else if !part.is_empty() {
            if let Cow::Borrowed(first) = body {
                let all = pieces[at..]
                    .iter()
                    .fold(first.len(), |n, p| n.saturating_add(p.len()));
                let mut joined = Vec::with_capacity(all.min(limit));
                joined.extend_from_slice(first);
                body = Cow::Owned(joined);
            }
            body.to_mut().extend_from_slice(part);
        }
        if part.len() < piece.len() {
            return (body, true);
        }
    }
    (body, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gather_borrows_one_piece() {
        for pieces in [&[&b"abc"[..]][..], &[b"", b"abc", b""]] {
            let (body, cut) = gather(pieces, 3);
            assert!(matches!(body, Cow::Borrowed(b"abc")), "{pieces:?}");
            assert!(!cut);
        }
        assert_eq!(gather(&[], 0), (Cow::Borrowed(&b""[..]), false));
        assert_eq!(gather(&[b""], 0), (Cow::Borrowed(&b""[..]), false));
    }

    #[test]
    fn range_in_finds_a_slice_of_the_body() {
        // One buffer, so that other slices of it are right before and after.
        let buffer = *b"<<abcdef>>";
        let body = &buffer[2..8];
        for (start, end) in [(0, 6), (0, 1), (5, 6), (2, 4), (0, 0), (3, 3), (6, 6)] {
            let range = Bytes::Body(&body[start..end]).range_in(body);
            assert_eq!(range, Some(start..end), "{start}..{end}");
        }
        for (start, end) in [(0, 2), (1, 3), (1, 1), (7, 9), (8, 10), (9, 9), (0, 10)] {
            let outside = Bytes::Body(&buffer[start..end]);
            assert_eq!(outside.range_in(body), None, "{start}..{end}");
        }
        let other = *b"abcdef";
        assert_eq!(Bytes::Body(&other[..]).range_in(body), None);
        assert_eq!(Bytes::Built(body).range_in(body), None);
        assert_eq!(Bytes::Built(&body[..0]).range_in(body), None);
    }

    #[test]
    fn gather_joins_and_cuts() {
        let pieces: &[&[u8]] = &[b"ab", b"", b"cd", b"ef"];
        for limit in 0..9 {
            let (body, cut) = gather(pieces, limit);
            assert_eq!(*body, b"abcdef"[..limit.min(6)], "{limit}");
            assert_eq!(cut, limit < 6, "{limit}");
        }
    }

    #[test]
    fn content_types() {
        let form = Some(Processor::Form);
        let multipart = Some(Processor::Multipart);
        for (value, expected) in [
            (&b"application/x-www-form-urlencoded"[..], form),
            (b"\t APPLICATION/x-www-form-urlencoded;a", form),
            (b"application/x-www-form-urlencode", None),
            (b" Multipart/form-dataX", multipart),
            (b"multipart/form-dat", None),
            (b"multipart/mixed", None),
            (b"\napplication/x-www-form-urlencoded", None),
            (b"", None),
            (b"  ", None),
        ] {
            assert_eq!(Processor::from_content_type(value), expected, "{value:?}");
        }
    }
}
