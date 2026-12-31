// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! XML bodies: the text of the document, which is `XML:/*`, and the attribute values,
//! which are `XML://@*`. Namespace declarations, comments and processing instructions
//! are in neither, as in libmodsecurity.
//!
//! quick-xml splits the document in tags and text. It is lenient, so what makes a
//! document malformed is mostly checked here. Entities are never declared: a document
//! with an internal DTD is refused, and an external one is not loaded.

mod compose;

use std::borrow::Cow;
use std::ops::Range;

use encoding_rs::{DecoderResult, Encoding};
use memchr::{memchr, memchr_iter, memmem};
use quick_xml::Reader;
use quick_xml::events::Event;

use super::{Bytes, Error, Flag, Limits, Sink};
use compose::{HEBREW, Marks, VIETNAMESE};

/// How deep elements can be in each other, when [`Limits::depth`] is not lower. The
/// limit of libxml2.
pub const MAX_DEPTH: usize = 256;

const MALFORMED: Error = Error::Xml("Failed to parse document.");

pub(super) fn parse<'b>(
    body: &'b [u8],
    limits: &Limits,
    sink: &mut impl Sink<'b>,
) -> Result<(), Error> {
    let marked = body.strip_prefix(b"\xef\xbb\xbf");
    let body = marked.unwrap_or(body);
    let prolog = match Prolog::read(body, marked.is_some()) {
        Ok(prolog) => prolog,
        Err(refused) => return Err(refused.report(sink)),
    };
    match decode(body, prolog.charset) {
        (Cow::Borrowed(text), whole) => {
            Document::new(text, whole, &prolog, limits).report(Bytes::Body, sink)
        }
        // Decoded text is not a part of the body.
        (Cow::Owned(text), whole) => {
            Document::new(&text, whole, &prolog, limits).report(Bytes::Built, sink)
        }
    }
}

/// Why a document is not read on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    Malformed,
    Version,
    Encoding,
    InternalDtd,
    Depth,
    Attributes,
    Built,
}

impl Refused {
    /// Sets the flag, if there is one for it, and gives the error.
    fn report<'b>(self, sink: &mut impl Sink<'b>) -> Error {
        let (flag, error) = match self {
            Refused::Malformed => return MALFORMED,
            Refused::Version => (
                Flag::XmlVersion,
                Error::Xml("Unsupported XML version (only 1.0 is accepted)."),
            ),
            Refused::Encoding => (
                Flag::XmlEncoding,
                Error::Xml("Unsupported character encoding."),
            ),
            Refused::InternalDtd => (
                Flag::XmlInternalDtd,
                Error::Xml("DTD internal subset is not allowed."),
            ),
            Refused::Depth => (
                Flag::DepthLimit,
                Error::Xml("Elements are nested too deep."),
            ),
            Refused::Attributes => (Flag::XmlAttributesLimit, Error::Xml("Too many attributes.")),
            Refused::Built => (Flag::BuiltLimit, Error::BuiltLimit),
        };
        sink.flag(flag);
        error
    }
}

/// How the bytes of the body are read. Bytes below 0x80 are ASCII in all of them, also
/// inside characters of more bytes.
#[derive(Clone, Copy)]
enum Charset {
    Utf8,
    Ascii,
    Latin1,
    Other(&'static Encoding),
    /// Also makes one character of a letter and its mark.
    Composed(&'static Encoding, &'static Marks),
    /// As `encoding_rs` reads it, but for the characters that the patch names.
    Patched(&'static Encoding, Patcher),
    /// Only the pairs of bytes from 0xa1 on: the encoding has more, with ASCII bytes in
    /// them.
    Pairs(&'static Encoding, Patcher),
}

/// The length of the character that the bytes start with, and what 3.0.19 reads there
/// when that is not what `encoding_rs` reads.
type Patcher = fn(&[u8]) -> (usize, Patch);

#[derive(Clone, Copy)]
enum Patch {
    Keep,
    Char(char),
    /// The encoding does not have it, only the wider table of `encoding_rs`.
    Missing,
}

fn one_byte(patch: Option<char>) -> (usize, Patch) {
    (1, patch.map_or(Patch::Keep, Patch::Char))
}

/// The windows tables that stand for ISO-8859-9 and -11 have characters at 0x80 to
/// 0x9f, the ISO tables have controls.
fn iso_controls(rest: &[u8]) -> (usize, Patch) {
    one_byte(matches!(rest, [0x80..=0x9f, ..]).then(|| char::from(rest[0])))
}

/// KOI8-U of `encoding_rs` is KOI8-RU.
fn koi8_u(rest: &[u8]) -> (usize, Patch) {
    one_byte(match rest {
        [0xae, ..] => Some('\u{255d}'),
        [0xbe, ..] => Some('\u{256c}'),
        _ => None,
    })
}

/// EUC-JP by JIS X 0208, not by the windows table.
fn euc_jp(rest: &[u8]) -> (usize, Patch) {
    let patch = match rest {
        [0xa1, 0xc1, ..] => '\u{301c}',
        [0xa1, 0xc2, ..] => '\u{2016}',
        [0xa1, 0xdd, ..] => '\u{2212}',
        [0xa1, 0xf1, ..] => '\u{a2}',
        [0xa1, 0xf2, ..] => '\u{a3}',
        [0xa2, 0xcc, ..] => '\u{ac}',
        [0xad | 0xf9..=0xfc, ..] => return (2, Patch::Missing),
        [0x8f, ..] => return (3, Patch::Keep),
        [0x80..=0xff, ..] => return (2, Patch::Keep),
        _ => return (1, Patch::Keep),
    };
    (2, Patch::Char(patch))
}

/// GB 2312, not GBK.
fn euc_cn(rest: &[u8]) -> (usize, Patch) {
    let patch = match rest {
        [0xa1, 0xa4, ..] => '\u{30fb}',
        [0xa1, 0xaa, ..] => '\u{2015}',
        [0xa1 | 0xa3 | 0xb0..=0xd6 | 0xd8..=0xf7, ..]
        | [0xa2, 0xb1..=0xe2 | 0xe5..=0xee | 0xf1..=0xfc, ..]
        | [0xa4, 0xa1..=0xf3, ..]
        | [0xa5, 0xa1..=0xf6, ..]
        | [0xa6, 0xa1..=0xb8 | 0xc1..=0xd8, ..]
        | [0xa7, 0xa1..=0xc1 | 0xd1..=0xf1, ..]
        | [0xa8, 0xa1..=0xba | 0xc5..=0xe9, ..]
        | [0xa9, 0xa4..=0xef, ..]
        | [0xd7, 0xa1..=0xf9, ..] => return (2, Patch::Keep),
        [0x80..=0xff, ..] => return (2, Patch::Missing),
        _ => return (1, Patch::Keep),
    };
    (2, Patch::Char(patch))
}

/// KS X 1001 with a character that `encoding_rs` does not have.
fn euc_kr(rest: &[u8]) -> (usize, Patch) {
    match rest {
        [0xa2, 0xe8, ..] => (2, Patch::Char('\u{327e}')),
        [0x80..=0xff, ..] => (2, Patch::Keep),
        _ => (1, Patch::Keep),
    }
}

impl Charset {
    /// The names that 3.0.19 accepts. Case does not matter, punctuation does.
    fn from_name(name: &str) -> Option<Charset> {
        use encoding_rs::*;
        let name = name.to_ascii_uppercase();
        let part9 = Charset::Patched(WINDOWS_1254, iso_controls);
        Some(match name.as_str() {
            "UTF-8" | "UTF8" => Charset::Utf8,
            "US-ASCII" | "ASCII" => Charset::Ascii,
            "ISO-8859-1" | "ISO8859-1" | "ISO_8859-1" | "ISO88591" | "ISO-LATIN-1" | "LATIN1" => {
                Charset::Latin1
            }
            "LATIN2" => Charset::Other(ISO_8859_2),
            "LATIN3" => Charset::Other(ISO_8859_3),
            "LATIN4" => Charset::Other(ISO_8859_4),
            "LATIN5" => part9,
            "LATIN6" => Charset::Other(ISO_8859_10),
            "LATIN7" => Charset::Other(ISO_8859_13),
            "LATIN8" => Charset::Other(ISO_8859_14),
            "LATIN9" | "LATIN-9" => Charset::Other(ISO_8859_15),
            "LATIN10" => Charset::Other(ISO_8859_16),
            "TIS-620" | "TIS620" => Charset::Other(WINDOWS_874),
            "WINDOWS-874" | "CP874" => Charset::Other(WINDOWS_874),
            "WINDOWS-1250" | "CP1250" => Charset::Other(WINDOWS_1250),
            "WINDOWS-1251" | "CP1251" => Charset::Other(WINDOWS_1251),
            "WINDOWS-1252" | "CP1252" => Charset::Other(WINDOWS_1252),
            "WINDOWS-1253" | "CP1253" => Charset::Other(WINDOWS_1253),
            "WINDOWS-1254" | "CP1254" => Charset::Other(WINDOWS_1254),
            "WINDOWS-1255" | "CP1255" => Charset::Composed(WINDOWS_1255, &HEBREW),
            "WINDOWS-1256" | "CP1256" => Charset::Other(WINDOWS_1256),
            "WINDOWS-1257" | "CP1257" => Charset::Other(WINDOWS_1257),
            "WINDOWS-1258" | "CP1258" => Charset::Composed(WINDOWS_1258, &VIETNAMESE),
            "KOI8-R" | "KOI8R" => Charset::Other(KOI8_R),
            "KOI8-U" | "KOI8U" => Charset::Patched(KOI8_U, koi8_u),
            "EUC-JP" | "EUCJP" => Charset::Patched(EUC_JP, euc_jp),
            "EUC-KR" | "EUCKR" => Charset::Pairs(EUC_KR, euc_kr),
            "EUC-CN" | "EUCCN" | "GB2312" => Charset::Pairs(GBK, euc_cn),
            _ => return Charset::iso_8859(&name),
        })
    }

    /// The other ways to write ISO-8859-2 to -16.
    fn iso_8859(name: &str) -> Option<Charset> {
        use encoding_rs::*;
        let prefixes = ["ISO-8859-", "ISO8859-", "ISO8859", "ISO_8859-"];
        let (prefix, part) = prefixes
            .iter()
            .find_map(|&prefix| Some((prefix, name.strip_prefix(prefix)?)))?;
        if prefix == "ISO_8859-" && matches!(part, "11" | "13") {
            return None;
        }
        // Some versions of libxml2 read these names as ISO-8859-1, others by their own
        // tables.
        if prefix == "ISO8859-" && matches!(part, "10" | "13" | "14" | "15") {
            return None;
        }
        Some(match part {
            "2" => Charset::Other(ISO_8859_2),
            "3" => Charset::Other(ISO_8859_3),
            "4" => Charset::Other(ISO_8859_4),
            "5" => Charset::Other(ISO_8859_5),
            "6" => Charset::Other(ISO_8859_6),
            "7" => Charset::Other(ISO_8859_7),
            "8" => Charset::Other(ISO_8859_8),
            "9" => Charset::Patched(WINDOWS_1254, iso_controls),
            "10" => Charset::Other(ISO_8859_10),
            "11" => Charset::Patched(WINDOWS_874, iso_controls),
            "13" => Charset::Other(ISO_8859_13),
            "14" => Charset::Other(ISO_8859_14),
            "15" => Charset::Other(ISO_8859_15),
            "16" => Charset::Other(ISO_8859_16),
            _ => return None,
        })
    }
}

/// The body as text, up to the first byte that cannot be in a document, and whether
/// that is all of it.
fn decode(body: &[u8], charset: Charset) -> (Cow<'_, str>, bool) {
    let (text, whole) = match charset {
        Charset::Utf8 => utf8_part(body),
        _ if body.is_ascii() => utf8_part(body),
        Charset::Ascii => {
            let end = body.iter().position(|b| !b.is_ascii());
            (utf8_part(&body[..end.unwrap_or(body.len())]).0, false)
        }
        Charset::Latin1 => (encoding_rs::mem::decode_latin1(body), true),
        Charset::Other(encoding) => {
            let mut text = String::new();
            let whole = append(encoding, body, &mut text);
            (Cow::Owned(text), whole)
        }
        Charset::Composed(encoding, marks) => {
            let mut text = String::new();
            let whole = append(encoding, body, &mut text);
            (Cow::Owned(marks.compose(text)), whole)
        }
        Charset::Patched(encoding, patcher) => decode_patched(encoding, patcher, body),
        Charset::Pairs(encoding, patcher) => {
            let end = pairs_end(body);
            let (text, whole) = decode_patched(encoding, patcher, &body[..end]);
            (text, whole && end == body.len())
        }
    };
    match first_not_allowed(text.as_bytes()) {
        None => (text, whole),
        Some(end) => {
            let text = match text {
                Cow::Borrowed(text) => Cow::Borrowed(&text[..end]),
                Cow::Owned(mut text) => {
                    text.truncate(end);
                    Cow::Owned(text)
                }
            };
            (text, false)
        }
    }
}

fn utf8_part(body: &[u8]) -> (Cow<'_, str>, bool) {
    // Much faster than to walk the chunks, which only a body with a bad byte needs.
    let text = std::str::from_utf8(body)
        .unwrap_or_else(|_| body.utf8_chunks().next().map_or("", |chunk| chunk.valid()));
    (Cow::Borrowed(text), text.len() == body.len())
}

/// Appends the decoded bytes, up to the first that are not in the encoding. Says
/// whether that is all of them.
fn append(encoding: &'static Encoding, body: &[u8], text: &mut String) -> bool {
    let mut decoder = encoding.new_decoder_without_bom_handling();
    // At most three bytes for one.
    text.reserve(body.len().saturating_mul(3).saturating_add(3));
    let (result, _) = decoder.decode_to_string_without_replacement(body, text, true);
    result == DecoderResult::InputEmpty
}

/// Decodes the runs between the patched characters.
fn decode_patched(
    encoding: &'static Encoding,
    patcher: Patcher,
    body: &[u8],
) -> (Cow<'static, str>, bool) {
    let mut text = String::with_capacity(body.len().saturating_mul(3).saturating_add(3));
    let (mut at, mut from) = (0, 0);
    while at < body.len() {
        let (len, patch) = patcher(&body[at..]);
        if !matches!(patch, Patch::Keep) {
            if !append(encoding, &body[from..at], &mut text) {
                return (Cow::Owned(text), false);
            }
            let Patch::Char(c) = patch else {
                return (Cow::Owned(text), false);
            };
            text.push(c);
            from = at + len;
        }
        at += len;
    }
    let whole = append(encoding, &body[from..], &mut text);
    (Cow::Owned(text), whole)
}

/// Where the first byte is that is not ASCII and not in a pair of bytes from 0xa1 on.
fn pairs_end(body: &[u8]) -> usize {
    let mut at = 0;
    while at < body.len() {
        at += match body[at..] {
            [0..=0x7f, ..] => 1,
            [0xa1..=0xff, 0xa1..=0xff, ..] => 2,
            _ => return at,
        };
    }
    at
}

/// Where the first byte is that is `wanted`.
fn position(bytes: &[u8], wanted: impl Fn(u8) -> bool) -> Option<usize> {
    // The first ones one by one: where many bytes are wanted, the next one is near.
    let (near, far) = bytes.split_at(bytes.len().min(16));
    if let Some(at) = near.iter().position(|&b| wanted(b)) {
        return Some(at);
    }
    for (at, block) in far.chunks(64).enumerate() {
        // Without an early end in a block, so that the compiler can use vectors.
        if block.iter().fold(false, |found, &b| found | wanted(b)) {
            let found = block.iter().position(|&b| wanted(b));
            return found.map(|b| near.len() + at * 64 + b);
        }
    }
    None
}

/// The first character that XML does not have: a control character, U+FFFE or U+FFFF.
fn first_not_allowed(text: &[u8]) -> Option<usize> {
    let control = |b: u8| (b < 0x20) & (b != b'\t') & (b != b'\n') & (b != b'\r');
    let end = position(text, control);
    let before = &text[..end.unwrap_or(text.len())];
    let no_character = |&at: &usize| matches!(before[at..], [_, 0xbf, 0xbe | 0xbf, ..]);
    memchr_iter(0xef, before).find(no_character).or(end)
}

/// What is known of a document before it is decoded.
struct Prolog {
    /// Bytes of the XML declaration.
    len: usize,
    charset: Charset,
    standalone: bool,
}

impl Prolog {
    /// With a byte order mark (`marked`) the document is UTF-8, and no other name may
    /// be declared: some versions of libxml2 read by the mark, some by the name.
    fn read(body: &[u8], marked: bool) -> Result<Prolog, Refused> {
        // The start of a document in UTF-16, UCS-4 or EBCDIC.
        const WIDE: [&[u8]; 5] = [b"\xff\xfe", b"\xfe\xff", b"<\0", b"\0", b"\x4c\x6f\xa7\x94"];
        if WIDE.iter().any(|start| body.starts_with(start)) {
            return Err(Refused::Encoding);
        }
        let mut prolog = Prolog {
            len: 0,
            charset: Charset::Utf8,
            standalone: false,
        };
        const START: &[u8] = b"<?xml";
        if !(body.starts_with(START) && body.get(START.len()).is_some_and(|&b| is_blank(b))) {
            return Ok(prolog);
        }
        prolog.len = memmem::find(body, b"?>").ok_or(Refused::Malformed)? + 2;
        let text = std::str::from_utf8(&body[..prolog.len]).map_err(|_| Refused::Malformed)?;
        let mut cursor = Cursor::new(text, START.len());
        cursor.gap()?;
        if cursor.pair("version")? != "1.0" {
            return Err(Refused::Version);
        }
        let mut gap = cursor.blanks();
        if gap && cursor.starts_with("encoding") {
            let name = cursor.pair("encoding")?;
            if !marked {
                prolog.charset = Charset::from_name(name).ok_or(Refused::Encoding)?;
            } else if !is_encoding_name(name) {
                return Err(Refused::Malformed);
            } else if !matches!(Charset::from_name(name), Some(Charset::Utf8)) {
                return Err(Refused::Encoding);
            }
            gap = cursor.blanks();
        }
        if gap && cursor.starts_with("standalone") {
            prolog.standalone = match cursor.pair("standalone")? {
                "yes" => true,
                "no" => false,
                _ => return Err(Refused::Malformed),
            };
            cursor.blanks();
        }
        cursor.expect("?>")?;
        cursor.end()?;
        Ok(prolog)
    }
}

/// The document after its XML declaration.
struct Document<'i, 'l> {
    text: &'i str,
    /// Nothing is left out after `text`.
    whole: bool,
    /// `standalone="yes"`
    standalone: bool,
    limits: &'l Limits,
}

impl<'i, 'l> Document<'i, 'l> {
    fn new(text: &'i str, whole: bool, prolog: &Prolog, limits: &'l Limits) -> Self {
        Document {
            // The declaration is ASCII, so it has the same length after decoding.
            text: text.get(prolog.len..).unwrap_or_default(),
            whole,
            standalone: prolog.standalone,
            limits,
        }
    }

    /// Gives the values to the sink, also those before an error. `wrap` says whether a
    /// slice of the text is a part of the body.
    fn report<'b>(
        self,
        wrap: fn(&'i [u8]) -> Bytes<'b, 'i>,
        sink: &mut impl Sink<'b>,
    ) -> Result<(), Error> {
        let mut values = Values {
            wrap,
            left: self.limits.built,
            attributes: self.limits.xml_attributes,
            first: None,
            joined: Vec::new(),
        };
        let mut root = false;
        let result = self.read(&mut root, &mut values, sink);
        if root {
            sink.xml_text(match values.first {
                Some(run) => wrap(run),
                None => Bytes::Built(&values.joined),
            });
        }
        result.map_err(|refused| refused.report(sink))
    }

    /// `root` is set once the first tag is read.
    fn read<'b>(
        &self,
        root: &mut bool,
        values: &mut Values<'b, 'i>,
        sink: &mut impl Sink<'b>,
    ) -> Result<(), Refused> {
        // The reader would skip it.
        if self.text.starts_with('\u{feff}') {
            return Err(Refused::Malformed);
        }
        let max_depth = self.limits.depth.min(MAX_DEPTH);
        let mut depth = 0;
        let mut doctype = None;
        let mut tag = Tag::default();
        let mut reader = Reader::from_str(self.text);
        reader.config_mut().check_comments = true;
        let mut end = 0;
        loop {
            let start = end;
            let event = reader.read_event();
            end = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
            let raw = self.text.get(start..end).unwrap_or_default();
            let Ok(event) = event else {
                // The end of an internal DTD can be missing or malformed.
                let dtd =
                    !*root && doctype.is_none() && Doctype::read(raw) == Err(Refused::InternalDtd);
                return Err(if dtd {
                    Refused::InternalDtd
                } else {
                    Refused::Malformed
                });
            };
            match event {
                Event::Start(_) | Event::Empty(_) => {
                    if depth == 0 && *root {
                        return Err(Refused::Malformed);
                    }
                    if depth >= max_depth {
                        return Err(Refused::Depth);
                    }
                    tag.read(raw, doctype == Some(Doctype::External), values.attributes)?;
                    *root = true;
                    values.attributes(&tag, sink)?;
                    depth += usize::from(matches!(event, Event::Start(_)));
                }
                // The reader compares the names.
                Event::End(_) => depth -= 1,
                Event::Text(_) if depth == 0 => {
                    if !raw.bytes().all(is_blank) {
                        return Err(Refused::Malformed);
                    }
                }
                Event::Text(_) => values.text(raw, true)?,
                Event::CData(_) if depth > 0 => {
                    let text = raw.get("<![CDATA[".len()..raw.len() - "]]>".len());
                    values.text(text.unwrap_or_default(), false)?;
                }
                Event::GeneralRef(_) if depth > 0 => {
                    let external = doctype == Some(Doctype::External);
                    if let Some(c) = reference(raw, external)? {
                        values.decoded(c.encode_utf8(&mut [0; 4]))?;
                    }
                }
                Event::Comment(_) => {}
                Event::PI(_) => instruction(raw)?,
                Event::DocType(_) if !*root && doctype.is_none() => {
                    let mut found = Doctype::read(raw)?;
                    if found == Doctype::External {
                        sink.flag(Flag::XmlExternalDtd);
                        if self.standalone {
                            // It has no entity that the document uses.
                            found = Doctype::Empty;
                        }
                    }
                    doctype = Some(found);
                }
                Event::Eof if depth == 0 && *root && self.whole => return Ok(()),
                _ => return Err(Refused::Malformed),
            }
        }
    }
}

/// The values of a document, and what is left of the limits.
struct Values<'b, 'i> {
    wrap: fn(&'i [u8]) -> Bytes<'b, 'i>,
    /// Bytes that can still be built.
    left: usize,
    /// Attributes that can still come.
    attributes: usize,
    /// The text, as long as it is one run of the document.
    first: Option<&'i [u8]>,
    /// The text once it is more than that.
    joined: Vec<u8>,
}

impl<'b, 'i> Values<'b, 'i> {
    /// Takes `len` bytes of the limit if `bytes` is not a part of the body.
    fn charge(&mut self, bytes: Bytes<'_, '_>) -> Result<(), Refused> {
        if let Bytes::Built(bytes) = bytes {
            self.left = self.left.checked_sub(bytes.len()).ok_or(Refused::Built)?;
        }
        Ok(())
    }

    fn attributes(&mut self, tag: &Tag<'i>, sink: &mut impl Sink<'b>) -> Result<(), Refused> {
        for value in &tag.values {
            let value = match value {
                Value::Raw(raw) => (self.wrap)(raw),
                Value::Decoded(range) => Bytes::Built(&tag.decoded[range.clone()]),
            };
            self.attributes = self.attributes.checked_sub(1).ok_or(Refused::Attributes)?;
            self.charge(value)?;
            sink.xml_attribute(value);
        }
        Ok(())
    }

    /// Adds character data: line ends become a line feed.
    fn text(&mut self, text: &'i str, markup: bool) -> Result<(), Refused> {
        let mut rest = text.as_bytes();
        // `]]>` is only allowed as the end of a CDATA section.
        let end = if markup {
            memmem::find(rest, b"]]>")
        } else {
            None
        };
        rest = &rest[..end.unwrap_or(rest.len())];
        while let Some(at) = memchr(b'\r', rest) {
            self.run(&rest[..at])?;
            self.decoded("\n")?;
            rest = &rest[at + 1..];
            rest = rest.strip_prefix(b"\n").unwrap_or(rest);
        }
        self.run(rest)?;
        match end {
            Some(_) => Err(Refused::Malformed),
            None => Ok(()),
        }
    }

    /// Adds a part of the document.
    fn run(&mut self, run: &'i [u8]) -> Result<(), Refused> {
        if run.is_empty() {
            return Ok(());
        }
        if self.first.is_none() && self.joined.is_empty() {
            if self.charge((self.wrap)(run)).is_err() {
                // A decoded run over the limit: keep the part that fits.
                return self.join(run);
            }
            self.first = Some(run);
            return Ok(());
        }
        self.join(run)
    }

    fn decoded(&mut self, text: &str) -> Result<(), Refused> {
        if text.is_empty() {
            return Ok(());
        }
        self.join(text.as_bytes())
    }

    /// Adds bytes to the joined text. What does not fit is left out. The cut can be
    /// inside a UTF-8 character: the values are bytes.
    fn join(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        if let Some(first) = self.first {
            // Without room for one more byte the first run stays as it is.
            let borrowed = matches!((self.wrap)(first), Bytes::Body(_));
            let cost = if borrowed { first.len() } else { 0 };
            if self.left <= cost {
                return Err(Refused::Built);
            }
            self.left -= cost;
            self.joined.extend_from_slice(first);
            self.first = None;
        }
        let part = &bytes[..bytes.len().min(self.left)];
        self.left -= part.len();
        self.joined.extend_from_slice(part);
        if part.len() < bytes.len() {
            return Err(Refused::Built);
        }
        Ok(())
    }
}

/// The attributes of one tag. Used for all tags, to keep the memory.
#[derive(Default)]
struct Tag<'i> {
    names: Vec<&'i str>,
    values: Vec<Value<'i>>,
    /// The bytes of the decoded values.
    decoded: Vec<u8>,
}

enum Value<'i> {
    Raw(&'i [u8]),
    Decoded(Range<usize>),
}

impl<'i> Tag<'i> {
    /// `raw` is the tag from `<` to `>`. Reading stops at the first attribute over
    /// `limit`; the rest of the tag is not checked.
    fn read(&mut self, raw: &'i str, external: bool, limit: usize) -> Result<(), Refused> {
        self.names.clear();
        self.values.clear();
        self.decoded.clear();
        let mut cursor = Cursor::new(raw, 1);
        cursor.name()?;
        loop {
            let gap = cursor.blanks();
            if matches!(cursor.rest(), b">" | b"/>") {
                break;
            }
            if !gap {
                return Err(Refused::Malformed);
            }
            let name = cursor.name()?;
            let value = cursor.value()?;
            self.names.push(name);
            let value = self.value(value, external)?;
            if !is_namespace(name) {
                self.values.push(value);
                if self.values.len() > limit {
                    break;
                }
            }
        }
        self.unique()
    }

    /// Replaces references and white space.
    fn value(&mut self, value: &'i str, external: bool) -> Result<Value<'i>, Refused> {
        let bytes = value.as_bytes();
        // There are no other control characters in a document.
        let special = |b: u8| (b < b' ') | (b == b'&') | (b == b'<');
        let Some(mut at) = position(bytes, special) else {
            return Ok(Value::Raw(bytes));
        };
        let start = self.decoded.len();
        let mut done = 0;
        loop {
            self.decoded.extend_from_slice(&bytes[done..at]);
            done = at + 1;
            match bytes[at] {
                b'<' => return Err(Refused::Malformed),
                b'&' => {
                    let len = memchr(b';', &bytes[at..]).ok_or(Refused::Malformed)? + 1;
                    done = at + len;
                    if let Some(c) = reference(&value[at..done], external)? {
                        let mut buf = [0; 4];
                        self.decoded
                            .extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                }
                b'\r' if bytes.get(done) == Some(&b'\n') => {
                    done += 1;
                    self.decoded.push(b' ');
                }
                _ => self.decoded.push(b' '),
            }
            match position(&bytes[done..], special) {
                Some(next) => at = done + next,
                None => break,
            }
        }
        self.decoded.extend_from_slice(&bytes[done..]);
        Ok(Value::Decoded(start..self.decoded.len()))
    }

    /// No name is there twice.
    fn unique(&mut self) -> Result<(), Refused> {
        let twice = if self.names.len() <= 8 {
            let names = &self.names;
            (1..names.len()).any(|at| names[..at].contains(&names[at]))
        } else {
            self.names.sort_unstable();
            self.names.windows(2).any(|pair| pair[0] == pair[1])
        };
        if twice {
            return Err(Refused::Malformed);
        }
        Ok(())
    }
}

/// `xmlns` or `xmlns:` with one name after it. Anything else that looks like one is an
/// ordinary attribute.
fn is_namespace(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("xmlns") else {
        return false;
    };
    match rest.strip_prefix(':') {
        Some(prefix) => {
            let mut cursor = Cursor::new(prefix, 0);
            !prefix.contains(':') && cursor.name().is_ok()
        }
        None => rest.is_empty(),
    }
}

/// The character of a reference, from `&` to `;`. An entity that is not known can only
/// be in an external DTD. It is left out then, and [`Flag::XmlExternalDtd`] tells it.
fn reference(raw: &str, external: bool) -> Result<Option<char>, Refused> {
    let name = raw.get(1..raw.len() - 1).ok_or(Refused::Malformed)?;
    if let Some(number) = name.strip_prefix('#') {
        let (digits, radix) = match number.strip_prefix('x') {
            Some(digits) => (digits, 16),
            None => (number, 10),
        };
        // The conversion would also accept a sign.
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Refused::Malformed);
        }
        let number = u32::from_str_radix(digits, radix).map_err(|_| Refused::Malformed)?;
        let c = char::from_u32(number).ok_or(Refused::Malformed)?;
        return match first_not_allowed(c.encode_utf8(&mut [0; 4]).as_bytes()) {
            None => Ok(Some(c)),
            Some(_) => Err(Refused::Malformed),
        };
    }
    Ok(Some(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "quot" => '"',
        "apos" => '\'',
        _ if external => {
            let mut cursor = Cursor::new(name, 0);
            cursor.name()?;
            cursor.end()?;
            return Ok(None);
        }
        _ => return Err(Refused::Malformed),
    }))
}

/// Checks a processing instruction, from `<?` to `?>`.
fn instruction(raw: &str) -> Result<(), Refused> {
    let mut cursor = Cursor::new(raw, 2);
    let name = cursor.name()?;
    if name.eq_ignore_ascii_case("xml") {
        return Err(Refused::Malformed);
    }
    if cursor.rest() != b"?>" {
        cursor.gap()?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Doctype {
    /// Only a name.
    Empty,
    /// Names a DTD in another file.
    External,
}

impl Doctype {
    fn read(raw: &str) -> Result<Doctype, Refused> {
        let mut cursor = Cursor::new(raw, 0);
        let mut doctype = Doctype::Empty;
        cursor.expect("<!DOCTYPE")?;
        cursor.gap()?;
        cursor.name()?;
        cursor.blanks();
        if cursor.starts_with("SYSTEM") {
            cursor.expect("SYSTEM")?;
            doctype = Doctype::External;
        } else if cursor.starts_with("PUBLIC") {
            cursor.expect("PUBLIC")?;
            cursor.gap()?;
            let allowed =
                |b: u8| b.is_ascii_alphanumeric() || b" \r\n-'()+,./:=?;!*#@$_%".contains(&b);
            if !cursor.quoted()?.bytes().all(allowed) {
                return Err(Refused::Malformed);
            }
            doctype = Doctype::External;
        }
        if doctype == Doctype::External {
            cursor.gap()?;
            cursor.quoted()?;
            cursor.blanks();
        }
        if cursor.starts_with("[") {
            return Err(Refused::InternalDtd);
        }
        cursor.expect(">")?;
        cursor.end()?;
        Ok(doctype)
    }
}

/// Reads markup from left to right.
struct Cursor<'i> {
    text: &'i str,
    at: usize,
}

impl<'i> Cursor<'i> {
    fn new(text: &'i str, at: usize) -> Self {
        Cursor { text, at }
    }

    fn rest(&self) -> &'i [u8] {
        self.text.as_bytes().get(self.at..).unwrap_or_default()
    }

    fn starts_with(&self, text: &str) -> bool {
        self.rest().starts_with(text.as_bytes())
    }

    fn expect(&mut self, text: &str) -> Result<(), Refused> {
        if !self.starts_with(text) {
            return Err(Refused::Malformed);
        }
        self.at += text.len();
        Ok(())
    }

    fn end(&self) -> Result<(), Refused> {
        if self.rest().is_empty() {
            return Ok(());
        }
        Err(Refused::Malformed)
    }

    /// Skips white space. Says whether there was any.
    fn blanks(&mut self) -> bool {
        let rest = self.rest();
        let blanks = rest.iter().take_while(|&&b| is_blank(b)).count();
        self.at += blanks;
        blanks > 0
    }

    /// White space that must be there.
    fn gap(&mut self) -> Result<(), Refused> {
        if self.blanks() {
            return Ok(());
        }
        Err(Refused::Malformed)
    }

    fn name(&mut self) -> Result<&'i str, Refused> {
        let rest = self.text.get(self.at..).unwrap_or_default();
        let ascii = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.');
        let mut len = rest.bytes().take_while(ascii).count();
        if rest.as_bytes().get(len).is_some_and(|b| !b.is_ascii()) {
            let end = rest.find(|c| !is_name_char(c));
            len = end.unwrap_or(rest.len());
        }
        let name = &rest[..len];
        if !name.starts_with(is_name_start) {
            return Err(Refused::Malformed);
        }
        self.at += len;
        Ok(name)
    }

    /// `=` and a quoted text, with white space around the `=`.
    fn value(&mut self) -> Result<&'i str, Refused> {
        self.blanks();
        self.expect("=")?;
        self.blanks();
        self.quoted()
    }

    fn pair(&mut self, name: &str) -> Result<&'i str, Refused> {
        self.expect(name)?;
        self.value()
    }

    fn quoted(&mut self) -> Result<&'i str, Refused> {
        let quote = match self.rest().first() {
            Some(&quote @ (b'"' | b'\'')) => quote,
            _ => return Err(Refused::Malformed),
        };
        let start = self.at + 1;
        let len = memchr(quote, &self.rest()[1..]).ok_or(Refused::Malformed)?;
        self.at = start + len + 1;
        Ok(&self.text[start..start + len])
    }
}

/// EncName of XML 1.0.
fn is_encoding_name(name: &str) -> bool {
    let rest = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    name.starts_with(|c: char| c.is_ascii_alphabetic()) && name.bytes().all(rest)
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// NameStartChar of XML 1.0, fifth edition.
fn is_name_start(c: char) -> bool {
    matches!(c, 'a'..='z' | 'A'..='Z' | '_' | ':'
        | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
        | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}'
        | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}'
        | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}')
}

/// NameChar of XML 1.0, fifth edition.
fn is_name_char(c: char) -> bool {
    is_name_start(c)
        || matches!(c, '0'..='9' | '-' | '.' | '\u{b7}'
            | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
}
