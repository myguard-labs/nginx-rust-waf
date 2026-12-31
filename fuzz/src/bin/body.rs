// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The form, multipart, JSON and XML body parsers on arbitrary bytes. No input may panic;
//! a body gives the same result wherever it is in memory and however its pieces came, what is borrowed is in the body,
//! the limits and the flags agree and nothing is left out without one, a form equals a
//! plain version of the parser, and accepted JSON agrees with a plain reading of it. Not
//! compared are decoded JSON values, and the names in a JSON text with an escape.
//!
//! For XML each limit is also set alone and checked exactly against the run without
//! limits, a refused version, encoding or DTD is told by its flag, what is handed out is
//! at most three times the body, and an accepted document that needs no decoder but
//! UTF-8 or Latin-1 gives just what a plain reading of it gives.
//!
//! The input is `P A N` and the body. `P` is `j` for JSON and `x` for XML, else even is a
//! form and odd is multipart. `A` is the argument limit and `N` the no-files limit: the byte less `0`,
//! `-` for none, and for `N` also `=` for the default. Multipart has one more line before
//! the body: the Content-Type, or `=` and the boundary. JSON has two more bytes `D B`
//! before the body: the depth limit (as `A`, `=` for the default) and the limit for built
//! bytes (the byte less `0`, `=` for the default). XML has these two and one more, `X`,
//! the limit for attributes (as `A`, `=` for the default).

#![no_main]

use std::collections::HashSet;
use std::ops::Range;

use libfuzzer_sys::fuzz_target;
use waf_engine::body::multipart::MAX_PARTS;
use waf_engine::body::{Bytes, Error, File, Flag, Limits, Processor, Sink, gather, parse};

/// How deep the parser lets elements be, as libxml2 does.
const DEEPEST: usize = 256;
const TYPE: &[u8] = b"multipart/form-data; boundary=";
/// The limit of the parser for the copies of part names when there is no other.
const NAME_COPIES: usize = 1_048_576;
const TOO_DEEP: Error = Error::Json("the depth limit is exceeded");
const XML_DEEP: Error = Error::Xml("Elements are nested too deep.");
const XML_MANY: Error = Error::Xml("Too many attributes.");
const XML_VERSION: Error = Error::Xml("Unsupported XML version (only 1.0 is accepted).");
const XML_ENCODING: Error = Error::Xml("Unsupported character encoding.");
const XML_DTD: Error = Error::Xml("DTD internal subset is not allowed.");

/// The bytes, and their place in the body when they are borrowed.
type Text = (Vec<u8>, Option<Range<usize>>);

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Argument(Text, Text),
    File {
        name: Text,
        filename: Text,
        star: Option<Text>,
        content: Range<usize>,
    },
    Filename(Text, Text),
    Header(Text, Text),
    XmlText(Text),
    XmlAttribute(Text),
    Flag(Flag),
}

struct Record<'b> {
    body: &'b [u8],
    events: Vec<Event>,
}

impl<'b> Record<'b> {
    fn text(&self, bytes: Bytes<'b, '_>) -> Text {
        let range = bytes.range_in(self.body);
        assert_eq!(
            range.is_some(),
            matches!(bytes, Bytes::Body(_)),
            "a borrowed slice outside the body"
        );
        (bytes.to_vec(), range)
    }
}

impl<'b> Sink<'b> for Record<'b> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        let event = Event::Argument(self.text(name), self.text(value));
        self.events.push(event);
    }

    fn file(&mut self, file: File<'b, '_>) {
        let content = Bytes::Body(file.content).range_in(self.body);
        let event = Event::File {
            name: self.text(file.name),
            filename: self.text(file.filename),
            star: file.filename_star.map(|star| self.text(star)),
            content: content.expect("file content outside the body"),
        };
        self.events.push(event);
    }

    fn filename(&mut self, name: Bytes<'b, '_>, filename: Bytes<'b, '_>) {
        let event = Event::Filename(self.text(name), self.text(filename));
        self.events.push(event);
    }

    fn part_header(&mut self, name: Bytes<'b, '_>, line: Bytes<'b, '_>) {
        let event = Event::Header(self.text(name), self.text(line));
        self.events.push(event);
    }

    fn xml_text(&mut self, text: Bytes<'b, '_>) {
        let event = Event::XmlText(self.text(text));
        self.events.push(event);
    }

    fn xml_attribute(&mut self, value: Bytes<'b, '_>) {
        let event = Event::XmlAttribute(self.text(value));
        self.events.push(event);
    }

    fn flag(&mut self, flag: Flag) {
        self.events.push(Event::Flag(flag));
    }
}

type Outcome = (Vec<Event>, Result<(), Error>);

fn run(processor: Processor, content_type: &[u8], body: &[u8], limits: &Limits) -> Outcome {
    let mut record = Record {
        body,
        events: Vec::new(),
    };
    let result = parse(processor, content_type, body, limits, &mut record);
    (record.events, result)
}

/// The form parser as its documentation says, one byte at a time.
fn plain_form(body: &[u8], limits: &Limits) -> Outcome {
    if body.len() > limits.no_files {
        return (
            vec![Event::Flag(Flag::InboundData)],
            Err(Error::NoFilesLimit),
        );
    }
    let mut pairs: Vec<&[u8]> = body.split(|&b| b == b'&').collect();
    // No pair after a last `&`, and none in an empty body.
    if pairs.last().is_some_and(|pair| pair.is_empty()) {
        pairs.pop();
    }
    let mut events = Vec::new();
    let mut bad = false;
    let mut start = 0;
    for (number, pair) in pairs.iter().enumerate() {
        let equals = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
        let value_at = pair.len().min(equals + 1);
        let (value, bad_value) = plain_text(&pair[value_at..], start + value_at);
        bad |= bad_value;
        if number < limits.arguments {
            let (name, _) = plain_text(&pair[..equals], start);
            events.push(Event::Argument(name, value));
        }
        start += pair.len() + 1;
    }
    if bad {
        events.push(Event::Flag(Flag::UrlEncoded));
    }
    if pairs.len() > limits.arguments {
        events.push(Event::Flag(Flag::ArgumentsLimit));
        return (events, Err(Error::ArgumentsLimit));
    }
    (events, Ok(()))
}

/// The decoded text, which is borrowed when nothing in it can be decoded, and whether
/// it has a `%` without two hex digits.
fn plain_text(raw: &[u8], start: usize) -> (Text, bool) {
    let mut out = Vec::new();
    let mut bad = false;
    let mut at = 0;
    while at < raw.len() {
        let digit = |n: usize| raw.get(at + n).and_then(|&b| char::from(b).to_digit(16));
        match (raw[at], digit(1), digit(2)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                at += 3;
                continue;
            }
            (b'%', ..) => {
                bad = true;
                out.push(b'%');
            }
            (b'+', ..) => out.push(b' '),
            (byte, ..) => out.push(byte),
        }
        at += 1;
    }
    let escaped = raw.iter().any(|b| matches!(b, b'%' | b'+'));
    let range = (!escaped).then_some(start..start + raw.len());
    ((out, range), bad)
}

fn arguments(events: &[Event]) -> Vec<&Event> {
    let is = |event: &&Event| matches!(event, Event::Argument(..));
    events.iter().filter(is).collect()
}

fn files(events: &[Event]) -> Vec<&Event> {
    let is = |event: &&Event| matches!(event, Event::File { .. });
    events.iter().filter(is).collect()
}

fn headers(events: &[Event]) -> Vec<&Event> {
    let is = |event: &&Event| matches!(event, Event::Header(..));
    events.iter().filter(is).collect()
}

fn has(events: &[Event], flag: Flag) -> bool {
    events.contains(&Event::Flag(flag))
}

/// What holds for all parsers: each flag once, and the limits.
fn check(limits: &Limits, (events, result): &Outcome) {
    let mut flags = Vec::new();
    for event in events {
        if let Event::Flag(flag) = event {
            assert!(!flags.contains(flag), "{flag:?} twice");
            flags.push(*flag);
        }
    }
    assert!(
        arguments(events).len() <= limits.arguments,
        "over the argument limit"
    );
    assert_eq!(
        has(events, Flag::InboundData),
        *result == Err(Error::NoFilesLimit),
        "INBOUND_DATA_ERROR"
    );
    if has(events, Flag::ArgumentsLimit) {
        assert_eq!(arguments(events).len(), limits.arguments, "cut early");
        assert!(matches!(
            result,
            Err(Error::ArgumentsLimit | Error::NoFilesLimit)
        ));
    } else {
        assert!(*result != Err(Error::ArgumentsLimit), "error without flag");
    }
}

/// What holds for a form and multipart: the flags last, and bounded work.
fn check_flat(body: &[u8], limits: &Limits, (events, _): &Outcome) {
    let flag = |event: &Event| matches!(event, Event::Flag(_));
    let mut flags = events.iter().skip_while(|&event| !flag(event));
    assert!(flags.all(flag), "an event after the flags");

    // Superlinear work shows in what is handed out. The names of the header lines are
    // copies with a limit of their own.
    let lines = body.iter().filter(|&&b| b == b'\n').count();
    let pairs = body.iter().filter(|&&b| b == b'&').count();
    assert!(
        events.len() <= 4 * lines + pairs + 32,
        "{} calls",
        events.len()
    );
    let (mut handed, mut names) = (0, 0);
    for event in events {
        handed += match event {
            Event::Argument(name, value) => name.0.len() + value.0.len(),
            Event::File {
                name,
                filename,
                star,
                content,
            } => {
                let star = star.as_ref().map_or(0, |star| star.0.len());
                name.0.len() + filename.0.len() + star + content.len()
            }
            Event::Filename(name, filename) => name.0.len() + filename.0.len(),
            Event::Header(name, line) => {
                names += name.0.len();
                line.0.len()
            }
            Event::Flag(_) => 0,
            Event::XmlText(_) | Event::XmlAttribute(_) => panic!("XML from another body"),
        };
    }
    assert!(handed <= 6 * body.len() + 64, "{handed} bytes handed out");
    let copies = if limits.no_files == usize::MAX {
        NAME_COPIES
    } else {
        limits.no_files
    };
    assert!(names <= copies, "{names} bytes of name copies");
}

/// The length of the line break at the start of `text`, 0 when there is none.
fn line_break(text: &[u8]) -> usize {
    match text {
        [b'\r', b'\n', ..] => 2,
        [b'\n', ..] => 1,
        _ => 0,
    }
}

/// What only multipart promises, against the same body without limits.
fn check_multipart(body: &[u8], limits: &Limits, outcome: &Outcome, open: &Outcome) {
    let (events, result) = outcome;
    let (all, all_result) = open;
    let found = arguments(events);
    let malformed = matches!(result, Err(Error::Multipart(_)));
    assert_eq!(
        malformed,
        matches!(all_result, Err(Error::Multipart(_))),
        "a limit changes what is malformed"
    );
    if malformed {
        assert_eq!(result, all_result);
        assert!(found.is_empty() && files(events).is_empty(), "parts");
    } else {
        assert_eq!(files(events), files(all), "files and limits");
        let kept = arguments(all);
        assert_eq!(found, kept[..kept.len().min(limits.arguments)]);
        assert_eq!(
            has(events, Flag::ArgumentsLimit),
            kept.len() > limits.arguments,
            "fields left out without the flag"
        );
        assert!(found.len() + files(events).len() <= MAX_PARTS);
    }
    let (some, every) = (headers(events), headers(all));
    assert!(every.starts_with(&some), "header lines");
    if *result != Err(Error::NoFilesLimit) && !malformed {
        assert_eq!(some, every, "header lines left out without the error");
    }

    // Fields come in the order of the body and do not overlap, and so do files.
    let (mut field, mut file) = (0, 0);
    let mut used = 0;
    for event in events {
        match event {
            Event::Argument(_, value) => {
                let range = value.1.clone().expect("a field value is borrowed");
                assert!(range.start >= field, "field order");
                field = range.end;
                used += range.len();
            }
            Event::File {
                filename,
                star,
                content,
                ..
            } => {
                assert!(content.start >= file, "file order");
                file = content.end;
                assert!(!filename.0.is_empty(), "empty file name");
                if let Some(star) = star {
                    assert!(!star.0.is_empty() && star.0 != filename.0, "filename*");
                }
            }
            Event::Header(name, line) => {
                used += name.0.len();
                // The line, its line break and the empty line when that follows.
                if let Some(range) = &line.1 {
                    let first = line_break(&body[range.end..]);
                    used += range.len() + first + line_break(&body[range.end + first..]);
                }
            }
            _ => {}
        }
    }
    if !malformed && *result != Err(Error::NoFilesLimit) {
        assert!(used <= limits.no_files, "over the no-files limit");
    }
    if *result == Err(Error::NoFilesLimit) {
        let copies: usize = every
            .iter()
            .map(|event| match event {
                Event::Header(name, _) => name.0.len(),
                _ => 0,
            })
            .sum();
        let uploaded: usize = files(events)
            .iter()
            .map(|event| match event {
                Event::File { content, .. } => content.len(),
                _ => 0,
            })
            .sum();
        let limit = limits.no_files.min(NAME_COPIES);
        assert!(body.len() - uploaded + copies > limit, "under the limit");
    }

    let strict = [
        Flag::DataBefore,
        Flag::DataAfter,
        Flag::DuplicatePartHeader,
        Flag::BoundaryQuoted,
        Flag::BoundaryWhitespace,
        Flag::HeaderFolding,
        Flag::InvalidHeaderFolding,
        Flag::LfLine,
        Flag::MissingSemicolon,
        Flag::InvalidQuoting,
        Flag::InvalidPart,
    ];
    // A missing last boundary is an error without the flag.
    let cut = ["Final boundary missing.", "No boundaries found in payload."];
    let cut = cut.map(|why| Err(Error::Multipart(why))).contains(result);
    assert_eq!(
        has(events, Flag::MultipartStrict),
        malformed && !cut || strict.iter().any(|&flag| has(events, flag)),
        "strict flag"
    );
    if has(events, Flag::CrlfLfLines) {
        assert!(has(events, Flag::LfLine), "CRLF and LF without LF");
    }
    assert!(!(has(events, Flag::UnmatchedBoundary) && has(events, Flag::UnmatchedBoundaryInPart)));
}

/// The boundary, when it needs no reading of the header.
fn plain_boundary(content_type: &[u8]) -> Option<&[u8]> {
    let boundary = content_type.strip_prefix(TYPE)?;
    let plain = |b: &u8| b.is_ascii_alphanumeric() || b"+_-.".contains(b);
    (!boundary.is_empty() && boundary.iter().all(plain)).then_some(boundary)
}

/// The exact count against the no-files limit, for a body with a plain boundary that
/// has no flag without limits: then it is boundary lines, header lines and data, and
/// all but the boundary lines, the line breaks before them and the files is counted,
/// with a copy of the part name for each header line.
fn check_count(
    content_type: &[u8],
    body: &[u8],
    limits: &Limits,
    (_, result): &Outcome,
    (all, all_result): &Outcome,
) {
    let Some(boundary) = plain_boundary(content_type) else {
        return;
    };
    let flagged = all.iter().any(|event| matches!(event, Event::Flag(_)));
    if body.is_empty() || all_result.is_err() || flagged {
        return;
    }
    let (mut uploaded, mut copies) = (0, 0);
    for event in all {
        match event {
            Event::File { content, .. } => uploaded += content.len(),
            Event::Header(name, _) => copies += name.0.len(),
            _ => {}
        }
    }
    let parts = arguments(all).len() + files(all).len();
    let delimiter = boundary.len() + 2;
    // `--b` and CR LF before each part and CR LF after it, then `--b--`.
    let last = delimiter + 2 + 2 * usize::from(body.ends_with(b"\r\n"));
    let counted = body.len() - uploaded - parts * (delimiter + 4) - last;
    let over = if limits.no_files == usize::MAX {
        copies > NAME_COPIES
    } else {
        counted + copies > limits.no_files
    };
    assert_eq!(
        *result == Err(Error::NoFilesLimit),
        over,
        "the no-files count, {counted} and {copies}"
    );
}

/// A boundary that needs no reading of the header. No line of a part starts with it, but
/// for the first one, which is always data and then flagged. Each part ends where a line
/// starts with it, without the line break before it.
fn check_split(content_type: &[u8], body: &[u8], (events, _): &Outcome) {
    let Some(boundary) = plain_boundary(content_type) else {
        return;
    };
    let delimiter = [b"--", boundary].concat();
    let line = [b"\n", &delimiter[..]].concat();
    for event in events {
        let range = match event {
            Event::Argument(_, value) => value.1.clone(),
            Event::File { content, .. } => Some(content.clone()),
            _ => None,
        };
        let Some(range) = range else { continue };
        let content = &body[range.clone()];
        assert!(
            !content.windows(line.len()).any(|w| w == line),
            "a boundary line in the data of a part"
        );
        assert!(
            !content.starts_with(&delimiter) || has(events, Flag::InvalidPart),
            "data that starts with the boundary without the flag"
        );
        let after = &body[range.end..];
        let ended = line_break(after);
        // The last boundary can take the place of the data, which is then flagged.
        assert!(
            after[ended..].starts_with(&delimiter)
                && (ended > 0 || content.is_empty() && has(events, Flag::InvalidPart)),
            "a part that does not end at a boundary"
        );
        assert!(
            !(ended == 1 && content.ends_with(b"\r")),
            "a CR of the line break in the data"
        );
    }
}

fn space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

/// The place of the quote that ends the string from `at`, or the end of the body.
fn string_end(body: &[u8], mut at: usize) -> usize {
    while at < body.len() && body[at] != b'"' {
        at += if body[at] == b'\\' { 2 } else { 1 };
    }
    at.min(body.len())
}

/// How many objects and arrays are in each other at most.
fn nesting(body: &[u8]) -> usize {
    let (mut at, mut open, mut most) = (0, 0_usize, 0);
    while at < body.len() {
        match body[at] {
            b'{' | b'[' => open += 1,
            b'}' | b']' => open = open.saturating_sub(1),
            b'"' => at = string_end(body, at + 1),
            _ => {}
        }
        most = most.max(open);
        at += 1;
    }
    most
}

/// What a JSON text that the parser accepts has in it.
#[derive(Default)]
struct Plain {
    /// The name, which is right when there is no escape in the text, and the place of
    /// the value: of a string without its quotes, and empty for `null`.
    arguments: Vec<(Vec<u8>, Range<usize>)>,
    nul: bool,
    invalid: bool,
    /// Two keys of one object are the same as they are written.
    duplicate: bool,
}

/// An open object or array.
struct Level<'b> {
    /// The length of the name outside it.
    base: usize,
    /// The index of the element, none for an object.
    index: Option<usize>,
    keys: HashSet<&'b [u8]>,
}

impl Plain {
    /// Looks at the escapes and the bytes of a string.
    fn text(&mut self, raw: &[u8]) {
        let unit = |at: usize| {
            let digits = raw.get(at..at + 6)?.strip_prefix(b"\\u")?;
            u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
        };
        self.invalid |= std::str::from_utf8(raw).is_err();
        let mut at = 0;
        while at < raw.len() {
            if raw[at] != b'\\' {
                at += 1;
                continue;
            }
            let Some(code) = unit(at) else {
                at += 2;
                continue;
            };
            at += 6;
            self.nul |= code == 0;
            match code {
                0xd800..=0xdbff if matches!(unit(at), Some(0xdc00..=0xdfff)) => at += 6,
                0xd800..=0xdfff => self.invalid = true,
                _ => {}
            }
        }
    }
}

/// A reading of a JSON text that is known to be well formed: no check of the grammar.
fn plain_json(body: &[u8]) -> Plain {
    let mut plain = Plain::default();
    let mut name = b"json".to_vec();
    let mut open: Vec<Level> = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let start = at;
        at += 1;
        match body[start] {
            byte @ (b'{' | b'[') => {
                let index = (byte == b'[').then_some(0);
                open.push(Level {
                    base: name.len(),
                    index,
                    keys: HashSet::new(),
                });
                if index.is_some() {
                    name.extend_from_slice(b".array_0");
                }
            }
            b'}' | b']' => {
                if let Some(level) = open.pop() {
                    name.truncate(level.base);
                }
            }
            b',' => {
                if let Some(level) = open.last_mut()
                    && let Some(index) = &mut level.index
                {
                    *index += 1;
                    name.truncate(level.base);
                    name.extend_from_slice(format!(".array_{index}").as_bytes());
                }
            }
            b'"' => {
                let end = string_end(body, at);
                let raw = &body[at..end];
                plain.text(raw);
                at = end + 1;
                let after = body.iter().skip(at).find(|&&b| !space(b));
                match open.last_mut() {
                    Some(level) if after == Some(&b':') => {
                        plain.duplicate |= !level.keys.insert(raw);
                        name.truncate(level.base);
                        name.push(b'.');
                        name.extend_from_slice(if raw.is_empty() { b"empty-key" } else { raw });
                    }
                    _ => plain.arguments.push((name.clone(), start + 1..end)),
                }
            }
            b':' => {}
            byte if space(byte) => {}
            byte => {
                let ends = |&b: &u8| space(b) || matches!(b, b',' | b']' | b'}');
                at = start
                    + body[start..]
                        .iter()
                        .position(ends)
                        .unwrap_or(body.len() - start);
                let end = if byte == b'n' { start } else { at };
                plain.arguments.push((name.clone(), start..end));
            }
        }
    }
    plain
}

/// The bytes of an argument that count against the limit for built bytes.
fn built(argument: &Event) -> usize {
    match argument {
        Event::Argument(name, value) => {
            name.0.len() + value.1.as_ref().map_or(value.0.len(), |_| 0)
        }
        _ => 0,
    }
}

/// What JSON promises, against the same body without limits and, when the parser takes
/// it, a plain reading.
fn check_json(body: &[u8], limits: &Limits, outcome: &Outcome, open: &Outcome) {
    let (events, result) = outcome;
    let (all, all_result) = open;
    if body.len() > limits.no_files {
        assert_eq!(
            *events,
            [Event::Flag(Flag::InboundData)],
            "a body too large"
        );
        return;
    }
    assert!(*result != Err(Error::NoFilesLimit), "under the limit");
    let (found, kept) = (arguments(events), arguments(all));
    assert!(kept.starts_with(&found), "a limit changes an argument");
    let deep = has(events, Flag::DepthLimit);
    let long = has(events, Flag::BuiltLimit);
    let many = has(events, Flag::ArgumentsLimit);
    assert_eq!(deep, *result == Err(TOO_DEEP), "depth flag");
    assert_eq!(long, *result == Err(Error::BuiltLimit), "built flag");
    if deep {
        assert!(nesting(body) > limits.depth, "within the depth limit");
    }
    let used: usize = found.iter().map(|&event| built(event)).sum();
    assert!(used <= limits.built, "over the limit for built bytes");
    // The run without limits still has the one for built bytes, at its default.
    let next = kept.get(found.len());
    if long || many {
        assert!(
            next.is_some() || has(all, Flag::BuiltLimit),
            "nothing left out"
        );
    }
    if long && let Some(&next) = next {
        assert!(used + built(next) > limits.built, "cut early");
    }
    if deep || long || many {
        for event in events {
            if let Event::Flag(flag) = event {
                let limit = [Flag::DepthLimit, Flag::BuiltLimit, Flag::ArgumentsLimit];
                assert!(
                    limit.contains(flag) || has(all, *flag),
                    "{flag:?} from a limit"
                );
            }
        }
    } else {
        assert!(outcome == open, "cut without a flag: {all_result:?}");
    }
    if result.is_err() || body.is_empty() {
        return;
    }

    let plain = plain_json(body);
    assert!(nesting(body) <= limits.depth, "over the depth limit");
    assert_eq!(found.len(), plain.arguments.len(), "arguments");
    let escapes = body.contains(&b'\\');
    for (event, (name, range)) in found.iter().zip(&plain.arguments) {
        let Event::Argument(found_name, value) = event else {
            unreachable!("only arguments are kept");
        };
        if body[range.clone()].contains(&b'\\') {
            assert!(value.1.is_none(), "an escape in a borrowed value");
        } else {
            assert_eq!(value.1.as_ref(), Some(range), "the place of a value");
        }
        if !escapes {
            assert_eq!(&found_name.0, name, "a name");
        }
    }
    assert_eq!(has(events, Flag::JsonNul), plain.nul, "NUL flag");
    assert_eq!(
        has(events, Flag::JsonInvalidText),
        plain.invalid,
        "text flag"
    );
    let duplicate = has(events, Flag::JsonDuplicateKey);
    assert!(
        duplicate || !plain.duplicate,
        "a duplicate key without the flag"
    );
    // Keys that differ only in how they are written need an escape.
    assert!(escapes || plain.duplicate || !duplicate, "no duplicate key");
}

fn attribute_values(events: &[Event]) -> Vec<&Event> {
    let is = |event: &&Event| matches!(event, Event::XmlAttribute(_));
    events.iter().filter(is).collect()
}

/// The bytes of XML values that are not a part of the body.
fn xml_built(events: &[Event]) -> usize {
    events
        .iter()
        .map(|event| match event {
            Event::XmlText(value) | Event::XmlAttribute(value) if value.1.is_none() => {
                value.0.len()
            }
            _ => 0,
        })
        .sum()
}

fn find(text: &[u8], wanted: &[u8]) -> Option<usize> {
    text.windows(wanted.len()).position(|w| w == wanted)
}

/// Markup from left to right, as far as a plain reading needs it.
#[derive(Clone, Copy)]
struct Reading<'b>(&'b [u8]);

impl<'b> Reading<'b> {
    fn eat(&mut self, start: &[u8]) -> bool {
        let rest = self.0.strip_prefix(start);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    fn take(&mut self, len: usize) -> &'b [u8] {
        let (head, tail) = self.0.split_at(len.min(self.0.len()));
        self.0 = tail;
        head
    }

    fn while_is(&mut self, is: impl Fn(u8) -> bool) -> &'b [u8] {
        let len = self.0.iter().position(|&b| !is(b));
        self.take(len.unwrap_or(self.0.len()))
    }

    fn blanks(&mut self) -> bool {
        !self.while_is(|b| b" \t\r\n".contains(&b)).is_empty()
    }

    /// What is before `end`, which is taken too.
    fn until(&mut self, end: &[u8]) -> Option<&'b [u8]> {
        let head = self.take(find(self.0, end)?);
        self.take(end.len());
        Some(head)
    }

    fn quoted(&mut self) -> Option<&'b [u8]> {
        let quote = *self.0.first().filter(|&&b| b == b'"' || b == b'\'')?;
        self.take(1);
        self.until(&[quote])
    }

    /// `name = "value"`
    fn pair(&mut self) -> Option<(&'b [u8], &'b [u8])> {
        let name = self.while_is(|b| !b" \t\r\n=/>".contains(&b));
        self.blanks();
        if name.is_empty() || !self.eat(b"=") {
            return None;
        }
        self.blanks();
        Some((name, self.quoted()?))
    }
}

/// The flag that the start of a document must set, told without the parser. `None` also
/// when this cannot say: it reads only a plain way to write the prolog.
fn plain_prolog(body: &[u8]) -> Option<Flag> {
    let marked = body.starts_with(b"\xef\xbb\xbf");
    let mut at = Reading(&body[if marked { 3 } else { 0 }..]);
    let wide: [&[u8]; 5] = [b"\xff\xfe", b"\xfe\xff", b"<\0", b"\0", b"\x4c\x6f\xa7\x94"];
    if wide.iter().any(|start| at.0.starts_with(start)) {
        return Some(Flag::XmlEncoding);
    }
    let mut after = at;
    if after.eat(b"<?xml") && after.blanks() {
        at = after;
        let mut declaration = Reading(at.until(b"?>")?);
        if !declaration.0.is_ascii() {
            return None;
        }
        let (name, version) = declaration.pair()?;
        if name != b"version" {
            return None;
        }
        if version != b"1.0" {
            return Some(Flag::XmlVersion);
        }
        let mut gap = declaration.blanks();
        if gap && declaration.0.starts_with(b"encoding") {
            let (name, value) = declaration.pair()?;
            if name != b"encoding" {
                return None;
            }
            let other: [&str; 10] = [
                "UTF-16",
                "UTF-16LE",
                "UTF-32",
                "UCS-4",
                "UTF-7",
                "IBM037",
                "SHIFT_JIS",
                "ISO-2022-JP",
                "BIG5",
                "GB18030",
            ];
            let ascii: [&str; 4] = ["UTF-8", "US-ASCII", "ISO-8859-1", "WINDOWS-1252"];
            let is = |name: &&str| value.eq_ignore_ascii_case(name.as_bytes());
            if other.iter().any(is) || marked && ascii[1..].iter().any(is) {
                return Some(Flag::XmlEncoding);
            }
            if !ascii.iter().any(is) {
                return None;
            }
            gap = declaration.blanks();
        }
        if gap && declaration.0.starts_with(b"standalone") {
            let (name, value) = declaration.pair()?;
            if name != b"standalone" || !matches!(value, b"yes" | b"no") {
                return None;
            }
            declaration.blanks();
        }
        if !declaration.0.is_empty() {
            return None;
        }
    }
    // The parser reads up to the first byte that cannot be in the document.
    let fine = |&b: &u8| matches!(b, b'\t' | b'\n' | b'\r' | b' '..=0x7e);
    let end = at.0.iter().position(|b| !fine(b)).unwrap_or(at.0.len());
    at.0 = &at.0[..end];
    let word = |name: &[u8]| {
        name.first().is_some_and(u8::is_ascii_alphabetic)
            && name.iter().all(u8::is_ascii_alphanumeric)
    };
    loop {
        at.blanks();
        if at.eat(b"<!--") {
            let comment = at.until(b"-->")?;
            if find(comment, b"--").is_some() || comment.ends_with(b"-") {
                return None;
            }
        } else if at.eat(b"<?") {
            let mut inside = Reading(at.until(b"?>")?);
            let target = inside.while_is(|b| b.is_ascii_alphanumeric());
            if !word(target) || target.eq_ignore_ascii_case(b"xml") {
                return None;
            }
            if !inside.0.is_empty() && !inside.blanks() {
                return None;
            }
        } else {
            break;
        }
    }
    if !(at.eat(b"<!DOCTYPE") && at.blanks()) {
        return None;
    }
    let root = at.while_is(|b| b.is_ascii_alphanumeric());
    if !word(root) {
        return None;
    }
    let mut gap = at.blanks();
    if at.eat(b"[") {
        return Some(Flag::XmlInternalDtd);
    }
    let system = gap && at.eat(b"SYSTEM");
    let public = !system && gap && at.eat(b"PUBLIC");
    if public && !(at.blanks() && at.quoted()?.iter().all(u8::is_ascii_alphanumeric)) {
        return None;
    }
    if !(system || public) {
        return None;
    }
    gap = at.blanks();
    let id = at.quoted()?;
    if !gap
        || !id
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"./:_-".contains(&b))
    {
        return None;
    }
    at.blanks();
    if at.eat(b"[") {
        return Some(Flag::XmlInternalDtd);
    }
    at.eat(b">").then_some(Flag::XmlExternalDtd)
}

/// One value of a document: the pieces of it that the document has as they are, and the
/// ones that an XML rule made.
#[derive(Default)]
struct Value {
    bytes: Vec<u8>,
    pieces: usize,
    /// The place of the only piece, while it is one of the document.
    place: Option<Range<usize>>,
}

impl Value {
    fn add(&mut self, piece: &[u8], place: Option<Range<usize>>) {
        if piece.is_empty() {
            return;
        }
        self.place = if self.pieces == 0 { place } else { None };
        self.pieces += 1;
        self.bytes.extend_from_slice(piece);
    }
}

/// What a document that the parser accepts has in it.
#[derive(Default)]
struct Document {
    attributes: Vec<Value>,
    text: Value,
    /// How many elements are in each other at most.
    levels: usize,
    external: bool,
    /// Not to be compared: the bytes need a decoder, or a namespace declaration cannot
    /// be told from a name outside ASCII.
    unsure: bool,
}

/// How the bytes of an accepted document become characters.
#[derive(Clone, Copy)]
struct Source<'b> {
    body: &'b [u8],
    latin1: bool,
}

impl Source<'_> {
    /// A run of the document as a value has it, and its place when that is in the body.
    fn run(&self, run: &[u8], value: &mut Value) {
        if self.latin1 {
            let text: String = run.iter().map(|&b| char::from(b)).collect();
            value.add(text.as_bytes(), None);
        } else {
            let place = Bytes::Body(run).range_in(self.body);
            value.add(run, place);
        }
    }

    /// Character data: line ends and, when `markup` says so, references.
    fn character_data(&self, raw: &[u8], markup: bool, value: &mut Value) {
        let mut at = Reading(raw);
        while !at.0.is_empty() {
            let run = at.while_is(|b| b != b'\r' && !(markup && b == b'&'));
            self.run(run, value);
            if at.eat(b"\r") {
                at.eat(b"\n");
                value.add(b"\n", None);
            } else if at.eat(b"&") {
                let name = at.until(b";").unwrap_or_default();
                if let Some(c) = plain_reference(name) {
                    value.add(c.encode_utf8(&mut [0; 4]).as_bytes(), None);
                }
            }
        }
    }

    /// An attribute value: white space becomes a space, references become characters.
    fn attribute(&self, raw: &[u8]) -> Value {
        let mut value = Value::default();
        if raw.iter().all(|&b| b >= b' ' && b != b'&') {
            self.run(raw, &mut value);
            if raw.is_empty() && !self.latin1 {
                value.place = Bytes::Body(raw).range_in(self.body);
            }
            return value;
        }
        let mut at = Reading(raw);
        while !at.0.is_empty() {
            let run = at.while_is(|b| b >= b' ' && b != b'&');
            self.run(run, &mut value);
            if at.eat(b"&") {
                let name = at.until(b";").unwrap_or_default();
                if let Some(c) = plain_reference(name) {
                    value.add(c.encode_utf8(&mut [0; 4]).as_bytes(), None);
                }
            } else if !at.0.is_empty() {
                if !at.eat(b"\r\n") {
                    at.take(1);
                }
                value.add(b" ", None);
            }
        }
        value.place = None;
        value
    }
}

/// `None` for an entity that only an external DTD can have.
fn plain_reference(name: &[u8]) -> Option<char> {
    let name = std::str::from_utf8(name).ok()?;
    if let Some(number) = name.strip_prefix('#') {
        let (digits, radix) = match number.strip_prefix('x') {
            Some(digits) => (digits, 16),
            None => (number, 10),
        };
        return char::from_u32(u32::from_str_radix(digits, radix).ok()?);
    }
    let known = [
        ("lt", '<'),
        ("gt", '>'),
        ("amp", '&'),
        ("quot", '"'),
        ("apos", '\''),
    ];
    known
        .iter()
        .find(|known| known.0 == name)
        .map(|known| known.1)
}

/// A reading of a document that the parser accepts. `None` when the markup is not
/// complete or something is outside the root element; no other check of the grammar.
fn plain_xml(body: &[u8]) -> Option<Document> {
    let marked = body.starts_with(b"\xef\xbb\xbf");
    let mut at = Reading(&body[if marked { 3 } else { 0 }..]);
    let mut latin1 = false;
    let mut document = Document::default();
    let mut after = at;
    if after.eat(b"<?xml") && after.blanks() {
        at = after;
        let mut declaration = Reading(at.until(b"?>")?);
        while let Some((name, value)) = declaration.pair() {
            if name == b"encoding" && !body.is_ascii() {
                latin1 = value.eq_ignore_ascii_case(b"ISO-8859-1");
                if !latin1 && !value.eq_ignore_ascii_case(b"UTF-8") {
                    document.unsure = true;
                    return Some(document);
                }
            }
            declaration.blanks();
        }
    }
    let source = Source { body, latin1 };
    let mut depth = 0_usize;
    while !at.0.is_empty() {
        if at.eat(b"<!--") {
            at.until(b"-->")?;
        } else if at.eat(b"<![CDATA[") {
            let data = at.until(b"]]>")?;
            source.character_data(data, false, &mut document.text);
        } else if at.eat(b"<!DOCTYPE") {
            at.blanks();
            at.while_is(|b| !b" \t\r\n>".contains(&b));
            at.blanks();
            document.external = at.0.starts_with(b"SYSTEM") || at.0.starts_with(b"PUBLIC");
            while !at.eat(b">") {
                if at.quoted().is_none() && at.take(1).is_empty() {
                    return None;
                }
            }
        } else if at.eat(b"<?") {
            at.until(b"?>")?;
        } else if at.eat(b"</") {
            at.until(b">")?;
            depth = depth.checked_sub(1)?;
        } else if at.eat(b"<") {
            document.levels = document.levels.max(depth + 1);
            at.while_is(|b| !b" \t\r\n/>".contains(&b));
            loop {
                at.blanks();
                if at.eat(b"/>") {
                    break;
                }
                if at.eat(b">") {
                    depth += 1;
                    break;
                }
                let (name, value) = at.pair()?;
                let prefix = name.strip_prefix(b"xmlns:").filter(|p| !p.contains(&b':'));
                let first = prefix.and_then(|p| p.first());
                document.unsure |= first.is_some_and(|b| !b.is_ascii());
                let namespace = name == b"xmlns"
                    || first.is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_');
                if !namespace {
                    document.attributes.push(source.attribute(value));
                }
            }
        } else {
            let data = at.while_is(|b| b != b'<');
            if depth > 0 {
                source.character_data(data, true, &mut document.text);
            } else if !data.iter().all(|b| b" \t\r\n".contains(b)) {
                return None;
            }
        }
    }
    (depth == 0).then_some(document)
}

/// The most start tags that can be in each other: an upper bound for any bytes.
fn start_tags(body: &[u8]) -> usize {
    let start = |w: &&[u8]| w[0] == b'<' && !b"/!?".contains(&w[1]);
    body.windows(2).filter(start).count()
}

/// What XML promises. `open` is the same body without limits.
fn check_xml(body: &[u8], limits: &Limits, outcome: &Outcome, open: &Outcome) {
    let none = Limits {
        arguments: usize::MAX,
        no_files: usize::MAX,
        depth: usize::MAX,
        built: usize::MAX,
        xml_attributes: usize::MAX,
    };
    let (all, all_result) = open;

    // Each flag and its error, and no events that XML does not have.
    for (events, result) in [outcome, open] {
        for (flag, error) in [
            (Flag::InboundData, Error::NoFilesLimit),
            (Flag::DepthLimit, XML_DEEP),
            (Flag::XmlAttributesLimit, XML_MANY),
            (Flag::BuiltLimit, Error::BuiltLimit),
            (Flag::XmlVersion, XML_VERSION),
            (Flag::XmlEncoding, XML_ENCODING),
            (Flag::XmlInternalDtd, XML_DTD),
        ] {
            assert_eq!(has(events, flag), *result == Err(error), "{flag:?}");
        }
        let mut text = false;
        for event in events {
            match event {
                Event::XmlText(_) => {
                    assert!(!text, "text twice");
                    text = true;
                }
                Event::XmlAttribute(_) => assert!(!text, "an attribute after the text"),
                Event::Flag(_) => {}
                _ => panic!("not of XML: {event:?}"),
            }
        }
    }

    // What is handed out: Latin-1 doubles a byte, other decoders can make three of one.
    let mut handed = 0;
    for event in all {
        if let Event::XmlText(value) | Event::XmlAttribute(value) = event {
            handed += value.0.len();
        }
    }
    let declared = find(body, b"encoding").is_some();
    let factor = if declared { 3 } else { 1 };
    assert!(handed <= factor * body.len(), "{handed} bytes handed out");
    assert!(
        attribute_values(all).len() <= body.len() / 5,
        "too many attributes"
    );

    // What the prolog must be told of.
    if let Some(flag) = plain_prolog(body) {
        assert!(has(all, flag), "no {flag:?}: {all:?} {all_result:?}");
        if flag != Flag::XmlExternalDtd {
            assert_eq!(all.len(), 1, "a document that is not read");
        }
    }
    if has(all, Flag::DepthLimit) {
        assert!(start_tags(body) > DEEPEST, "within the depth limit");
    }

    let accepted = all_result.is_ok();
    let plain = accepted.then(|| plain_xml(body).expect("accepted, but not complete"));
    let plain = plain.filter(|plain| !plain.unsure);
    if let Some(plain) = &plain {
        assert!(plain.levels <= DEEPEST, "over the deepest nesting");
        let mut expected = Vec::new();
        if plain.external {
            expected.push(Event::Flag(Flag::XmlExternalDtd));
        }
        let owned = |value: &Value| (value.bytes.clone(), value.place.clone());
        expected.extend(
            plain
                .attributes
                .iter()
                .map(|v| Event::XmlAttribute(owned(v))),
        );
        expected.push(Event::XmlText(owned(&plain.text)));
        assert_eq!(*all, expected, "differs from the plain reading");
    }

    // Each limit alone, against the run without limits.
    let alone = |limits: Limits| run(Processor::Xml, b"text/xml", body, &limits);
    let size = alone(Limits {
        no_files: limits.no_files,
        ..none
    });
    if body.len() > limits.no_files {
        assert_eq!(size.0, [Event::Flag(Flag::InboundData)], "a body too large");
    } else {
        assert!(size == *open, "under the size limit");
    }

    let arguments = alone(Limits {
        arguments: limits.arguments,
        ..none
    });
    assert!(arguments == *open, "XML has no arguments");

    let attributes = alone(Limits {
        xml_attributes: limits.xml_attributes,
        ..none
    });
    let found = attribute_values(&attributes.0);
    if has(&attributes.0, Flag::XmlAttributesLimit) {
        assert_eq!(found.len(), limits.xml_attributes, "cut early or late");
        // With an error the parser may not have come so far without the limit.
        if let Some(plain) = &plain {
            assert!(
                plain.attributes.len() > limits.xml_attributes,
                "attributes within the limit"
            );
            assert_eq!(found, attribute_values(all)[..found.len()]);
        }
    } else {
        assert!(found.len() <= limits.xml_attributes, "over the limit");
        assert!(attributes == *open, "cut without the attribute flag");
    }

    let depth = alone(Limits {
        depth: limits.depth,
        ..none
    });
    let deepest = limits.depth.min(DEEPEST);
    let deep = has(&depth.0, Flag::DepthLimit);
    if deep {
        assert!(start_tags(body) > deepest, "within the depth limit");
    } else {
        assert!(depth == *open, "cut without the depth flag");
    }
    if let Some(plain) = &plain {
        assert_eq!(deep, plain.levels > deepest, "the depth limit");
    }

    let built = alone(Limits {
        built: limits.built,
        ..none
    });
    let long = has(&built.0, Flag::BuiltLimit);
    assert_eq!(
        long,
        xml_built(all) > limits.built,
        "the limit for built bytes"
    );
    assert!(
        xml_built(&built.0) <= limits.built,
        "over the limit for built bytes"
    );
    if !long {
        assert!(built == *open, "cut without the built flag");
    }

    // All limits at once.
    let limited = [
        Flag::InboundData,
        Flag::DepthLimit,
        Flag::XmlAttributesLimit,
        Flag::BuiltLimit,
    ];
    if !limited.iter().any(|&flag| has(&outcome.0, flag)) {
        assert!(outcome == open, "cut without a flag");
    }
    assert!(attribute_values(&outcome.0).len() <= limits.xml_attributes);
    assert!(xml_built(&outcome.0) <= limits.built);
}

fn limit(byte: u8) -> usize {
    match byte {
        b'-' => usize::MAX,
        _ => usize::from(byte.wrapping_sub(b'0')),
    }
}

fuzz_target!(|data: &[u8]| {
    let [kind, arguments_byte, no_files_byte, rest @ ..] = data else {
        return;
    };
    let mut limits = Limits {
        arguments: limit(*arguments_byte),
        no_files: match no_files_byte {
            b'=' => Limits::default().no_files,
            &byte => limit(byte),
        },
        ..Limits::default()
    };
    let (processor, content_type, body) = if *kind == b'j' {
        let [depth, built_bytes, body @ ..] = rest else {
            return;
        };
        if *depth != b'=' {
            limits.depth = limit(*depth);
        }
        if *built_bytes != b'=' {
            limits.built = usize::from(built_bytes.wrapping_sub(b'0'));
        }
        (Processor::Json, Vec::new(), body)
    } else if *kind == b'x' {
        let [depth, built_bytes, attributes, body @ ..] = rest else {
            return;
        };
        if *depth != b'=' {
            limits.depth = limit(*depth);
        }
        if *built_bytes != b'=' {
            limits.built = usize::from(built_bytes.wrapping_sub(b'0'));
        }
        if *attributes != b'=' {
            limits.xml_attributes = limit(*attributes);
        }
        (Processor::Xml, b"text/xml".to_vec(), body)
    } else if kind % 2 == 0 {
        (Processor::Form, Vec::new(), rest)
    } else {
        let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let line = &rest[..end];
        let content_type = match line.strip_prefix(b"=") {
            Some(boundary) => [TYPE, boundary].concat(),
            None => line.to_vec(),
        };
        let body = &rest[rest.len().min(end + 1)..];
        (Processor::Multipart, content_type, body)
    };

    let outcome = run(processor, &content_type, body, &limits);
    check(&limits, &outcome);
    assert!(
        run(processor, &content_type, body, &limits) == outcome,
        "second call"
    );
    // At other places of a larger buffer, between bytes that a parser would act on.
    let around = [
        b"%41+=&\r\n--",
        content_type.strip_prefix(TYPE).unwrap_or(b"b"),
        b"--\r\n\\u0000\"]}]]></a>",
    ]
    .concat();
    for offset in [1, 15, 2 + body.len() % 29] {
        let mut larger: Vec<u8> = around.iter().copied().cycle().take(offset).collect();
        larger.extend_from_slice(body);
        larger.extend_from_slice(&around);
        let moved = &larger[offset..offset + body.len()];
        assert!(
            run(processor, &content_type, moved, &limits) == outcome,
            "moved to {offset}"
        );
    }

    // In pieces, as a body arrives: the same bytes, so the same events.
    let first = body.len() * usize::from(*arguments_byte) / 256;
    let second = first + (body.len() - first) / 2;
    let pieces = [&body[..first], &body[first..second], &body[second..]];
    let (joined, cut) = gather(&pieces, usize::MAX);
    assert!(!cut && *joined == *body, "gathered");
    assert!(
        run(processor, &content_type, &joined, &limits) == outcome,
        "in pieces"
    );
    let (short, cut) = gather(&pieces, limits.no_files);
    assert_eq!(cut, body.len() > limits.no_files, "gathered over the limit");
    assert!(
        *short == body[..body.len().min(limits.no_files)],
        "a gathered start"
    );

    match processor {
        Processor::Form => {
            check_flat(body, &limits, &outcome);
            assert!(
                outcome == plain_form(body, &limits),
                "differs from the plain version"
            );
        }
        Processor::Json => {
            let open = Limits {
                arguments: usize::MAX,
                no_files: usize::MAX,
                depth: usize::MAX,
                ..Limits::default()
            };
            let open = run(processor, &content_type, body, &open);
            check_json(body, &limits, &outcome, &open);
        }
        Processor::Xml => {
            let open = Limits {
                arguments: usize::MAX,
                no_files: usize::MAX,
                depth: usize::MAX,
                built: usize::MAX,
                xml_attributes: usize::MAX,
            };
            let open = run(processor, &content_type, body, &open);
            check_xml(body, &limits, &outcome, &open);
        }
        Processor::Multipart => {
            check_flat(body, &limits, &outcome);
            let open = Limits {
                arguments: usize::MAX,
                no_files: usize::MAX,
                ..Limits::default()
            };
            let open = run(processor, &content_type, body, &open);
            check_multipart(body, &limits, &outcome, &open);
            check_count(&content_type, body, &limits, &outcome, &open);
            check_split(&content_type, body, &outcome);
        }
    }
});
