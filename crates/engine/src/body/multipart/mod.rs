// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! multipart/form-data: parts between boundary lines, each with its own headers.
//!
//! Backends read a malformed body in different ways, so most of what is unusual sets a
//! flag. 3.0.19 reads a body through a buffer of 4096 bytes; this parser searches the
//! whole body for the boundary, and uses the buffer size only where it can be seen
//! from outside.

use std::borrow::Cow;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};

use memchr::{memchr, memchr2, memmem, memrchr};

use super::{Bytes, Error, File, Flag, Limits, Sink, starts_with_ignore_case};
use disposition::Disposition;

mod boundary;
mod disposition;

pub(super) const TYPE: &[u8] = b"multipart/form-data";

/// The buffer of 3.0.19. A header line has to be shorter, line break included.
const BUFFER: usize = 4096;

/// The most parts a body can have. 3.0.19 has no limit for file parts.
pub const MAX_PARTS: usize = 10_000;

/// The most bytes of header lines, line breaks included, that a part can have.
pub const MAX_PART_HEADERS: usize = 65_536;

/// Each header line is reported with the name of its part. Without a limit for the
/// body this one keeps the copies that the caller makes of it small.
const NAME_COPIES: usize = 1_048_576;

/// The text of an [`Error::Multipart`].
type Malformed = &'static str;

/// Reports arguments and files when the whole body has been read, none of them when
/// it is malformed. File names are reported when the headers of a part end, header
/// lines when the part ends. Fields after the first `limits.arguments` are left out,
/// with a flag and an error.
pub fn parse<'b>(
    content_type: &[u8],
    body: &'b [u8],
    limits: &Limits,
    sink: &mut impl Sink<'b>,
) -> Result<(), Error> {
    let mut flags = Flags::default();
    let mut found = Found::default();
    let result = match boundary::find(content_type, &mut flags) {
        Err(why) => Err(Stop::Malformed(why)),
        Ok(_) if body.is_empty() => Ok(()),
        Ok(boundary) => {
            let line = [b"--", boundary].concat();
            let mut parser = Parser {
                body,
                text: &body[..complete_buffers(body)],
                boundary: &line,
                search: memmem::Finder::new(&line),
                dashes: memmem::Finder::new(b"\n--"),
                next: None,
                in_body: false,
                unmatched: Unmatched::default(),
                flags: &mut flags,
                limits,
                found: &mut found,
                sink,
            };
            let result = parser.run();
            match parser.unmatched {
                Unmatched::No => {}
                Unmatched::Yes | Unmatched::BeforeFirst => flags.set(Flag::UnmatchedBoundary),
                Unmatched::InPart => flags.set(Flag::UnmatchedBoundaryInPart),
            }
            result
        }
    };

    if flags.has(Flag::LfLine) && found.crlf_line {
        flags.set(Flag::CrlfLfLines);
    }
    if matches!(result, Err(Stop::Malformed(_))) || STRICT.iter().any(|&flag| flags.has(flag)) {
        flags.set(Flag::MultipartStrict);
    }
    let result = match result {
        Err(Stop::Malformed(why)) => Err(Error::Multipart(why)),
        Err(Stop::Incomplete(why)) => Err(Error::Multipart(why)),
        Ok(()) => {
            for part in &found.parts {
                part.report(sink);
            }
            if found.over_arguments {
                flags.set(Flag::ArgumentsLimit);
            }
            if found.no_files > limits.no_files || found.name_copies > NAME_COPIES {
                flags.set(Flag::InboundData);
                Err(Error::NoFilesLimit)
            } else if found.over_arguments {
                Err(Error::ArgumentsLimit)
            } else {
                Ok(())
            }
        }
    };
    flags.report(sink);
    result
}

/// Why the parser stopped before the end of the last part.
enum Stop {
    Malformed(Malformed),
    /// The last boundary is missing. No flag tells this in 3.0.19, only the error.
    Incomplete(Malformed),
}

impl From<Malformed> for Stop {
    fn from(why: Malformed) -> Self {
        Stop::Malformed(why)
    }
}

/// One bit for each [`Flag`].
#[derive(Default)]
struct Flags(u32);

/// The flags this parser can set.
const ALL: [Flag; 18] = [
    Flag::InboundData,
    Flag::ArgumentsLimit,
    Flag::MultipartStrict,
    Flag::DataBefore,
    Flag::DataAfter,
    Flag::DuplicatePartHeader,
    Flag::BoundaryQuoted,
    Flag::BoundaryWhitespace,
    Flag::HeaderFolding,
    Flag::InvalidHeaderFolding,
    Flag::LfLine,
    Flag::CrlfLfLines,
    Flag::MissingSemicolon,
    Flag::InvalidQuoting,
    Flag::InvalidPart,
    Flag::UnmatchedBoundary,
    Flag::UnmatchedBoundaryInPart,
    Flag::FilenameMismatch,
];

/// The flags that are also MULTIPART_STRICT_ERROR.
const STRICT: [Flag; 11] = [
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

impl Flags {
    fn set(&mut self, flag: Flag) {
        self.0 |= 1 << flag as u8;
    }

    fn has(&self, flag: Flag) -> bool {
        self.0 & 1 << flag as u8 != 0
    }

    fn report<'b>(&self, sink: &mut impl Sink<'b>) {
        for flag in ALL {
            if self.has(flag) {
                sink.flag(flag);
            }
        }
    }
}

/// MULTIPART_UNMATCHED_BOUNDARY
#[derive(Default, PartialEq, Eq)]
enum Unmatched {
    #[default]
    No,
    Yes,
    /// Before the first boundary line. Later ones do not change that.
    BeforeFirst,
    /// A boundary line came after it: likely data that looks like one.
    InPart,
}

/// What the parser keeps until the end of the body.
#[derive(Default)]
struct Found<'b> {
    parts: Vec<Part<'b>>,
    fields: usize,
    over_arguments: bool,
    /// Bytes of header lines, fields and name copies, for `Limits::no_files`.
    no_files: usize,
    /// Bytes of name copies when there is no such limit.
    name_copies: usize,
    crlf_line: bool,
}

struct Part<'b> {
    name: Cow<'b, [u8]>,
    content: &'b [u8],
    /// Only a part with a file name that is not empty is a file.
    file: Option<Box<FileNames<'b>>>,
}

struct FileNames<'b> {
    filename: Cow<'b, [u8]>,
    /// Not empty, and another name.
    star: Option<Cow<'b, [u8]>>,
}

impl<'b> Part<'b> {
    fn report(&self, sink: &mut impl Sink<'b>) {
        let name = bytes(&self.name);
        match &self.file {
            None => sink.argument(name, Bytes::Body(self.content)),
            Some(file) => sink.file(File {
                name,
                filename: bytes(&file.filename),
                filename_star: file.star.as_ref().map(bytes),
                content: self.content,
            }),
        }
    }
}

fn bytes<'b, 't>(text: &'t Cow<'b, [u8]>) -> Bytes<'b, 't> {
    match text {
        Cow::Borrowed(text) => Bytes::Body(text),
        Cow::Owned(text) => Bytes::Built(text),
    }
}

/// How much of the body 3.0.19 looks at: it leaves out a last line without a line
/// break, but not the full buffers of it.
fn complete_buffers(body: &[u8]) -> usize {
    let mut end = memrchr(b'\n', body).map_or(0, |at| at + 1);
    while let Some(buffer) = body.get(end..end + BUFFER) {
        // A CR waits for the next buffer.
        end += BUFFER - usize::from(buffer[BUFFER - 1] == b'\r');
    }
    end
}

/// White space for `isspace` of C.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t'..=b'\r')
}

/// A boundary line.
struct Boundary {
    start: usize,
    /// After the line break.
    end: usize,
    last: bool,
}

struct Parser<'b, 'a, S> {
    body: &'b [u8],
    /// The part of `body` from [`complete_buffers`].
    text: &'b [u8],
    /// "--" and the boundary.
    boundary: &'a [u8],
    search: memmem::Finder<'a>,
    dashes: memmem::Finder<'a>,
    /// The first `boundary` in `text` from the last place a search started, or the end
    /// of `text`. So every byte is searched once.
    next: Option<usize>,
    /// The first boundary line is behind us.
    in_body: bool,
    unmatched: Unmatched,
    flags: &'a mut Flags,
    limits: &'a Limits,
    found: &'a mut Found<'b>,
    sink: &'a mut S,
}

impl<'b, S: Sink<'b>> Parser<'b, '_, S> {
    fn run(&mut self) -> Result<(), Stop> {
        let mut line = self.boundary_line(0)?;
        let first = line.as_ref().map_or(self.text.len(), |line| line.start);
        if first > 0 {
            self.flags.set(Flag::DataBefore);
        }
        let mut parts = 0;
        // Used for one part after the other, to allocate once.
        let mut headers = Headers::default();
        while let Some(Boundary { end, last, .. }) = line {
            if last {
                if end < self.body.len() {
                    self.flags.set(Flag::DataAfter);
                }
                return Ok(());
            }
            if parts == MAX_PARTS {
                self.flags.set(Flag::InvalidPart);
                return Err(Stop::Malformed("Too many parts."));
            }
            parts += 1;
            self.in_body = true;
            headers.clear();
            let Some(start) = self.headers(end, &mut headers)? else {
                // The body ends in the headers, so there is no name yet.
                return self.at_end(&mut headers, end..end);
            };
            line = self.boundary_line(start)?;
            match &line {
                None => return self.at_end(&mut headers, start..self.text.len()),
                Some(line) => self.part(&mut headers, &self.text[start..line.start]),
            }
        }
        Err(Stop::Incomplete("No boundaries found in payload."))
    }

    /// The first boundary at `from` or after it, wherever it is in a line; the end of
    /// the text when there is none.
    fn next(&mut self, from: usize) -> usize {
        if let Some(next) = self.next
            && next >= from
        {
            return next;
        }
        let text = &self.text[from..];
        let next = from + self.search.find(text).unwrap_or(text.len());
        self.next = Some(next);
        next
    }

    /// The next boundary line from the start of a line, and all that looks like one
    /// before it. In a part the first line is always data.
    fn boundary_line(&mut self, from: usize) -> Result<Option<Boundary>, Malformed> {
        let mut at = from;
        loop {
            let start = self.next(at);
            self.dash_lines(at, start)
                .inspect_err(|&(line, _)| self.before_error(line))
                .map_err(|(_, why)| why)?;
            if start == self.text.len() {
                return Ok(None);
            }
            if start > 0 && self.text[start - 1] != b'\n' {
                self.boundary_in_line();
            } else if self.in_body && start == from {
                self.boundary_in_place_of_data(start);
                let end = self.line_end(start);
                if self.next(start + 1) < end {
                    self.boundary_in_line();
                }
            } else {
                self.break_before(start);
                let mut end = start + self.boundary.len();
                let last = self.text[end..].starts_with(b"--");
                if last {
                    end += 2;
                }
                match &self.text[end..] {
                    [b'\r', b'\n', ..] => {
                        self.found.crlf_line = true;
                        end += 2;
                    }
                    [b'\n', ..] => {
                        self.flags.set(Flag::LfLine);
                        end += 1;
                    }
                    _ => {
                        self.before_error(start);
                        return Err("Invalid boundary.");
                    }
                }
                self.boundary_after_unmatched();
                return Ok(Some(Boundary { start, end, last }));
            }
            // Another boundary in this line says nothing new.
            at = self.line_end(start);
        }
    }

    /// The start of the line after the one that `at` is in.
    fn line_end(&self, at: usize) -> usize {
        let rest = &self.text[at..];
        at + memchr(b'\n', rest).map_or(rest.len(), |len| len + 1)
    }

    /// An error in the line at `line`: lines before the first boundary still count.
    fn before_error(&mut self, line: usize) {
        if !self.in_body && line > 0 {
            self.flags.set(Flag::DataBefore);
        }
    }

    /// The lines that start with "--" from the line start `from` up to `to`, where a
    /// boundary is: none of them has it at its start. An error has its line.
    fn dash_lines(&mut self, from: usize, to: usize) -> Result<(), (usize, Malformed)> {
        // Has room for a line that starts one byte before `to`.
        let end = self.text.len().min(to + 1);
        if from >= to {
            return Ok(());
        }
        let mut line = from;
        if !self.text[from..end].starts_with(b"--") {
            match self.dashes.find(&self.text[from..end]) {
                Some(at) => line = from + at + 1,
                None => return Ok(()),
            }
        }
        loop {
            self.dash_line(line).map_err(|why| (line, why))?;
            match self.dashes.find(&self.text[line..end]) {
                Some(at) => line += at + 1,
                None => return Ok(()),
            }
        }
    }

    /// A line that starts with "--" and not with the boundary.
    fn dash_line(&mut self, line: usize) -> Result<(), Malformed> {
        let boundary = &self.boundary[2..];
        let text = &self.text[line + 2..self.text.len().min(line + BUFFER)];
        if self.flags.has(Flag::BoundaryQuoted)
            && text
                .strip_prefix(b"\"")
                .is_some_and(|t| t.starts_with(boundary))
        {
            return Err("Invalid boundary (quotes).");
        }
        let blank = |b: &u8| is_space(*b) && *b != b'\n';
        let blanks = text.iter().take_while(|b| blank(b)).count();
        if blanks > 0 && text[blanks..].starts_with(boundary) {
            return Err("Invalid boundary (whitespace).");
        }
        self.set_unmatched();
        Ok(())
    }

    fn set_unmatched(&mut self) {
        if !self.in_body {
            self.unmatched = Unmatched::BeforeFirst;
        } else if self.unmatched != Unmatched::BeforeFirst {
            self.unmatched = Unmatched::Yes;
        }
    }

    /// The boundary is in a line, but not at its start. A backend that does not want a
    /// line break before it splits the part here.
    fn boundary_in_line(&mut self) {
        self.set_unmatched();
        self.flags.set(Flag::InvalidPart);
    }

    /// A boundary line where the headers or the data of a part should start. It is
    /// read as a header, or as data.
    fn boundary_in_place_of_data(&mut self, line: usize) {
        self.break_before(line);
        self.flags.set(Flag::InvalidPart);
    }

    fn boundary_after_unmatched(&mut self) {
        if self.unmatched == Unmatched::Yes {
            self.unmatched = Unmatched::InPart;
        }
    }

    /// The line break before a boundary line belongs to it.
    fn break_before(&mut self, line: usize) {
        if line > 0 && !self.text[..line].ends_with(b"\r\n") {
            self.flags.set(Flag::LfLine);
        }
    }

    /// The end of the text, in the headers of a part or in its data. Only the last
    /// boundary can be there, without a line break.
    fn at_end(
        &mut self,
        headers: &mut Headers<'b>,
        data: std::ops::Range<usize>,
    ) -> Result<(), Stop> {
        let line = self.text.len();
        let boundary = self.body[line..].strip_suffix(b"--");
        if boundary != Some(self.boundary) || !self.text.ends_with(b"\n") {
            return Err(Stop::Incomplete("Final boundary missing."));
        }
        self.break_before(line);
        if data.is_empty() {
            self.flags.set(Flag::InvalidPart);
        }
        self.boundary_after_unmatched();
        self.part(headers, &self.text[data]);
        Ok(())
    }

    /// A finished part. `data` has the line break before the boundary line.
    fn part(&mut self, headers: &mut Headers<'b>, data: &'b [u8]) {
        let Disposition {
            name,
            filename,
            filename_star,
            ..
        } = std::mem::take(&mut headers.disposition);
        let filename = filename.filter(|name| !name.is_empty());
        let content = data.strip_suffix(b"\n").unwrap_or(data);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if filename.is_none() {
            self.found.no_files += content.len();
        }

        let limited = self.limits.no_files != usize::MAX;
        let (copies, limit) = if limited {
            (&mut self.found.no_files, self.limits.no_files)
        } else {
            (&mut self.found.name_copies, NAME_COPIES)
        };
        for line in &headers.lines {
            if *copies > limit {
                break;
            }
            *copies += name.len();
            if *copies > limit {
                break;
            }
            self.sink.part_header(bytes(&name), bytes(line));
        }

        if name.is_empty() {
            self.flags.set(Flag::InvalidPart);
            return;
        }
        let file = filename.map(|filename| {
            let star = filename_star.filter(|star| !star.is_empty() && *star != filename);
            Box::new(FileNames { filename, star })
        });
        if file.is_none() {
            if self.found.fields == self.limits.arguments {
                self.found.over_arguments = true;
                return;
            }
            self.found.fields += 1;
        }
        self.found.parts.push(Part {
            name,
            content,
            file,
        });
    }

    /// Reads the headers from the line start `start`. Returns where the data starts, or
    /// `None` at the end of the text.
    fn headers(
        &mut self,
        start: usize,
        headers: &mut Headers<'b>,
    ) -> Result<Option<usize>, Malformed> {
        let mut at = start;
        while at < self.text.len() {
            let text = &self.text[at..];
            let len = memchr(b'\n', text).map_or(text.len(), |at| at + 1);
            // The first buffer of the line; an error ends a longer one.
            let line = &text[..len.min(BUFFER)];

            let end = at + line.len() - self.boundary.len().min(line.len());
            let mut boundary = self.next(at);
            if boundary == at {
                self.boundary_in_place_of_data(at);
                boundary = self.next(at + 1);
            } else if line.starts_with(b"--") {
                self.dash_line(at)?;
            }
            if boundary <= end && boundary < self.text.len() {
                self.boundary_in_line();
            }

            if len >= BUFFER || !line.ends_with(b"\n") {
                self.flags.set(Flag::InvalidPart);
                return Err("Part header line over 4096 bytes long");
            }
            if at + len - start > MAX_PART_HEADERS {
                self.flags.set(Flag::InvalidPart);
                return Err("Part headers over 65536 bytes long");
            }
            let last = self
                .header_line(line, headers)
                .inspect_err(|_| self.flags.set(Flag::InvalidPart))?;
            at += len;
            if last {
                return Ok(Some(at));
            }
        }
        Ok(None)
    }

    /// Reads one header line. Returns true for the empty line after the headers.
    fn header_line(
        &mut self,
        line: &'b [u8],
        headers: &mut Headers<'b>,
    ) -> Result<bool, Malformed> {
        self.found.no_files += line.len();
        let text = &line[..line.len() - 1];
        let crlf = text.ends_with(b"\r");
        let text = &text[..text.len() - usize::from(crlf)];
        if let Some(at) = memchr2(b'\0', b'\r', text) {
            if memchr(b'\0', &text[at..]).is_some() {
                return Err("Nul byte in part headers.");
            }
            // A backend can end the line there.
            self.flags.set(Flag::InvalidPart);
        }
        if crlf {
            self.found.crlf_line = true;
        } else {
            self.flags.set(Flag::LfLine);
        }
        if text.is_empty() {
            headers.end_line();
            self.end_headers(headers)?;
            return Ok(true);
        }
        if is_space(line[0]) {
            self.folded(line, headers)?;
            return Ok(false);
        }

        headers.end_line();
        let Some(colon) = memchr(b':', text) else {
            return Err("Invalid part header (colon missing).");
        };
        let name = &text[..colon];
        if name.is_empty() {
            return Err("Invalid part header (header name missing).");
        }
        if !name.iter().all(u8::is_ascii_graphic) {
            return Err("Invalid part header (contains invalid character).");
        }
        // A header without a value has its line break as the value.
        let value = &line[colon + 1..];
        let blanks = value.iter().take_while(|b| matches!(b, b' ' | b'\t'));
        let value = chomp(&value[blanks.count()..]);
        if !headers.names.insert(name) {
            self.flags.set(Flag::DuplicatePartHeader);
            return Err("Duplicate part header.");
        }
        headers.last = Some(Header {
            name,
            value: Cow::Borrowed(value),
            line: text,
        });
        Ok(false)
    }

    /// A line that goes on with the header before it.
    fn folded(&mut self, line: &[u8], headers: &mut Headers<'b>) -> Result<(), Malformed> {
        self.flags.set(Flag::HeaderFolding);
        let mut blanks = line.iter().take_while(|b| is_space(**b)).count();
        if headers.last.is_none() {
            // Then 3.0.19 only looks at the first one.
            blanks = 1;
        }
        if !line[..blanks].iter().all(|b| matches!(b, b' ' | b'\t')) {
            self.flags.set(Flag::InvalidHeaderFolding);
        }
        let Some(header) = &mut headers.last else {
            return Err("Invalid part header (folding error).");
        };
        let value = header.value.to_mut();
        value.push(b' ');
        value.extend_from_slice(chomp(&line[blanks..]));
        if value.len() > BUFFER {
            return Err("Part header too long.");
        }
        Ok(())
    }

    fn end_headers(&mut self, headers: &mut Headers<'b>) -> Result<(), Malformed> {
        let Some(value) = headers.disposition_value.take() else {
            return Err("Part missing Content-Disposition header.");
        };
        let found = match value {
            Cow::Borrowed(value) => disposition::parse(value, self.flags)?,
            Cow::Owned(value) => disposition::parse(&value, self.flags)?.into_owned(),
        };
        let (filename, star) = (&found.filename, &found.filename_star);
        if let (Some(filename), Some(star)) = (filename, star)
            && filename != star
        {
            self.sink.filename(bytes(&found.name), bytes(filename));
        }
        let named = |name: &&Cow<'b, [u8]>| !name.is_empty();
        let name = star.as_ref().filter(named);
        if let Some(name) = name.or(filename.as_ref().filter(named)) {
            self.sink.filename(bytes(&found.name), bytes(name));
        }
        if found.name.is_empty() {
            return Err("Content-Disposition header missing name field.");
        }
        if let Some(why) = found.blank {
            return Err(why);
        }
        if headers.nested || headers.encoded {
            self.flags.set(Flag::InvalidPart);
        }
        headers.disposition = found;
        Ok(())
    }
}

/// The headers of one part.
#[derive(Default)]
struct Headers<'b> {
    names: Names<'b>,
    /// The header that the next line can still add to.
    last: Option<Header<'b>>,
    /// The header lines to report when the name of the part is known.
    lines: Vec<Cow<'b, [u8]>>,
    disposition_value: Option<Cow<'b, [u8]>>,
    /// The part is a multipart body of its own, which is not parsed.
    nested: bool,
    /// The data is in a transfer encoding, and is not decoded. RFC 7578 has no such
    /// header any more, but some backends still decode it.
    encoded: bool,
    disposition: Disposition<'b>,
}

struct Header<'b> {
    name: &'b [u8],
    /// Built when the header is folded.
    value: Cow<'b, [u8]>,
    /// The first line of it.
    line: &'b [u8],
}

impl Headers<'_> {
    /// Ready for the next part. The lists keep their room.
    fn clear(&mut self) {
        self.names.clear();
        self.lines.clear();
        self.last = None;
        self.disposition_value = None;
        self.nested = false;
        self.encoded = false;
        self.disposition = Disposition::default();
    }

    /// No more lines come for the last header.
    fn end_line(&mut self) {
        let Some(Header { name, value, line }) = self.last.take() else {
            return;
        };
        self.lines.push(match &value {
            Cow::Borrowed(_) => Cow::Borrowed(line),
            Cow::Owned(value) => Cow::Owned([name, b": ", value].concat()),
        });
        if name.eq_ignore_ascii_case(b"Content-Disposition") {
            self.disposition_value = Some(value);
        } else if name.eq_ignore_ascii_case(b"Content-Type") {
            self.nested = is_multipart(&value);
        } else if name.eq_ignore_ascii_case(b"Content-Transfer-Encoding") {
            const AS_IS: [&[u8]; 3] = [b"binary", b"8bit", b"7bit"];
            self.encoded = !AS_IS.iter().any(|name| value.eq_ignore_ascii_case(name));
        }
    }
}

/// A multipart media type, also after bytes that backends trim.
fn is_multipart(content_type: &[u8]) -> bool {
    const MULTIPART: &[u8] = b"multipart";
    let trimmed = |b: &u8| *b <= b' ' || !b.is_ascii();
    let start = content_type.iter().take_while(|b| trimmed(b)).count();
    let media_type = &content_type[start..];
    starts_with_ignore_case(media_type, MULTIPART)
        && media_type
            .get(MULTIPART.len())
            .is_none_or(|b| matches!(b, b'/' | b';') || trimmed(b))
}

/// The header names of a part, to find one that comes twice. Most parts have two.
#[derive(Default)]
struct Names<'b> {
    few: Vec<&'b [u8]>,
    many: HashSet<Name<'b>>,
}

impl<'b> Names<'b> {
    fn clear(&mut self) {
        self.few.clear();
        // Clearing a large table costs its size, also when it is empty, so it goes.
        if !self.many.is_empty() {
            self.many = HashSet::new();
        }
    }

    /// Returns false when the name is there already.
    fn insert(&mut self, name: &'b [u8]) -> bool {
        const FEW: usize = 8;
        if self.few.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            return false;
        }
        if self.few.len() < FEW {
            self.few.push(name);
            return true;
        }
        self.many.insert(Name(name))
    }
}

/// Compares without case.
struct Name<'b>(&'b [u8]);

impl PartialEq for Name<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for Name<'_> {}

impl Hash for Name<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for byte in self.0 {
            state.write_u8(byte.to_ascii_lowercase());
        }
    }
}

/// Without the line break at the end, unless there is nothing else.
fn chomp(text: &[u8]) -> &[u8] {
    let end = text.iter().rposition(|b| !matches!(b, b'\r' | b'\n'));
    end.map_or(text, |end| &text[..=end])
}
