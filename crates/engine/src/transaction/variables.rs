// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The values that a request does not keep itself: those of the body and of the matches.

use std::borrow::Cow;

use super::Choice;
use super::report::{Flag, Flags};
use crate::body::{self, Bytes, File, Processor, Sink};
use crate::request::{Arguments, Names, Request, Values, View};
use crate::seclang::{BodyProcessor, Name, Var};
use crate::tx;

/// Pairs of a name and a value in one buffer, so that many of them need no allocation.
#[derive(Debug, Default)]
pub(super) struct Pairs {
    bytes: Vec<u8>,
    /// The start of the name, its end and the end of the value.
    places: Vec<(usize, usize, usize)>,
}

impl Pairs {
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    pub fn len(&self) -> usize {
        self.places.len()
    }

    fn truncate(&mut self, len: usize) {
        if let Some(&(start, ..)) = self.places.get(len) {
            self.bytes.truncate(start);
            self.places.truncate(len);
        }
    }

    /// The name is given in parts.
    pub fn push(&mut self, name: &[&[u8]], value: &[u8]) {
        let start = self.bytes.len();
        for part in name {
            self.bytes.extend_from_slice(part);
        }
        let middle = self.bytes.len();
        self.bytes.extend_from_slice(value);
        self.places.push((start, middle, self.bytes.len()));
    }

    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        let &(start, middle, end) = self.places.get(index)?;
        Some((&self.bytes[start..middle], &self.bytes[middle..end]))
    }
}

/// The values that matched in the rule that is running.
#[derive(Debug, Default)]
pub(super) struct Matched {
    /// Those of `MATCHED_VARS`, and after them the last match when it did not fit.
    pairs: Pairs,
    listed: usize,
}

impl Matched {
    pub fn clear(&mut self) {
        self.pairs.clear();
        self.listed = 0;
    }

    /// False when `MATCHED_VARS` would be over `limit` bytes with it.
    #[must_use]
    pub fn push(&mut self, name: &[&[u8]], value: &[u8], limit: usize) -> bool {
        self.pairs.truncate(self.listed);
        let size = name.iter().map(|part| part.len()).sum::<usize>() + value.len();
        let fits = self.pairs.bytes.len().saturating_add(size) <= limit;
        self.pairs.push(name, value);
        self.listed += usize::from(fits);
        fits
    }

    fn last(&self) -> (&[u8], &[u8]) {
        let last = self.pairs.len().checked_sub(1);
        last.and_then(|last| self.pairs.get(last))
            .unwrap_or_default()
    }

    fn list(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        (0..self.listed).filter_map(|index| self.pairs.get(index))
    }

    /// The names and values of one of the `MATCHED_*` variables; no name for the two that
    /// are not a collection. False for another variable.
    pub fn each<'a>(&'a self, var: Var, mut take: impl FnMut(&'a [u8], &'a [u8]) -> bool) -> bool {
        match var {
            Var::MatchedVar => take(b"", self.last().1),
            Var::MatchedVarName => take(b"", self.last().0),
            Var::MatchedVars => self.list().all(|(name, value)| take(name, value)),
            Var::MatchedVarsNames => self.list().all(|(name, _)| take(name, name)),
            _ => return false,
        };
        true
    }
}

/// A name and a value from the body, copied only when the parser had to build them.
type Pair<'b> = (Cow<'b, [u8]>, Cow<'b, [u8]>);

/// The body of a request, apart from its arguments. Before phase 2 it is empty.
#[derive(Debug, Default)]
pub(super) struct Body<'b> {
    pub bytes: &'b [u8],
    length: String,
    /// `None` before the body was read, and for a form without an error.
    error: Option<String>,
    /// Name of the field and name of the file.
    files: Vec<Pair<'b>>,
    files_size: usize,
    files_size_text: String,
    part_headers: Vec<Pair<'b>>,
    /// The text and the attributes of an XML document, each with the selector of its rules.
    xml: Vec<Pair<'b>>,
    pub flags: Flags,
    multipart: bool,
    /// The body was parsed or looked at: phase 2.
    read: bool,
    /// The caller gave only the start of the body.
    pub cut: bool,
    /// A query argument has a bad `%` escape.
    pub query_urlencoded: bool,
    /// `REQBODY_PROCESSOR_ERROR`, set when the parser failed. As in 3.0.19 it has no value
    /// before phase 2, for a form body that was parsed and for a body that is only over
    /// the size limit.
    processor_error: Option<bool>,
    /// The arguments are in `ARGS`, not in `ARGS_POST`.
    json: bool,
}

fn keep<'b>(bytes: Bytes<'b, '_>) -> Cow<'b, [u8]> {
    match bytes {
        Bytes::Body(bytes) => Cow::Borrowed(bytes),
        Bytes::Built(bytes) => Cow::Owned(bytes.to_vec()),
    }
}

/// Sends the arguments to the request and the rest to the body.
struct Fill<'s, 'r, 'b> {
    arguments: Arguments<'r, 'b>,
    body: &'s mut Body<'b>,
}

impl<'b> Sink<'b> for Fill<'_, '_, 'b> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        self.arguments.add(name, value);
    }

    fn file(&mut self, file: File<'b, '_>) {
        let names = file.filename_star.into_iter().chain([file.filename]);
        let files = names.map(|filename| (keep(file.name), keep(filename)));
        self.body.files.extend(files);
        self.body.files_size += file.content.len();
    }

    fn filename(&mut self, _name: Bytes<'b, '_>, _filename: Bytes<'b, '_>) {}

    fn part_header(&mut self, name: Bytes<'b, '_>, line: Bytes<'b, '_>) {
        self.body.part_headers.push((keep(name), keep(line)));
    }

    fn xml_text(&mut self, text: Bytes<'b, '_>) {
        self.body.xml.push((Cow::Borrowed(b"/*"), keep(text)));
    }

    fn xml_attribute(&mut self, value: Bytes<'b, '_>) {
        self.body.xml.push((Cow::Borrowed(b"//@*"), keep(value)));
    }

    fn flag(&mut self, flag: body::Flag) {
        self.body.flags.insert(flag.into());
    }
}

impl<'b> Body<'b> {
    pub fn parse(
        bytes: &'b [u8],
        choice: Choice,
        request: &mut Request,
        names: &Names,
        limits: &body::Limits,
    ) -> Self {
        let mut body = Self {
            bytes,
            read: true,
            ..Self::default()
        };
        if !bytes.is_empty() {
            body.length = bytes.len().to_string();
        }
        let processor = match choice.forced {
            Some(BodyProcessor::Xml) => Some(Processor::Xml),
            // No body is no error, but XML needs a document.
            Some(_) if bytes.is_empty() => None,
            Some(_) => Some(Processor::Json),
            None => choice.kind,
        };
        let Some(processor) = processor else {
            body.error = Some(String::new());
            body.processor_error = Some(false);
            if !bytes.is_empty() {
                body.flags.insert(Flag::UnknownContentType);
            }
            return body;
        };
        body.multipart = processor == Processor::Multipart;
        body.json = processor == Processor::Json;
        let content_type = if body.multipart {
            request.content_type().to_vec()
        } else {
            Vec::new()
        };
        let limits = body::Limits {
            arguments: request.arguments_left(),
            ..*limits
        };
        let mut fill = Fill {
            arguments: request.body_arguments(bytes, names),
            body: &mut body,
        };
        let result = body::parse(processor, &content_type, bytes, &limits, &mut fill);
        body.processor_error = match result {
            Err(body::Error::NoFilesLimit) => None,
            Err(_) => Some(true),
            Ok(()) if processor == Processor::Form => None,
            Ok(()) => Some(false),
        };
        body.error = match result {
            Err(error) => Some(error.to_string()),
            Ok(()) if processor == Processor::Form => None,
            Ok(()) => Some(String::new()),
        };
        if result.is_err() && !body.flags.iter().any(Flag::left_out) {
            body.flags.insert(Flag::BodyError);
        }
        if !body.files.is_empty() {
            body.files_size_text = body.files_size.to_string();
        }
        body
    }

    /// The values that the request keeps itself, `None` for another variable.
    pub fn request_values<'a>(&self, view: View<'a>, var: Var) -> Option<Values<'a>> {
        let mut values = view.values(var)?;
        if self.json && matches!(var, Var::ArgsPost | Var::ArgsPostNames) {
            values.by_ref().for_each(drop);
        }
        Some(values)
    }

    /// The value of a variable that is not a collection. It has one before it is known
    /// too: an empty one.
    fn single(&self, var: Var, choice: Choice) -> Option<&[u8]> {
        let bit = |set: bool| if set { &b"1"[..] } else { b"0" };
        // The MULTIPART_* variables of 3.0.19 have a value for a multipart body only.
        let part = |flag| {
            if self.multipart {
                bit(self.flags.has(flag))
            } else {
                b""
            }
        };
        Some(match var {
            Var::RequestBody => self.bytes,
            Var::RequestBodyLength => self.length.as_bytes(),
            Var::ReqbodyProcessor => choice.name.as_bytes(),
            Var::ReqbodyError => match &self.error {
                None => b"",
                Some(error) => bit(!error.is_empty()),
            },
            Var::ReqbodyErrorMsg => self.error.as_deref().unwrap_or_default().as_bytes(),
            Var::FilesCombinedSize => self.files_size_text.as_bytes(),
            Var::ReqbodyProcessorError => self.processor_error.map_or(&b""[..], bit),
            Var::ReqbodyProcessorErrorMsg if self.processor_error == Some(true) => {
                self.error.as_deref().unwrap_or_default().as_bytes()
            }
            Var::ReqbodyProcessorErrorMsg => b"",
            Var::InboundDataError if self.read => {
                bit(self.cut || self.flags.has(Flag::InboundData))
            }
            Var::InboundDataError => b"",
            Var::UrlencodedError => bit(self.query_urlencoded || self.flags.has(Flag::UrlEncoded)),
            Var::MultipartStrictError => part(Flag::MultipartStrict),
            Var::MultipartBoundaryQuoted => part(Flag::BoundaryQuoted),
            Var::MultipartBoundaryWhitespace => part(Flag::BoundaryWhitespace),
            Var::MultipartCrlfLfLines => part(Flag::CrlfLfLines),
            Var::MultipartDataAfter => part(Flag::DataAfter),
            Var::MultipartDataBefore => part(Flag::DataBefore),
            Var::MultipartHeaderFolding => part(Flag::HeaderFolding),
            Var::MultipartInvalidHeaderFolding => part(Flag::InvalidHeaderFolding),
            Var::MultipartInvalidPart => part(Flag::InvalidPart),
            Var::MultipartInvalidQuoting => part(Flag::InvalidQuoting),
            Var::MultipartLfLine => part(Flag::LfLine),
            Var::MultipartMissingSemicolon => part(Flag::MissingSemicolon),
            Var::MultipartUnmatchedBoundary if self.multipart => {
                if self.flags.has(Flag::UnmatchedBoundaryInPart) {
                    b"2"
                } else {
                    bit(self.flags.has(Flag::UnmatchedBoundary))
                }
            }
            Var::MultipartUnmatchedBoundary => b"",
            _ => return None,
        })
    }

    /// The names and values of a variable; no name for one that is not a collection.
    pub fn each<'a>(
        &'a self,
        var: Var,
        choice: Choice,
        mut take: impl FnMut(&'a [u8], &'a [u8]) -> bool,
    ) {
        let (list, names) = match var {
            Var::Files => (&self.files, false),
            Var::FileNames => (&self.files, true),
            Var::MultipartPartHeaders => (&self.part_headers, false),
            Var::Xml => (&self.xml, false),
            _ => {
                if let Some(value) = self.single(var, choice) {
                    take(b"", value);
                }
                return;
            }
        };
        for (name, value) in list {
            if !take(name, if names { name } else { value }) {
                break;
            }
        }
    }
}

/// `ARGS:a`, or only the name of the variable when it is not a collection or without a
/// name.
pub(super) fn full_name(var: Var, name: Option<&[u8]>) -> [&[u8]; 3] {
    let name = name.filter(|_| var.has_keys());
    let separator: &[u8] = if name.is_some() { b":" } else { b"" };
    [var.name().as_bytes(), separator, name.unwrap_or_default()]
}

/// What macros read, apart from TX.
pub(super) struct Variables<'a> {
    pub view: View<'a>,
    pub body: &'a Body<'a>,
    pub choice: Choice,
    pub matched: &'a Matched,
}

impl Variables<'_> {
    /// The first value, and how many values were looked at to find it. One more than
    /// `most` when the search ended there.
    pub fn find(&self, var: Var, key: Option<&[u8]>, most: usize) -> (Option<&[u8]>, usize) {
        let mut seen = 0;
        let mut found = None;
        let mut take = |name: &[u8], value| {
            seen += 1;
            if seen <= most && key.is_none_or(|key| name.eq_ignore_ascii_case(key)) {
                found = Some(value);
            }
            seen <= most && found.is_none()
        };
        if let Some(mut values) = self.body.request_values(self.view, var) {
            let _ = values.all(|value| take(value.name, value.value));
        } else if !self.matched.each(var, &mut take) {
            self.body.each(var, self.choice, take);
        }
        (found, seen)
    }
}

impl tx::Variables for Variables<'_> {
    fn first(&self, var: Var, key: Option<&[u8]>) -> Option<&[u8]> {
        self.find(var, key, usize::MAX).0
    }
}

/// For reading TX when no rule runs.
pub(super) struct NoVariables;

impl tx::Variables for NoVariables {
    fn first(&self, _var: Var, _key: Option<&[u8]>) -> Option<&[u8]> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{Head, Limits};
    use crate::seclang::{Limits as LoadLimits, MemoryLoader, Source, Support, load};

    #[test]
    fn empty_processor_message_and_no_variables() {
        use crate::tx::Variables as _;

        let mut choice = Choice::new(None);
        choice.set(crate::seclang::BodyProcessor::Multipart);
        let body = Body::default();
        assert_eq!(
            body.single(Var::ReqbodyProcessor, choice),
            Some(&b"MULTIPART"[..])
        );
        assert_eq!(
            body.single(Var::ReqbodyProcessorErrorMsg, choice),
            Some(&b""[..])
        );
        assert_eq!(NoVariables.first(Var::Args, None), None);
        assert_eq!(NoVariables.kept(0..1), b"");
    }

    /// Arguments, matches and values of the body: the search ends at the value, or after
    /// one more than it may look at.
    #[test]
    fn a_search_ends() {
        let head = Head {
            method: b"GET",
            target: b"/?a=1&b=2&c=3&d=4&e=5&f=6",
            protocol: b"HTTP/1.1",
            remote_addr: b"192.0.2.1",
            unique_id: b"id",
        };
        let source = Source {
            name: "empty.conf".into(),
            bytes: b"".as_slice().into(),
        };
        let files = MemoryLoader::default();
        let loaded = load(source, &files, &Support::crs(), &LoadLimits::default());
        let names = Names::new(&loaded.expect("no rules").rules);
        let request = Request::new(&head, [], &names, &Limits::default());
        let mut body = Body::default();
        let mut matched = Matched::default();
        for (name, value) in [("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", "5")] {
            let (name, value) = (name.as_bytes(), value.as_bytes());
            body.files.push((name.into(), value.into()));
            assert!(matched.push(&[name], value, 100));
        }
        let variables = Variables {
            view: request.view(b""),
            body: &body,
            choice: Choice::new(None),
            matched: &matched,
        };
        for var in [Var::Args, Var::Files, Var::MatchedVars] {
            for (key, most, expected) in [
                ("B", 9, (Some(&b"2"[..]), 2)),
                ("b", 2, (Some(b"2"), 2)),
                ("b", 1, (None, 2)),
                ("no", 3, (None, 4)),
            ] {
                let found = variables.find(var, Some(key.as_bytes()), most);
                assert_eq!(found, expected, "{var:?} {key} {most}");
            }
        }
    }
}
