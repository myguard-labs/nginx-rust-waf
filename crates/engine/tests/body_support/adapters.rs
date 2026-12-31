// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! One function per body type, from an [`Input`] to an [`Outcome`]. This is the
//! only file that knows the engine's parsers.
//!
//! An adapter gets every case of its vector file, also those whose Content-Type
//! does not select its parser. To connect a parser: write the adapter, remove its
//! name from `PENDING` and remove the `ignore` lines of its tests.

use waf_engine::body::{self, Bytes, File, Flag, Processor, Sink, gather};

use super::{Input, Limits, Outcome, Pairs};

/// The adapter has no parser behind it yet.
#[derive(Debug)]
pub struct NotImplemented;

pub type Adapter = fn(&Input<'_>) -> Result<Outcome, NotImplemented>;

/// The body types, their vector file and number of cases, and their adapter.
pub const TYPES: [(&str, usize, Adapter); 4] = [
    ("form", 35, form),
    ("json", 66, json),
    ("multipart", 107, multipart),
    ("xml", 84, xml),
];

/// The types without a parser.
pub const PENDING: [&str; 0] = [];

pub fn form(input: &Input<'_>) -> Result<Outcome, NotImplemented> {
    Ok(by_content_type(input))
}

/// Rule 200001 of the base configuration selects this one.
pub fn json(input: &Input<'_>) -> Result<Outcome, NotImplemented> {
    const TYPE: &[u8] = b"application/json";
    let head = input.content_type.and_then(|value| value.get(..TYPE.len()));
    Ok(match head {
        Some(head) if head.eq_ignore_ascii_case(TYPE) => run(input, Some(Processor::Json)),
        _ => by_content_type(input),
    })
}

pub fn multipart(input: &Input<'_>) -> Result<Outcome, NotImplemented> {
    Ok(by_content_type(input))
}

/// Rule 200000 of the base configuration selects this one.
pub fn xml(input: &Input<'_>) -> Result<Outcome, NotImplemented> {
    const TYPES: [&[u8]; 3] = [b"application/xml", b"application/soap+xml", b"text/xml"];
    let value = input.content_type.unwrap_or_default();
    let is = |name: &[u8]| {
        let head = value.get(..name.len());
        head.is_some_and(|head| head.eq_ignore_ascii_case(name))
    };
    Ok(if TYPES.into_iter().any(is) {
        run(input, Some(Processor::Xml))
    } else {
        by_content_type(input)
    })
}

/// The body types that the Content-Type selects without a rule.
fn by_content_type(input: &Input<'_>) -> Outcome {
    let processor = input.content_type.and_then(Processor::from_content_type);
    run(input, processor)
}

/// What the transaction does around a parser: the body limit, and the variables.
fn run(input: &Input<'_>, processor: Option<Processor>) -> Outcome {
    let (body, over) = gather(input.chunks, size(input.limits.body));
    let mut out = Outcome {
        status: (over && !input.limits.process_partial).then_some(403),
        inbound_data_error: over,
        ..Outcome::default()
    };
    if let Some(processor) = processor {
        out.processor = processor.name().into();
        let mut collect = Collect {
            post: matches!(processor, Processor::Form | Processor::Multipart),
            out: &mut out,
        };
        let content_type = input.content_type.unwrap_or_default();
        let limits = limits(&input.limits);
        if let Err(error) = body::parse(processor, content_type, &body, &limits, &mut collect) {
            out.error = true;
            out.error_msg = error.to_string().into();
        }
    }
    out
}

fn limits(limits: &Limits) -> body::Limits {
    body::Limits {
        arguments: size(limits.arguments),
        no_files: size(limits.no_files),
        depth: size(limits.json_depth),
        ..body::Limits::default()
    }
}

fn size(limit: u64) -> usize {
    usize::try_from(limit).unwrap_or(usize::MAX)
}

/// Puts the events of a parser in the variables.
struct Collect<'o> {
    /// Arguments also go to ARGS_POST.
    post: bool,
    out: &'o mut Outcome,
}

impl<'b> Sink<'b> for Collect<'_> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        let push = |to: &mut Pairs| to.push((name.to_vec(), value.to_vec()));
        push(&mut self.out.args);
        if self.post {
            push(&mut self.out.args_post);
        }
        let size = (name.len() + value.len()) as u64;
        *self.out.args_combined_size.get_or_insert(0) += size;
    }

    fn file(&mut self, file: File<'b, '_>) {
        let name = file.name.to_vec();
        let filenames = [Some(file.filename), file.filename_star];
        for filename in filenames.into_iter().flatten() {
            self.out.files.push((name.clone(), filename.to_vec()));
        }
        self.out.files_names.push((name.clone(), name.clone()));
        let size = file.content.len();
        self.out.files_sizes.push((name, size.to_string().into()));
        *self.out.files_combined_size.get_or_insert(0) += size as u64;
    }

    fn filename(&mut self, name: Bytes<'b, '_>, filename: Bytes<'b, '_>) {
        let to = &mut self.out.multipart_filename;
        to.push((name.to_vec(), filename.to_vec()));
    }

    fn part_header(&mut self, name: Bytes<'b, '_>, line: Bytes<'b, '_>) {
        self.out.part_headers.push((name.to_vec(), line.to_vec()));
    }

    fn xml_text(&mut self, text: Bytes<'b, '_>) {
        self.out.xml_text.push(text.to_vec());
    }

    fn xml_attribute(&mut self, value: Bytes<'b, '_>) {
        self.out.xml_attrs.push(value.to_vec());
    }

    fn flag(&mut self, flag: Flag) {
        let (name, value) = match flag {
            Flag::UrlEncoded => {
                self.out.url_error = true;
                return;
            }
            Flag::InboundData => {
                self.out.inbound_data_error = true;
                return;
            }
            Flag::ArgumentsLimit => ("ARGUMENTS_LIMIT", "1"),
            Flag::BuiltLimit => ("BUILT_LIMIT", "1"),
            Flag::DepthLimit => ("DEPTH_LIMIT", "1"),
            Flag::JsonDuplicateKey => ("JSON_DUPLICATE_KEY", "1"),
            Flag::JsonNul => ("JSON_NUL", "1"),
            Flag::JsonInvalidText => ("JSON_INVALID_TEXT", "1"),
            Flag::XmlAttributesLimit => ("XML_ATTRIBUTES_LIMIT", "1"),
            Flag::XmlInternalDtd => ("XML_INTERNAL_DTD", "1"),
            Flag::XmlExternalDtd => ("XML_EXTERNAL_DTD", "1"),
            Flag::XmlVersion => ("XML_VERSION", "1"),
            Flag::XmlEncoding => ("XML_ENCODING", "1"),
            Flag::MultipartStrict => ("STRICT_ERROR", "1"),
            Flag::DataBefore => ("DATA_BEFORE", "1"),
            Flag::DataAfter => ("DATA_AFTER", "1"),
            Flag::DuplicatePartHeader => ("DUPLICATE_PART_HEADER", "1"),
            Flag::BoundaryQuoted => ("BOUNDARY_QUOTED", "1"),
            Flag::BoundaryWhitespace => ("BOUNDARY_WHITESPACE", "1"),
            Flag::HeaderFolding => ("HEADER_FOLDING", "1"),
            Flag::InvalidHeaderFolding => ("INVALID_HEADER_FOLDING", "1"),
            Flag::LfLine => ("LF_LINE", "1"),
            Flag::CrlfLfLines => ("CRLF_LF_LINES", "1"),
            Flag::MissingSemicolon => ("MISSING_SEMICOLON", "1"),
            Flag::InvalidQuoting => ("INVALID_QUOTING", "1"),
            Flag::InvalidPart => ("INVALID_PART", "1"),
            Flag::UnmatchedBoundary => ("UNMATCHED_BOUNDARY", "1"),
            Flag::UnmatchedBoundaryInPart => ("UNMATCHED_BOUNDARY", "2"),
            Flag::FilenameMismatch => ("MSC_FILENAME_MISMATCH", "1"),
        };
        self.out.flags.push((name.into(), value.into()));
    }
}
