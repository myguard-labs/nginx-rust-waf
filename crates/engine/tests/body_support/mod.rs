// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What the body parser tests share: the reference vectors, the result a parser
//! gives for one body, and how the two are compared.
//!
//! A parser is connected in `adapters.rs`, nowhere else.

// Every test binary uses its own part of this.
#![allow(dead_code)]

pub mod adapters;
pub mod compare;
pub mod vectors;

/// Name and value, as bytes.
pub type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// One request body to parse.
pub struct Input<'a> {
    /// The Content-Type header, `None` when the request has none.
    pub content_type: Option<&'a [u8]>,
    /// The body in the pieces it arrives in; joined they are the body. It can be
    /// longer than `limits.body`.
    pub chunks: &'a [&'a [u8]],
    pub limits: Limits,
}

/// The directives that limit the parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// SecRequestBodyLimit
    pub body: u64,
    /// SecRequestBodyLimitAction ProcessPartial (else Reject)
    pub process_partial: bool,
    /// SecRequestBodyNoFilesLimit
    pub no_files: u64,
    /// SecRequestBodyJsonDepthLimit
    pub json_depth: u64,
    /// SecArgumentsLimit
    pub arguments: u64,
    /// SecParseXmlIntoArgs
    pub xml_into_args: XmlIntoArgs,
    /// SecUploadFileLimit, 0 is off
    pub upload_files: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XmlIntoArgs {
    Off,
    On,
    OnlyArgs,
}

impl Default for Limits {
    /// The base configuration of the vectors (vectors/body/FORMAT).
    fn default() -> Self {
        Limits {
            body: 13_107_200,
            process_partial: false,
            no_files: 131_072,
            json_depth: 512,
            arguments: 1000,
            xml_into_args: XmlIntoArgs::Off,
            upload_files: 0,
        }
    }
}

/// What a parser says about one body: the variables of libmodsecurity. A scalar
/// that the reference leaves unset is false, empty or `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The intervention status, only for a refused request.
    pub status: Option<u16>,
    /// ARGS from the body. This and the next collections are compared without
    /// their order, which is hash order in 3.0.19.
    pub args: Pairs,
    /// ARGS_POST
    pub args_post: Pairs,
    /// FILES
    pub files: Pairs,
    /// FILES_NAMES
    pub files_names: Pairs,
    /// FILES_SIZES, the value in decimal
    pub files_sizes: Pairs,
    /// MULTIPART_FILENAME
    pub multipart_filename: Pairs,
    /// MULTIPART_PART_HEADERS, the name is the part name
    pub part_headers: Pairs,
    /// REQBODY_ERROR is 1
    pub error: bool,
    /// REQBODY_ERROR_MSG; only the part up to the first ": " is compared.
    pub error_msg: Vec<u8>,
    /// REQBODY_PROCESSOR
    pub processor: Vec<u8>,
    /// MULTIPART_* flags that are not "0", by the name without "MULTIPART_", and
    /// MSC_FILENAME_MISMATCH. The order does not matter.
    pub flags: Vec<(String, Vec<u8>)>,
    /// URLENCODED_ERROR is 1
    pub url_error: bool,
    /// INBOUND_DATA_ERROR is 1
    pub inbound_data_error: bool,
    /// ARGS_COMBINED_SIZE
    pub args_combined_size: Option<u64>,
    /// FILES_COMBINED_SIZE
    pub files_combined_size: Option<u64>,
    /// XML:/*, in document order
    pub xml_text: Vec<Vec<u8>>,
    /// XML://@*, in document order
    pub xml_attrs: Vec<Vec<u8>>,
}
