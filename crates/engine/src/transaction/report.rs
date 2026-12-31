// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What a transaction tells its caller.

use crate::{body, request};

/// A rule refuses the request. There is at most one in a transaction, and only when the mode
/// is `On` at that moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Any number that `status` takes, also with a `redirect` address: `redirect` makes it
    /// 302 when it is not from 301 to 307, but a `status` that runs after it still counts.
    pub status: u16,
    /// The address to send the client to. Macros can put any byte of the request in it but
    /// NUL, CR and LF too: the caller must check it before it goes into a header.
    /// [`Flag::TxLimit`] tells when it may be cut.
    pub redirect: Option<Box<[u8]>>,
    /// The last action was `drop`. libmodsecurity 3.0.19 answers it as `deny`.
    pub drop: bool,
    /// The first link of the rule, by index in `RuleSet::links`.
    pub link: usize,
    /// 0 for a rule without an id.
    pub id: u64,
}

macro_rules! flags {
    ($($(#[$doc:meta])* $flag:ident = $name:literal,)+) => {
        /// Something about the request that a rule must be able to see: a TX variable that
        /// is 1. Up to [`Flag::XmlAttributesLimit`] something was not inspected or not kept, and
        /// there is an event too. The others only say how the request was written.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum Flag { $($(#[$doc])* $flag,)+ }

        impl Flag {
            pub const ALL: &'static [Self] = &[$(Self::$flag,)+];

            /// The name of its TX variable.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self { $(Self::$flag => $name,)+ }
            }
        }
    };
}

flags! {
    /// An operator read only the start of a value and found nothing there.
    Incomplete = "waf_incomplete",
    /// [`super::Limits::work`]: long values and long texts of `setvar` were left out.
    WorkLimit = "waf_work_limit",
    /// [`super::Limits::matches`]: a link did not look at the rest of its values.
    MatchesLimit = "waf_matches_limit",
    /// [`super::Limits::matched`]: `MATCHED_VARS` does not have all values.
    MatchedVarsLimit = "waf_matched_vars_limit",
    /// [`super::Limits::tx`]: a TX variable was not stored, or a text was cut.
    TxLimit = "waf_tx_limit",
    /// [`super::Limits::events`]: there were more events.
    EventsLimit = "waf_events_limit",
    /// [`super::Limits::text`]: a message or its data was cut.
    TextLimit = "waf_text_limit",
    ArgumentsLimit = "waf_arguments_limit",
    CookiesLimit = "waf_cookies_limit",
    HeadersLimit = "waf_headers_limit",
    /// [`request::Limits::bytes`]
    BytesLimit = "waf_bytes_limit",
    /// `REQBODY_ERROR` is 1, and none of the limits is the reason.
    BodyError = "waf_body_error",
    /// [`body::Limits::no_files`]
    InboundData = "waf_inbound_data_error",
    /// [`body::Limits::built`]
    BuiltLimit = "waf_built_limit",
    /// [`body::Limits::depth`]
    DepthLimit = "waf_depth_limit",
    /// [`body::Limits::xml_attributes`]
    XmlAttributesLimit = "waf_xml_attributes_limit",
    // Those below are not a limit. body::Flag and request::Flag describe them.
    UrlEncoded = "waf_urlencoded_error",
    Fragment = "waf_fragment",
    DuplicateContentType = "waf_duplicate_content_type",
    /// The request has a body, and no body processor was chosen: its arguments are not
    /// parsed.
    UnknownContentType = "waf_unknown_content_type",
    JsonDuplicateKey = "waf_json_duplicate_key",
    JsonNul = "waf_json_nul",
    JsonInvalidText = "waf_json_invalid_text",
    XmlInternalDtd = "waf_xml_internal_dtd",
    XmlExternalDtd = "waf_xml_external_dtd",
    XmlVersion = "waf_xml_version",
    XmlEncoding = "waf_xml_encoding",
    MultipartStrict = "waf_multipart_strict_error",
    DataBefore = "waf_multipart_data_before",
    DataAfter = "waf_multipart_data_after",
    DuplicatePartHeader = "waf_multipart_duplicate_part_header",
    BoundaryQuoted = "waf_multipart_boundary_quoted",
    BoundaryWhitespace = "waf_multipart_boundary_whitespace",
    HeaderFolding = "waf_multipart_header_folding",
    InvalidHeaderFolding = "waf_multipart_invalid_header_folding",
    LfLine = "waf_multipart_lf_line",
    CrlfLfLines = "waf_multipart_crlf_lf_lines",
    MissingSemicolon = "waf_multipart_missing_semicolon",
    InvalidQuoting = "waf_multipart_invalid_quoting",
    InvalidPart = "waf_multipart_invalid_part",
    UnmatchedBoundary = "waf_multipart_unmatched_boundary",
    UnmatchedBoundaryInPart = "waf_multipart_unmatched_boundary_in_part",
    /// The name is that of 3.0.19.
    FilenameMismatch = "MSC_MULTIPART_FILENAME_MISMATCH",
}

impl Flag {
    /// Whether something was not inspected or not kept.
    #[must_use]
    pub fn left_out(self) -> bool {
        self <= Self::XmlAttributesLimit
    }
}

impl From<request::Flag> for Flag {
    fn from(flag: request::Flag) -> Self {
        use request::Flag as F;
        match flag {
            F::ArgumentsLimit => Self::ArgumentsLimit,
            F::CookiesLimit => Self::CookiesLimit,
            F::HeadersLimit => Self::HeadersLimit,
            F::BytesLimit => Self::BytesLimit,
            F::UrlEncoded => Self::UrlEncoded,
            F::Fragment => Self::Fragment,
            F::DuplicateContentType => Self::DuplicateContentType,
        }
    }
}

impl From<body::Flag> for Flag {
    fn from(flag: body::Flag) -> Self {
        use body::Flag as F;
        match flag {
            F::UrlEncoded => Self::UrlEncoded,
            F::InboundData => Self::InboundData,
            F::ArgumentsLimit => Self::ArgumentsLimit,
            F::BuiltLimit => Self::BuiltLimit,
            F::DepthLimit => Self::DepthLimit,
            F::JsonDuplicateKey => Self::JsonDuplicateKey,
            F::JsonNul => Self::JsonNul,
            F::JsonInvalidText => Self::JsonInvalidText,
            F::XmlAttributesLimit => Self::XmlAttributesLimit,
            F::XmlInternalDtd => Self::XmlInternalDtd,
            F::XmlExternalDtd => Self::XmlExternalDtd,
            F::XmlVersion => Self::XmlVersion,
            F::XmlEncoding => Self::XmlEncoding,
            F::MultipartStrict => Self::MultipartStrict,
            F::DataBefore => Self::DataBefore,
            F::DataAfter => Self::DataAfter,
            F::DuplicatePartHeader => Self::DuplicatePartHeader,
            F::BoundaryQuoted => Self::BoundaryQuoted,
            F::BoundaryWhitespace => Self::BoundaryWhitespace,
            F::HeaderFolding => Self::HeaderFolding,
            F::InvalidHeaderFolding => Self::InvalidHeaderFolding,
            F::LfLine => Self::LfLine,
            F::CrlfLfLines => Self::CrlfLfLines,
            F::MissingSemicolon => Self::MissingSemicolon,
            F::InvalidQuoting => Self::InvalidQuoting,
            F::InvalidPart => Self::InvalidPart,
            F::UnmatchedBoundary => Self::UnmatchedBoundary,
            F::UnmatchedBoundaryInPart => Self::UnmatchedBoundaryInPart,
            F::FilenameMismatch => Self::FilenameMismatch,
        }
    }
}

/// One bit for each [`Flag`].
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Flags(u64);

const _: () = assert!(Flag::ALL.len() <= 64);

impl Flags {
    pub fn has(self, flag: Flag) -> bool {
        self.0 & 1 << flag as u8 != 0
    }

    pub fn insert(&mut self, flag: Flag) {
        self.0 |= 1 << flag as u8;
    }

    pub fn iter(self) -> impl Iterator<Item = Flag> {
        let all = Flag::ALL.iter().copied();
        all.filter(move |&flag| self.has(flag))
    }
}

/// A rule that matched and has "log", or "multiMatch" in one of its links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The first link of the rule, an index in `RuleSet::meta`.
    pub link: usize,
    pub id: u64,
    /// False when the rule has "nolog" and is only here because of "multiMatch".
    pub log: bool,
    /// With its macros replaced. Empty without one. It can have any bytes in it.
    pub msg: Box<[u8]>,
    pub logdata: Box<[u8]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Rule(Message),
    /// Something was left out. There is one for each kind of flag, but
    /// [`Flag::Incomplete`] has one for each link of a rule. `link` is where it happened,
    /// an index in `RuleSet::meta`, or `None` when the request was read.
    Flag {
        flag: Flag,
        link: Option<usize>,
    },
}

#[derive(Debug, Default)]
pub(super) struct Report {
    events: Vec<Event>,
    flags: Flags,
}

impl Report {
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn has(&self, flag: Flag) -> bool {
        self.flags.has(flag)
    }

    pub fn set(&mut self, flag: Flag) {
        self.flags.insert(flag);
    }

    pub fn push(&mut self, event: Event) {
        self.events.push(event);
    }
}
