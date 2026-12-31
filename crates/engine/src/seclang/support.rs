// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The names that rules can use, and the table of those that the caller supports.

use std::marker::PhantomData;

/// A closed list of names. Names compare without case; the first one is used in messages.
pub trait Name: Copy + Eq + 'static {
    const ALL: &'static [Self];
    fn name(self) -> &'static str;
    fn from_name(name: &[u8]) -> Option<Self>;
    #[doc(hidden)]
    fn bit(self) -> u128;
}

macro_rules! names {
    ($(#[$meta:meta])* $enum:ident { $($variant:ident = $name:literal $(| $alias:literal)*,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum $enum { $($variant,)+ }

        // The set is a u128.
        const _: () = assert!([$($enum::$variant),+].len() <= 128);

        impl Name for $enum {
            const ALL: &'static [Self] = &[$(Self::$variant,)+];

            fn name(self) -> &'static str {
                match self { $(Self::$variant => $name,)+ }
            }

            fn from_name(name: &[u8]) -> Option<Self> {
                $(if name.eq_ignore_ascii_case($name.as_bytes())
                    $(|| name.eq_ignore_ascii_case($alias.as_bytes()))* {
                    return Some(Self::$variant);
                })+
                None
            }

            fn bit(self) -> u128 {
                1 << (self as u8)
            }
        }
    };
}

names! {
    /// Variables and collections.
    Var {
        Args = "ARGS",
        ArgsNames = "ARGS_NAMES",
        ArgsGet = "ARGS_GET",
        ArgsGetNames = "ARGS_GET_NAMES",
        ArgsPost = "ARGS_POST",
        ArgsPostNames = "ARGS_POST_NAMES",
        ArgsCombinedSize = "ARGS_COMBINED_SIZE",
        AuthType = "AUTH_TYPE",
        Duration = "DURATION",
        Env = "ENV",
        Files = "FILES",
        FilesCombinedSize = "FILES_COMBINED_SIZE",
        FileNames = "FILES_NAMES",
        FilesSizes = "FILES_SIZES",
        FilesTmpContent = "FILES_TMP_CONTENT",
        FilesTmpNames = "FILES_TMPNAMES",
        FullRequest = "FULL_REQUEST",
        FullRequestLength = "FULL_REQUEST_LENGTH",
        Geo = "GEO",
        Global = "GLOBAL",
        HighestSeverity = "HIGHEST_SEVERITY",
        InboundDataError = "INBOUND_DATA_ERROR",
        Ip = "IP",
        MatchedVar = "MATCHED_VAR",
        MatchedVarName = "MATCHED_VAR_NAME",
        MatchedVars = "MATCHED_VARS",
        MatchedVarsNames = "MATCHED_VARS_NAMES",
        ModsecBuild = "MODSEC_BUILD",
        MultipartBoundaryQuoted = "MULTIPART_BOUNDARY_QUOTED",
        MultipartBoundaryWhitespace = "MULTIPART_BOUNDARY_WHITESPACE",
        MultipartCrlfLfLines = "MULTIPART_CRLF_LF_LINES",
        MultipartDataAfter = "MULTIPART_DATA_AFTER",
        MultipartDataBefore = "MULTIPART_DATA_BEFORE",
        MultipartFileLimitExceeded = "MULTIPART_FILE_LIMIT_EXCEEDED",
        MultipartFilename = "MULTIPART_FILENAME",
        MultipartHeaderFolding = "MULTIPART_HEADER_FOLDING",
        MultipartInvalidHeaderFolding = "MULTIPART_INVALID_HEADER_FOLDING",
        MultipartInvalidPart = "MULTIPART_INVALID_PART",
        MultipartInvalidQuoting = "MULTIPART_INVALID_QUOTING",
        MultipartLfLine = "MULTIPART_LF_LINE",
        MultipartMissingSemicolon = "MULTIPART_MISSING_SEMICOLON" | "MULTIPART_SEMICOLON_MISSING",
        MultipartName = "MULTIPART_NAME",
        MultipartPartHeaders = "MULTIPART_PART_HEADERS",
        MultipartStrictError = "MULTIPART_STRICT_ERROR",
        MultipartUnmatchedBoundary = "MULTIPART_UNMATCHED_BOUNDARY",
        OutboundDataError = "OUTBOUND_DATA_ERROR",
        PathInfo = "PATH_INFO",
        QueryString = "QUERY_STRING",
        RemoteAddr = "REMOTE_ADDR",
        RemoteHost = "REMOTE_HOST",
        RemotePort = "REMOTE_PORT",
        RemoteUser = "REMOTE_USER",
        ReqbodyError = "REQBODY_ERROR",
        ReqbodyErrorMsg = "REQBODY_ERROR_MSG",
        ReqbodyProcessor = "REQBODY_PROCESSOR",
        ReqbodyProcessorError = "REQBODY_PROCESSOR_ERROR",
        ReqbodyProcessorErrorMsg = "REQBODY_PROCESSOR_ERROR_MSG",
        RequestBasename = "REQUEST_BASENAME",
        RequestBody = "REQUEST_BODY",
        RequestBodyLength = "REQUEST_BODY_LENGTH",
        RequestCookies = "REQUEST_COOKIES",
        RequestCookiesNames = "REQUEST_COOKIES_NAMES",
        RequestFilename = "REQUEST_FILENAME",
        RequestHeaders = "REQUEST_HEADERS",
        RequestHeadersNames = "REQUEST_HEADERS_NAMES",
        RequestLine = "REQUEST_LINE",
        RequestMethod = "REQUEST_METHOD",
        RequestProtocol = "REQUEST_PROTOCOL",
        RequestUri = "REQUEST_URI",
        RequestUriRaw = "REQUEST_URI_RAW",
        Resource = "RESOURCE",
        ResponseBody = "RESPONSE_BODY",
        ResponseContentLength = "RESPONSE_CONTENT_LENGTH",
        ResponseContentType = "RESPONSE_CONTENT_TYPE",
        ResponseHeaders = "RESPONSE_HEADERS",
        ResponseHeadersNames = "RESPONSE_HEADERS_NAMES",
        ResponseProtocol = "RESPONSE_PROTOCOL",
        ResponseStatus = "RESPONSE_STATUS",
        Rule = "RULE",
        ServerAddr = "SERVER_ADDR",
        ServerName = "SERVER_NAME",
        ServerPort = "SERVER_PORT",
        Session = "SESSION",
        SessionId = "SESSIONID",
        StatusLine = "STATUS_LINE",
        Time = "TIME",
        TimeDay = "TIME_DAY",
        TimeEpoch = "TIME_EPOCH",
        TimeHour = "TIME_HOUR",
        TimeMin = "TIME_MIN",
        TimeMon = "TIME_MON",
        TimeSec = "TIME_SEC",
        TimeWday = "TIME_WDAY",
        TimeYear = "TIME_YEAR",
        Tx = "TX",
        UniqueId = "UNIQUE_ID",
        UrlencodedError = "URLENCODED_ERROR",
        User = "USER",
        UserId = "USERID",
        WebAppId = "WEBAPPID",
        Xml = "XML",
    }
}

impl Var {
    /// The variable is a collection: `NAME:key` selects one value.
    #[must_use]
    pub fn has_keys(self) -> bool {
        matches!(
            self,
            Self::Args
                | Self::ArgsNames
                | Self::ArgsGet
                | Self::ArgsGetNames
                | Self::ArgsPost
                | Self::ArgsPostNames
                | Self::Env
                | Self::Files
                | Self::FileNames
                | Self::FilesSizes
                | Self::FilesTmpContent
                | Self::FilesTmpNames
                | Self::Geo
                | Self::Global
                | Self::Ip
                | Self::MatchedVars
                | Self::MatchedVarsNames
                | Self::MultipartFilename
                | Self::MultipartName
                | Self::MultipartPartHeaders
                | Self::RequestCookies
                | Self::RequestCookiesNames
                | Self::RequestHeaders
                | Self::RequestHeadersNames
                | Self::Resource
                | Self::ResponseHeaders
                | Self::ResponseHeadersNames
                | Self::Rule
                | Self::Session
                | Self::Tx
                | Self::User
                | Self::Xml
        )
    }
}

names! {
    /// Operators, without the `@`.
    Op {
        BeginsWith = "beginsWith",
        Contains = "contains",
        ContainsWord = "containsWord",
        DetectSqli = "detectSQLi",
        DetectXss = "detectXSS",
        EndsWith = "endsWith",
        Eq = "eq",
        FuzzyHash = "fuzzyHash",
        Ge = "ge",
        GeoLookup = "geoLookup",
        Gt = "gt",
        InspectFile = "inspectFile",
        IpMatch = "ipMatch",
        IpMatchFromFile = "ipMatchFromFile" | "ipMatchF",
        Le = "le",
        Lt = "lt",
        NoMatch = "noMatch",
        Pm = "pm",
        PmFromFile = "pmFromFile" | "pmf",
        Rbl = "rbl",
        Rx = "rx",
        RxGlobal = "rxGlobal",
        Streq = "streq",
        Strmatch = "strmatch",
        UnconditionalMatch = "unconditionalMatch",
        ValidateByteRange = "validateByteRange",
        ValidateDtd = "validateDTD",
        ValidateHash = "validateHash",
        ValidateSchema = "validateSchema",
        ValidateUrlEncoding = "validateUrlEncoding",
        ValidateUtf8Encoding = "validateUtf8Encoding",
        VerifyCc = "verifyCC",
        VerifyCpf = "verifyCPF",
        VerifySsn = "verifySSN",
        VerifySvnr = "verifySVNR",
        Within = "within",
    }
}

impl Op {
    /// The argument names a data file.
    #[must_use]
    pub fn reads_file(self) -> bool {
        matches!(self, Self::PmFromFile | Self::IpMatchFromFile)
    }

    /// `%{...}` in the argument is replaced for every request.
    #[must_use]
    pub fn expands_macros(self) -> bool {
        matches!(
            self,
            Self::BeginsWith
                | Self::Contains
                | Self::ContainsWord
                | Self::EndsWith
                | Self::Eq
                | Self::Ge
                | Self::Gt
                | Self::Le
                | Self::Lt
                | Self::Rx
                | Self::RxGlobal
                | Self::Streq
                | Self::Strmatch
                | Self::Within
        )
    }
}

names! {
    /// Transformations, without `none`: that one only empties the list.
    Transform {
        Base64Decode = "base64Decode",
        Base64DecodeExt = "base64DecodeExt",
        Base64Encode = "base64Encode",
        CmdLine = "cmdLine",
        CompressWhitespace = "compressWhitespace",
        CssDecode = "cssDecode",
        EscapeSeqDecode = "escapeSeqDecode",
        HexDecode = "hexDecode",
        HexEncode = "hexEncode",
        HtmlEntityDecode = "htmlEntityDecode",
        JsDecode = "jsDecode",
        Length = "length",
        Lowercase = "lowercase",
        Md5 = "md5",
        NormalizePath = "normalizePath" | "normalisePath",
        NormalizePathWin = "normalizePathWin" | "normalisePathWin",
        ParityEven7bit = "parityEven7bit",
        ParityOdd7bit = "parityOdd7bit",
        ParityZero7bit = "parityZero7bit",
        RemoveComments = "removeComments",
        RemoveCommentsChar = "removeCommentsChar",
        RemoveNulls = "removeNulls",
        RemoveWhitespace = "removeWhitespace",
        ReplaceComments = "replaceComments",
        ReplaceNulls = "replaceNulls",
        Sha1 = "sha1",
        SqlHexDecode = "sqlHexDecode",
        Trim = "trim",
        TrimLeft = "trimLeft",
        TrimRight = "trimRight",
        Uppercase = "uppercase",
        UrlDecode = "urlDecode",
        UrlDecodeUni = "urlDecodeUni",
        UrlEncode = "urlEncode",
        Utf8ToUnicode = "utf8toUnicode",
    }
}

names! {
    /// Actions.
    Action {
        Accuracy = "accuracy",
        Allow = "allow",
        Append = "append",
        AuditLog = "auditlog",
        Block = "block",
        Capture = "capture",
        Chain = "chain",
        Ctl = "ctl",
        Deny = "deny",
        DeprecateVar = "deprecatevar",
        Drop = "drop",
        Exec = "exec",
        ExpireVar = "expirevar",
        Id = "id",
        InitCol = "initcol",
        Log = "log",
        LogData = "logdata",
        Maturity = "maturity",
        Msg = "msg",
        MultiMatch = "multiMatch",
        NoAuditLog = "noauditlog",
        NoLog = "nolog",
        Pass = "pass",
        Pause = "pause",
        Phase = "phase",
        Prepend = "prepend",
        Proxy = "proxy",
        Redirect = "redirect",
        Rev = "rev",
        SanitizeArg = "sanitiseArg" | "sanitizeArg",
        SanitizeMatched = "sanitiseMatched" | "sanitizeMatched",
        SanitizeMatchedBytes = "sanitiseMatchedBytes" | "sanitizeMatchedBytes",
        SanitizeRequestHeader = "sanitiseRequestHeader" | "sanitizeRequestHeader",
        SanitizeResponseHeader = "sanitiseResponseHeader" | "sanitizeResponseHeader",
        SetEnv = "setenv",
        SetRsc = "setrsc",
        SetSid = "setsid",
        SetUid = "setuid",
        SetVar = "setvar",
        Severity = "severity",
        Skip = "skip",
        SkipAfter = "skipAfter",
        Status = "status",
        T = "t",
        Tag = "tag",
        Ver = "ver",
        XmlNs = "xmlns",
    }
}

impl Action {
    /// Never has a value.
    pub(crate) fn is_flag(self) -> bool {
        matches!(
            self,
            Self::AuditLog
                | Self::Block
                | Self::Capture
                | Self::Chain
                | Self::Deny
                | Self::Drop
                | Self::Log
                | Self::MultiMatch
                | Self::NoAuditLog
                | Self::NoLog
                | Self::Pass
        )
    }

    /// Decides what happens to the request.
    pub(crate) fn is_disruptive(self) -> bool {
        matches!(
            self,
            Self::Allow
                | Self::Block
                | Self::Deny
                | Self::Drop
                | Self::Pass
                | Self::Proxy
                | Self::Redirect
        )
    }
}

names! {
    /// Options of the `ctl` action.
    CtlName {
        AuditEngine = "auditEngine",
        AuditLogParts = "auditLogParts",
        DebugLogLevel = "debugLogLevel",
        ForceRequestBodyVariable = "forceRequestBodyVariable",
        ParseXmlIntoArgs = "parseXmlIntoArgs",
        RequestBodyAccess = "requestBodyAccess",
        RequestBodyLimit = "requestBodyLimit",
        RequestBodyProcessor = "requestBodyProcessor",
        ResponseBodyAccess = "responseBodyAccess",
        ResponseBodyLimit = "responseBodyLimit",
        RuleEngine = "ruleEngine",
        RuleRemoveById = "ruleRemoveById",
        RuleRemoveByMsg = "ruleRemoveByMsg",
        RuleRemoveByTag = "ruleRemoveByTag",
        RuleRemoveTargetById = "ruleRemoveTargetById",
        RuleRemoveTargetByMsg = "ruleRemoveTargetByMsg",
        RuleRemoveTargetByTag = "ruleRemoveTargetByTag",
    }
}

/// A set of names of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Set<T>(u128, PhantomData<T>);

impl<T: Name> Set<T> {
    #[must_use]
    pub fn of(names: &[T]) -> Self {
        Self(names.iter().fold(0, |set, n| set | n.bit()), PhantomData)
    }

    #[must_use]
    pub fn all() -> Self {
        Self::of(T::ALL)
    }

    #[must_use]
    pub fn has(self, name: T) -> bool {
        self.0 & name.bit() != 0
    }

    pub fn insert(&mut self, name: T) {
        self.0 |= name.bit();
    }

    pub fn remove(&mut self, name: T) {
        self.0 &= !name.bit();
    }
}

/// What the engine behind the parser can do. A rule that needs more is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Support {
    pub vars: Set<Var>,
    pub operators: Set<Op>,
    pub transforms: Set<Transform>,
    pub actions: Set<Action>,
    pub ctls: Set<CtlName>,
    /// Index 0 is phase 1.
    pub phases: [bool; 5],
}

impl Support {
    /// What the request side of CRS uses, and the `ModSecurity` base rules 200000 to 200007.
    #[must_use]
    pub fn crs() -> Self {
        use {Action as A, CtlName as C, Op as O, Transform as T, Var as V};
        Self {
            vars: Set::of(&[
                V::Args,
                V::ArgsNames,
                V::ArgsGet,
                V::ArgsGetNames,
                V::ArgsPost,
                V::ArgsPostNames,
                V::ArgsCombinedSize,
                V::Files,
                V::FilesCombinedSize,
                V::FileNames,
                V::InboundDataError,
                V::MatchedVar,
                V::MatchedVarName,
                V::MatchedVars,
                V::MatchedVarsNames,
                V::MultipartBoundaryQuoted,
                V::MultipartBoundaryWhitespace,
                V::MultipartCrlfLfLines,
                V::MultipartDataAfter,
                V::MultipartDataBefore,
                V::MultipartHeaderFolding,
                V::MultipartInvalidHeaderFolding,
                V::MultipartInvalidPart,
                V::MultipartInvalidQuoting,
                V::MultipartLfLine,
                V::MultipartMissingSemicolon,
                V::MultipartPartHeaders,
                V::MultipartStrictError,
                V::MultipartUnmatchedBoundary,
                V::QueryString,
                V::RemoteAddr,
                V::ReqbodyError,
                V::ReqbodyErrorMsg,
                V::ReqbodyProcessor,
                V::ReqbodyProcessorError,
                V::ReqbodyProcessorErrorMsg,
                V::RequestBasename,
                V::RequestBody,
                V::RequestBodyLength,
                V::RequestCookies,
                V::RequestCookiesNames,
                V::RequestFilename,
                V::RequestHeaders,
                V::RequestHeadersNames,
                V::RequestLine,
                V::RequestMethod,
                V::RequestProtocol,
                V::RequestUri,
                V::RequestUriRaw,
                V::Tx,
                V::UniqueId,
                V::UrlencodedError,
                V::Xml,
            ]),
            operators: Set::of(&[
                O::BeginsWith,
                O::Contains,
                O::DetectSqli,
                O::DetectXss,
                O::EndsWith,
                O::Eq,
                O::Ge,
                O::Gt,
                O::IpMatch,
                O::Le,
                O::Lt,
                O::Pm,
                O::PmFromFile,
                O::Rx,
                O::Streq,
                O::UnconditionalMatch,
                O::ValidateByteRange,
                O::ValidateUrlEncoding,
                O::ValidateUtf8Encoding,
                O::Within,
            ]),
            transforms: Set::of(&[
                T::Base64Decode,
                T::CmdLine,
                T::CompressWhitespace,
                T::CssDecode,
                T::EscapeSeqDecode,
                T::HexEncode,
                T::HtmlEntityDecode,
                T::JsDecode,
                T::Length,
                T::Lowercase,
                T::NormalizePath,
                T::NormalizePathWin,
                T::RemoveCommentsChar,
                T::RemoveNulls,
                T::RemoveWhitespace,
                T::ReplaceComments,
                T::Sha1,
                T::UrlDecodeUni,
                T::Utf8ToUnicode,
            ]),
            actions: Set::of(&[
                A::Accuracy,
                A::Allow,
                A::AuditLog,
                A::Block,
                A::Capture,
                A::Chain,
                A::Ctl,
                A::Deny,
                A::Drop,
                A::Id,
                A::Log,
                A::LogData,
                A::Maturity,
                A::Msg,
                A::MultiMatch,
                A::NoAuditLog,
                A::NoLog,
                A::Pass,
                A::Phase,
                A::Redirect,
                A::Rev,
                A::SetVar,
                A::Severity,
                A::SkipAfter,
                A::Status,
                A::T,
                A::Tag,
                A::Ver,
            ]),
            ctls: Set::of(&[
                C::ForceRequestBodyVariable,
                C::RequestBodyProcessor,
                C::RuleEngine,
                C::RuleRemoveById,
                C::RuleRemoveByTag,
                C::RuleRemoveTargetById,
                C::RuleRemoveTargetByTag,
            ]),
            phases: [true, true, false, false, false],
        }
    }
}
