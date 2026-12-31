// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Reads the files written by ci/reference/request.sh and writes the values of a
//! [`Request`] in the same form. ci/reference/request.cc describes the format.

use std::fmt::Write;

use waf_engine::body::{Bytes, File, Flag as BodyFlag, Processor, Sink, form};
use waf_engine::request::{Arguments, Flag, Head, Limits, Names, Request, View};
use waf_engine::seclang::{self, MemoryLoader, RuleSet, Source, Support, Var};

/// A rule set that selects by name in each place where a rule can.
pub fn rules() -> RuleSet {
    let text = "SecRule REQUEST_HEADERS:Host|REQUEST_HEADERS:x-a|ARGS:a|ARGS:B|ARGS:x|\
                REQUEST_COOKIES:A|REQUEST_HEADERS:X-Long-Header-Name-For-This \
                \"@unconditionalMatch\" \"id:1,phase:1,pass,msg:'%{request_headers.referer}',\
                ctl:ruleRemoveTargetById=1;ARGS:q0,setvar:tx.seen=1\"\n\
                SecRule TX:seen|REQUEST_COOKIES:b \"@unconditionalMatch\" \
                \"id:2,phase:1,pass\"\n";
    let first = Source {
        name: "main.conf".into(),
        bytes: text.as_bytes().into(),
    };
    seclang::load(
        first,
        &MemoryLoader::new(),
        &Support::crs(),
        &seclang::Limits::default(),
    )
    .unwrap_or_else(|error| panic!("{error}"))
    .rules
}

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len().is_multiple_of(2), "bad field {text:?}");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// One request and what libmodsecurity 3.0.19 makes of it.
#[derive(Debug)]
pub struct Case {
    pub name: String,
    pub arguments: Option<usize>,
    pub body: Vec<u8>,
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub protocol: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub expected: String,
}

pub fn parse(text: &str) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut name = "";
    for line in text.lines() {
        if let Some(comment) = line.strip_prefix('#') {
            name = comment.trim();
            continue;
        }
        let (input, expected) = line.split_once(" |").expect("a result");
        let fields: Vec<_> = input.split(' ').map(unhex).collect();
        assert!(fields.len() >= 5 && fields.len() % 2 == 1, "{name}");
        let conf = std::str::from_utf8(&fields[0]).expect("conf");
        let arguments = (!conf.is_empty()).then(|| {
            let number = conf.trim().strip_prefix("SecArgumentsLimit ");
            number.and_then(|n| n.parse().ok()).expect("conf")
        });
        cases.push(Case {
            name: name.into(),
            arguments,
            body: fields[1].clone(),
            method: fields[2].clone(),
            target: fields[3].clone(),
            protocol: [b"HTTP/", &fields[4][..]].concat(),
            headers: fields[5..]
                .chunks(2)
                .map(|pair| (pair[0].clone(), pair[1].clone()))
                .collect(),
            expected: expected.trim().into(),
        });
    }
    cases
}

/// Gives what the form parser finds in a body to a [`Request`].
pub struct Body<'r, 'b> {
    pub arguments: Arguments<'r, 'b>,
    pub flags: Vec<BodyFlag>,
}

impl<'b> Sink<'b> for Body<'_, 'b> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        self.arguments.add(name, value);
    }

    fn file(&mut self, _: File<'b, '_>) {}

    fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}

    fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}

    fn flag(&mut self, flag: BodyFlag) {
        self.flags.push(flag);
    }
}

/// Parses a form body into the request. Returns the flags of the parser.
pub fn add_form(request: &mut Request, body: &[u8], names: &Names) -> Vec<BodyFlag> {
    let left = request.arguments_left();
    let mut sink = Body {
        arguments: request.body_arguments(body, names),
        flags: Vec::new(),
    };
    // The error is about arguments over the limit; there is a flag for that.
    let _ = form::parse(body, left, &mut sink);
    sink.flags
}

/// The request of a case, and whether a `URLENCODED_ERROR` came from it.
pub fn run(case: &Case, names: &Names) -> (Request, bool) {
    let head = Head {
        method: &case.method,
        target: &case.target,
        protocol: &case.protocol,
        remote_addr: b"192.0.2.7",
        unique_id: b"unique-1",
    };
    let mut limits = Limits::default();
    if let Some(arguments) = case.arguments {
        limits.arguments = arguments;
    }
    let headers = case.headers.iter().map(|(n, v)| (&n[..], &v[..]));
    let mut request = Request::new(&head, headers, names, &limits);
    let mut url_error = request.has(Flag::UrlEncoded);
    if request.processor() == Some(Processor::Form) {
        let flags = add_form(&mut request, &case.body, names);
        url_error |= flags.contains(&BodyFlag::UrlEncoded);
    }
    (request, url_error)
}

/// The values of a variable as (name, value), in the order of the request.
pub fn pairs(view: View<'_>, var: Var) -> Vec<(Vec<u8>, Vec<u8>)> {
    let values = view.values(var).unwrap_or_else(|| panic!("{var:?}"));
    values
        .map(|v| (v.name.to_vec(), v.value.to_vec()))
        .collect()
}

/// The one value of a variable that is not a collection.
pub fn value(view: View<'_>, var: Var) -> Vec<u8> {
    let mut all = pairs(view, var);
    assert_eq!(all.len(), 1, "{var:?}");
    all.remove(0).1
}

/// The result of a case in the words of request.cc.
pub fn results(case: &Case, request: &Request, url_error: bool) -> String {
    const SINGLE: [(&str, Var); 11] = [
        ("line", Var::RequestLine),
        ("meth", Var::RequestMethod),
        ("ver", Var::RequestProtocol),
        ("uri", Var::RequestUri),
        ("raw", Var::RequestUriRaw),
        ("file", Var::RequestFilename),
        ("base", Var::RequestBasename),
        ("qs", Var::QueryString),
        ("addr", Var::RemoteAddr),
        ("uid", Var::UniqueId),
        ("size", Var::ArgsCombinedSize),
    ];
    const SETS: [(&str, Var); 10] = [
        ("h", Var::RequestHeaders),
        ("hn", Var::RequestHeadersNames),
        ("c", Var::RequestCookies),
        ("cn", Var::RequestCookiesNames),
        ("a", Var::Args),
        ("an", Var::ArgsNames),
        ("g", Var::ArgsGet),
        ("gn", Var::ArgsGetNames),
        ("p", Var::ArgsPost),
        ("pn", Var::ArgsPostNames),
    ];
    let view = request.view(&case.body);
    let mut words = Vec::new();
    for (tag, var) in SINGLE {
        words.push(format!("{tag}:{}", hex(&value(view, var))));
    }
    let processor = request.processor().map_or("", Processor::name);
    words.push(format!("proc:{}", hex(processor.as_bytes())));
    let error: &[u8] = if url_error { b"1" } else { b"0" };
    words.push(format!("urlerr:{}", hex(error)));
    for (tag, var) in SETS {
        let mut all = pairs(view, var);
        all.sort();
        for (name, value) in all {
            words.push(format!("{tag}:{}:{}", hex(&name), hex(&value)));
        }
    }
    words.join(" ")
}

/// Compares every case. The message names the first few that differ and the words
/// that are only on one side.
pub fn compare(cases: &[Case]) -> Result<usize, String> {
    let rules = rules();
    let names = Names::new(&rules);
    let mut failures = Vec::new();
    for case in cases {
        let (request, url_error) = run(case, &names);
        let ours = results(case, &request, url_error);
        if ours != case.expected {
            let only = |a: &str, b: &str| {
                let b: Vec<_> = b.split(' ').collect();
                let a = a.split(' ').filter(|w| !b.contains(w));
                a.collect::<Vec<_>>().join(" ")
            };
            failures.push(format!(
                "{}: method {:?} target {:?}\n  3.0.19: {}\n  ours:   {}",
                case.name,
                String::from_utf8_lossy(&case.method),
                String::from_utf8_lossy(&case.target),
                only(&case.expected, &ours),
                only(&ours, &case.expected),
            ));
        }
        assert_eq!(
            request.has(Flag::Fragment),
            case.target.contains(&b'#'),
            "{}",
            case.name
        );
        assert!(!request.has(Flag::BytesLimit), "{}", case.name);
    }
    if failures.is_empty() {
        return Ok(cases.len());
    }
    let shown = failures.iter().take(12).cloned().collect::<Vec<_>>();
    Err(format!(
        "{} of {} differ\n{}",
        failures.len(),
        cases.len(),
        shown.join("\n")
    ))
}
