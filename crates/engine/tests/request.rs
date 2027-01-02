// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The values of a request: against libmodsecurity 3.0.19, and what a comparison
//! of sorted values cannot show, such as order, ids, key numbers and limits.

mod request_support;

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use request_support::{add_form, compare, pairs, parse, rules, value};
use waf_engine::body::{Bytes, Processor};
use waf_engine::request::{Flag, Head, Limits, Names, Request, Value};
use waf_engine::seclang::Var;

const FORM: &[u8] = b"application/x-www-form-urlencoded";

fn head(target: &[u8]) -> Head<'_> {
    Head {
        method: b"GET",
        target,
        protocol: b"HTTP/1.1",
        remote_addr: b"192.0.2.7",
        unique_id: b"unique-1",
    }
}

fn limited(target: &[u8], headers: &[(&[u8], &[u8])], limits: &Limits) -> Request {
    let names = Names::new(&rules());
    Request::new(&head(target), headers.iter().copied(), &names, limits)
}

fn request(target: &[u8], headers: &[(&[u8], &[u8])]) -> Request {
    limited(target, headers, &Limits::default())
}

fn single(request: &Request, var: Var) -> Vec<u8> {
    value(request.view(&[]), var)
}

fn all(request: &Request, var: Var) -> Vec<(Vec<u8>, Vec<u8>)> {
    pairs(request.view(&[]), var)
}

fn owned(list: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let bytes = |s: &str| s.as_bytes().to_vec();
    list.iter().map(|&(n, v)| (bytes(n), bytes(v))).collect()
}

fn flags(request: &Request) -> Vec<Flag> {
    Flag::ALL.into_iter().filter(|&f| request.has(f)).collect()
}

fn vectors(text: &str) {
    match compare(&parse(text)) {
        Ok(count) => assert!(count >= 100, "only {count} cases"),
        Err(failures) => panic!("{failures}"),
    }
}

#[test]
fn fixed_vectors() {
    vectors(include_str!("request_support/fixed.tv"));
}

#[test]
fn random_vectors() {
    vectors(include_str!("request_support/random.tv"));
}

/// `ci/reference/request.sh random` runs this on new cases.
#[test]
fn more_cases() {
    let Some(path) = std::env::var_os("WAF_REQUEST_CASES") else {
        return;
    };
    let text = std::fs::read_to_string(path).expect("cases");
    let count = compare(&parse(&text)).unwrap_or_else(|failures| panic!("{failures}"));
    assert!(count > 0);
    println!("{count} cases as in 3.0.19");
}

#[test]
fn the_parts_of_a_target() {
    // target, method, URI, file name, basename, query
    type Parts<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str, &'a str);
    let cases: [Parts<'_>; 10] = [
        ("/a/b?c=1#d=2", "GET", "/a/b?c=1", "/a/b", "b", "c=1"),
        ("/a#?c=1", "GET", "/a", "/a", "a", ""),
        ("http://h/p?q=1", "GET", "/p?q=1", "/p", "p", "q=1"),
        ("http://h", "GET", "/", "/", "", ""),
        ("http://h?x=1", "OPTIONS", "*?x=1", "*", "", "x=1"),
        ("?a=b", "GET", "?a=b", "", "", "a=b"),
        ("*", "OPTIONS", "*", "*", "", ""),
        (
            "/a%2Fb%3f?c=%41",
            "GET",
            "/a/b??c=A",
            "/a/b?",
            "b?",
            "c=%41",
        ),
        ("/x\\y", "GET", "/x\\y", "/x\\y", "y", ""),
        ("noslash", "GET", "noslash", "noslash", "", ""),
    ];
    let names = Names::new(&rules());
    for (target, method, uri, file, base, query) in cases {
        let head = Head {
            method: method.as_bytes(),
            ..head(target.as_bytes())
        };
        let request = Request::new(&head, [], &names, &Limits::default());
        for (var, expected) in [
            (Var::RequestUri, uri),
            (Var::RequestFilename, file),
            (Var::RequestBasename, base),
            (Var::QueryString, query),
            (Var::RequestUriRaw, target),
            (Var::RequestMethod, method),
            (Var::RequestProtocol, "HTTP/1.1"),
        ] {
            let got = String::from_utf8_lossy(&single(&request, var)).into_owned();
            assert_eq!(got, expected, "{var:?} of {target}");
        }
        let line = format!("{method} {target} HTTP/1.1");
        assert_eq!(single(&request, Var::RequestLine), line.as_bytes());
        assert_eq!(
            request.has(Flag::Fragment),
            target.contains('#'),
            "{target}"
        );
    }
}

#[test]
fn values_keep_their_order_and_their_repeats() {
    let headers: [(&[u8], &[u8]); 5] = [
        (b"X-B", b"2"),
        (b"x-b", b"2"),
        (b"Cookie", b"z=1; a=2; z=1"),
        (b"Accept", b" \t*/* \t"),
        (b"cookie", b"A=3"),
    ];
    let mut request = request(b"/?z=1&a=2&z=1&A=3", &headers);
    let names = Names::new(&rules());
    add_form(&mut request, b"y=4&a=5", &names);
    let view = request.view(b"y=4&a=5");
    let headers = owned(&[
        ("X-B", "2"),
        ("x-b", "2"),
        ("Cookie", "z=1; a=2; z=1"),
        ("Accept", "*/*"),
        ("cookie", "A=3"),
    ]);
    assert_eq!(pairs(view, Var::RequestHeaders), headers);
    let cookies = owned(&[("z", "1"), ("a", "2"), ("z", "1"), ("A", "3")]);
    assert_eq!(pairs(view, Var::RequestCookies), cookies);
    let query = [("z", "1"), ("a", "2"), ("z", "1"), ("A", "3")];
    assert_eq!(pairs(view, Var::ArgsGet), owned(&query));
    assert_eq!(pairs(view, Var::ArgsPost), owned(&[("y", "4"), ("a", "5")]));
    let both = [&query[..], &[("y", "4"), ("a", "5")]].concat();
    assert_eq!(pairs(view, Var::Args), owned(&both));
    let names: Vec<_> = owned(&both)
        .into_iter()
        .map(|(n, _)| (n.clone(), n))
        .collect();
    assert_eq!(pairs(view, Var::ArgsNames), names);
    assert_eq!(value(view, Var::ArgsCombinedSize), b"12.000000");
}

/// libmodsecurity 3.0.19 removes space and tab around a header value and no other
/// byte: `@rx ^\s` still matches a value that starts with a line feed.
#[test]
fn only_space_and_tab_are_removed_around_a_header_value() {
    for byte in [0, 1, b'\n', 11, 12, b'\r', 0x85, 0xa0] {
        let value = [b' ', byte, b'\t', b'v', b'\t', byte, b' '];
        let request = request(b"/", &[(b"X", &value), (b"Y", &[b'\t', byte, b' '])]);
        let values: Vec<_> = all(&request, Var::RequestHeaders)
            .into_iter()
            .map(|(_, value)| value)
            .collect();
        assert_eq!(values, [value[1..6].to_vec(), vec![byte]], "{byte}");
    }
    let blank = request(b"/", &[(b"X", b" \t \t")]);
    assert_eq!(all(&blank, Var::RequestHeaders), [(b"X".to_vec(), vec![])]);
}

#[test]
fn variables_that_are_not_kept_here_have_no_values() {
    let request = request(b"/", &[]);
    let view = request.view(&[]);
    for var in [
        Var::Tx,
        Var::Files,
        Var::RequestBody,
        Var::ReqbodyProcessor,
        Var::MatchedVar,
        Var::Xml,
    ] {
        assert!(view.values(var).is_none(), "{var:?}");
    }
    // One value, also when it was never set.
    assert_eq!(single(&request, Var::ArgsCombinedSize), b"");
    assert_eq!(single(&request, Var::RequestBasename), b"");
}

#[test]
fn key_numbers_are_the_same_in_any_case() {
    let rules = rules();
    let names = Names::new(&rules);
    for (name, same) in [("a", "A"), ("b", "B"), ("host", "HOST"), ("q0", "Q0")] {
        let id = names.get(name.as_bytes());
        assert!(id.is_some(), "{name}");
        assert_eq!(id, names.get(same.as_bytes()), "{name}");
    }
    assert!(names.get(b"referer").is_some(), "a macro selects it");
    assert!(names.get(b"x-long-header-name-for-this").is_some());
    // TX names are not names of a request; the others are in no rule.
    for name in ["seen", "c", "", "hosts", "x-long-header-name-for-thit"] {
        assert_eq!(names.get(name.as_bytes()), None, "{name}");
    }
    // Not the same letters, also where setting one bit would make them so.
    assert_eq!(names.get(b"x\ra"), None);
    assert_ne!(names.get(b"a"), names.get(b"b"));

    let headers: [(&[u8], &[u8]); 3] = [
        (b"HOST", b"h"),
        (b"X-Other", b"o"),
        (b"Cookie", b"a=1; B=2; c=3"),
    ];
    let request = request(b"/?A=1&b=2&c=3&a=4", &headers);
    let view = request.view(&[]);
    for var in [
        Var::Args,
        Var::ArgsNames,
        Var::RequestCookies,
        Var::RequestHeaders,
    ] {
        for found in view.values(var).unwrap() {
            assert_eq!(found.key, names.get(found.name), "{:?}", found.name);
        }
    }
    let key = names.get(b"a").unwrap();
    let found = |var| {
        let values = view.values(var).unwrap().with_key(key);
        values.map(|v| v.value.to_vec()).collect::<Vec<_>>()
    };
    assert_eq!(found(Var::Args), [b"1".to_vec(), b"4".to_vec()]);
    assert_eq!(found(Var::ArgsNames), [b"A".to_vec(), b"a".to_vec()]);
    assert_eq!(found(Var::RequestCookies), [b"1".to_vec()]);
    assert_eq!(found(Var::RequestHeaders), Vec::<Vec<u8>>::new());
}

#[test]
fn a_value_has_one_id_for_the_life_of_the_request() {
    let headers: [(&[u8], &[u8]); 3] = [
        (b"Content-Type", FORM),
        (b"Cookie", b"a=1; a=1"),
        (b"X", b"1"),
    ];
    let mut request = request(b"/p?a=1&a=1", &headers);
    assert_eq!(request.processor(), Some(Processor::Form));
    let vars = [
        Var::RequestLine,
        Var::RequestMethod,
        Var::RequestProtocol,
        Var::RequestUri,
        Var::RequestUriRaw,
        Var::RequestFilename,
        Var::RequestBasename,
        Var::QueryString,
        Var::RemoteAddr,
        Var::UniqueId,
        Var::ArgsCombinedSize,
        Var::RequestHeaders,
        Var::RequestHeadersNames,
        Var::RequestCookies,
        Var::RequestCookiesNames,
        Var::Args,
        Var::ArgsNames,
    ];
    let ids = |request: &Request, body: &[u8]| {
        let view = request.view(body);
        let mut seen = HashMap::new();
        for var in vars {
            for v in view.values(var).unwrap() {
                let Value {
                    id, name, value, ..
                } = v;
                let bytes = (name.to_vec(), value.to_vec());
                // An id names one value, whatever variable gave it.
                let old = seen.insert(id, bytes.clone());
                assert!(old.is_none_or(|old| old == bytes), "{var:?}");
            }
        }
        seen
    };
    let before = ids(&request, &[]);
    let body = b"a=1&b=22";
    let names = Names::new(&rules());
    add_form(&mut request, body, &names);
    let after = ids(&request, body);
    let mut gone = Vec::new();
    for (id, bytes) in &before {
        match after.get(id) {
            Some(now) => assert_eq!(now, bytes, "{id:?}"),
            None => gone.push(bytes.1.clone()),
        }
    }
    // The size of the query's arguments alone has an id of its own.
    assert_eq!(gone, [b"4.000000".to_vec()]);
    // Ten single values and two sizes, three headers and two cookies and four
    // arguments, the latter three with a name each.
    assert_eq!(before.len(), 11 + 2 * (3 + 2 + 2));
    assert_eq!(after.len(), 11 + 2 * (3 + 2 + 4));

    let view = request.view(body);
    let of = |var| view.values(var).unwrap().map(|v| v.id).collect::<Vec<_>>();
    let args = of(Var::Args);
    assert_eq!(args.iter().collect::<HashSet<_>>().len(), 4);
    assert_eq!(args[..2], of(Var::ArgsGet));
    assert_eq!(args[2..], of(Var::ArgsPost));
    assert_eq!(of(Var::ArgsNames)[2..], of(Var::ArgsPostNames));
    assert!(args.iter().all(|id| !of(Var::ArgsNames).contains(id)));
    assert!(args.iter().all(|id| id.index() < 2 * (12 + 3 + 2 + 4)));
}

#[test]
fn body_arguments_borrow_from_the_body_or_copy() {
    let mut request = request(b"/", &[(b"Content-Type", FORM)]);
    let names = Names::new(&rules());
    let body = b"plain=text&en%63=a+b".to_vec();
    add_form(&mut request, &body, &names);
    let view = request.view(&body);
    let values: Vec<_> = view.values(Var::ArgsPost).unwrap().collect();
    let inside = |bytes: &[u8]| body.as_ptr_range().contains(&bytes.as_ptr());
    assert_eq!(values.len(), 2);
    assert_eq!(
        (values[0].name, values[0].value),
        (&b"plain"[..], &b"text"[..])
    );
    assert!(inside(values[0].name) && inside(values[0].value));
    assert_eq!(
        (values[1].name, values[1].value),
        (&b"enc"[..], &b"a b"[..])
    );
    assert!(!inside(values[1].name) && !inside(values[1].value));

    // Borrowed bytes of something else than the body are copied.
    let other = b"other".to_vec();
    let mut arguments = request.body_arguments(&body, &names);
    arguments.add(Bytes::Body(&other), Bytes::Built(b"built"));
    drop(arguments);
    drop(other);
    let last = pairs(request.view(&body), Var::ArgsPost);
    assert_eq!(last[2..], owned(&[("other", "built")]));
}

fn form_limit(limit: usize, query: usize, body: usize) -> (usize, usize, bool) {
    let part = |count: usize| vec!["a=1"; count].join("&");
    let target = format!("/?{}", part(query));
    let limits = Limits {
        arguments: limit,
        ..Limits::default()
    };
    let mut request = limited(target.as_bytes(), &[(b"Content-Type", FORM)], &limits);
    let names = Names::new(&rules());
    let body = part(body);
    let parser = add_form(&mut request, body.as_bytes(), &names);
    let view = request.view(body.as_bytes());
    let count = |var| view.values(var).unwrap().count();
    let flag = request.has(Flag::ArgumentsLimit)
        || parser.contains(&waf_engine::body::Flag::ArgumentsLimit);
    let size = value(view, Var::ArgsCombinedSize);
    let kept = count(Var::Args);
    if kept > 0 {
        assert_eq!(size, format!("{}.000000", 2 * kept).as_bytes());
    }
    (count(Var::ArgsGet), count(Var::ArgsPost), flag)
}

#[test]
fn arguments_up_to_the_limit() {
    assert_eq!(Limits::default().arguments, 1000);
    assert_eq!(form_limit(1000, 1000, 0), (1000, 0, false));
    assert_eq!(form_limit(1000, 1001, 0), (1000, 0, true));
    assert_eq!(form_limit(1000, 400, 600), (400, 600, false));
    assert_eq!(form_limit(1000, 400, 601), (400, 600, true));
    assert_eq!(form_limit(1000, 1000, 1), (1000, 0, true));
    assert_eq!(form_limit(0, 1, 0), (0, 0, true));
    assert_eq!(form_limit(0, 0, 1), (0, 0, true));

    // Without a parser that stops by itself.
    let limits = Limits {
        arguments: 1,
        ..Limits::default()
    };
    let mut request = limited(b"/?a=1", &[], &limits);
    assert_eq!(request.arguments_left(), 0);
    assert_eq!(flags(&request), []);
    let names = Names::new(&rules());
    let mut arguments = request.body_arguments(&[], &names);
    arguments.add(Bytes::Built(b"b"), Bytes::Built(b"2"));
    drop(arguments);
    assert_eq!(flags(&request), [Flag::ArgumentsLimit]);
    assert_eq!(all(&request, Var::Args), owned(&[("a", "1")]));
}

#[test]
fn query_decoding_and_both_flags_survive_the_argument_limit() {
    let target = b"/?first+name=Jane%20Doe&note=100%";
    let exact = Limits {
        arguments: 2,
        ..Limits::default()
    };
    let found = limited(target, &[], &exact);
    assert_eq!(flags(&found), [Flag::UrlEncoded]);
    assert_eq!(
        all(&found, Var::ArgsGet),
        owned(&[("first name", "Jane Doe"), ("note", "100%")])
    );

    let one = Limits {
        arguments: 1,
        ..exact
    };
    let found = limited(target, &[], &one);
    assert_eq!(flags(&found), [Flag::ArgumentsLimit, Flag::UrlEncoded]);
    assert_eq!(
        all(&found, Var::ArgsGet),
        owned(&[("first name", "Jane Doe")])
    );
    assert_eq!(single(&found, Var::ArgsCombinedSize), b"18.000000");
    assert_eq!(found.arguments_left(), 0);

    let found = limited(b"/?first+name=Jane%20Doe&note=100%25", &[], &one);
    assert_eq!(flags(&found), [Flag::ArgumentsLimit]);
}

#[test]
fn cookies_and_headers_up_to_the_limit() {
    for (count, over) in [(1000, false), (1001, true)] {
        let cookie = "a;".repeat(count);
        let found = request(b"/", &[(b"Cookie", cookie.as_bytes())]);
        assert_eq!(all(&found, Var::RequestCookies).len(), 1000);
        assert_eq!(found.has(Flag::CookiesLimit), over, "{count}");

        let header: (&[u8], &[u8]) = (b"X", b"1");
        let found = request(b"/", &vec![header; count]);
        assert_eq!(all(&found, Var::RequestHeaders).len(), 1000);
        assert_eq!(found.has(Flag::HeadersLimit), over, "{count}");
    }
    // Over two headers, and what is no cookie does not count.
    let limits = Limits {
        cookies: 2,
        ..Limits::default()
    };
    let two: [(&[u8], &[u8]); 2] = [(b"Cookie", b"a; ;"), (b"Cookie", b"b; ;;")];
    let found = limited(b"/?q=1", &two, &limits);
    assert_eq!(
        all(&found, Var::RequestCookies),
        owned(&[("a", ""), ("b", "")])
    );
    assert_eq!(flags(&found), []);
    let three: [(&[u8], &[u8]); 2] = [(b"Cookie", b"a;b;c"), (b"Cookie", b"d")];
    let found = limited(b"/?q=1", &three, &limits);
    assert_eq!(
        all(&found, Var::RequestCookies),
        owned(&[("a", ""), ("b", "")])
    );
    assert_eq!(flags(&found), [Flag::CookiesLimit]);
    // What comes after the cookies is not one of them.
    assert_eq!(all(&found, Var::ArgsGet), owned(&[("q", "1")]));
}

#[test]
fn bytes_up_to_the_limit() {
    let headers: [(&[u8], &[u8]); 2] = [(b"X", b"123456789"), (b"Y", b"1")];
    let full = request(b"/p%41?a=%41", &headers);
    assert_eq!(flags(&full), []);
    // Every limit from nothing to enough: no panic, and either all or the flag.
    // The line, the decoded URI, address and id, two headers, one decoded value
    // and the size of the arguments are the copies.
    let needed = 24 + 7 + 9 + 8 + 12 + 1 + 8;
    for bytes in 0..2 * needed {
        let limits = Limits {
            bytes,
            ..Limits::default()
        };
        let found = limited(b"/p%41?a=%41", &headers, &limits);
        let vars = [
            Var::RequestLine,
            Var::RequestUri,
            Var::RequestHeaders,
            Var::Args,
            Var::ArgsCombinedSize,
        ];
        if !found.has(Flag::BytesLimit) {
            for var in vars {
                assert_eq!(all(&found, var), all(&full, var), "limit {bytes}");
            }
        }
        assert_eq!(found.has(Flag::BytesLimit), bytes < needed, "limit {bytes}");
    }

    let limits = Limits {
        bytes: 100,
        ..Limits::default()
    };
    let mut found = limited(b"/", &[], &limits);
    let names = Names::new(&rules());
    let mut arguments = found.body_arguments(&[], &names);
    arguments.add(Bytes::Built(b"a"), Bytes::Built(&[b'x'; 100]));
    arguments.add(Bytes::Built(b"b"), Bytes::Built(b"2"));
    drop(arguments);
    assert_eq!(flags(&found), [Flag::BytesLimit]);
    assert_eq!(all(&found, Var::Args), owned(&[("b", "2")]));
}

/// Each of these is the only thing over the limit, so no later one sets the flag for it.
#[test]
fn one_thing_over_the_byte_limit_sets_the_flag() {
    let limits = Limits {
        bytes: 100,
        ..Limits::default()
    };
    let long = [b'x'; 100];
    let after = |found: &Request| {
        assert_eq!(flags(found), [Flag::BytesLimit]);
        assert_eq!(single(found, Var::UniqueId), b"unique-1");
    };

    let line = limited(&[b"/", &long[..]].concat(), &[], &limits);
    after(&line);
    assert_eq!(single(&line, Var::RequestLine), b"");

    // The line fits, its decoded copy does not.
    let target = [b"/%41", &long[..60]].concat();
    let uri = limited(&target, &[], &limits);
    after(&uri);
    assert_eq!(single(&uri, Var::RequestUriRaw), target);
    assert_eq!(single(&uri, Var::RequestUri), b"");

    let header = limited(b"/", &[(b"X", &long), (b"Y", b"1")], &limits);
    after(&header);
    assert_eq!(all(&header, Var::RequestHeaders), owned(&[("Y", "1")]));
}

#[test]
fn an_argument_that_is_left_out_takes_no_bytes() {
    // The line, address and id, 11 bytes for arguments, and the size.
    let limits = Limits {
        bytes: 14 + 9 + 8 + 11 + 9,
        ..Limits::default()
    };
    let mut found = limited(b"/", &[], &limits);
    let names = Names::new(&rules());
    let mut arguments = found.body_arguments(&[], &names);
    // Its name fits, its value does not.
    arguments.add(Bytes::Built(&[b'n'; 15]), Bytes::Built(&[b'v'; 6]));
    arguments.add(Bytes::Built(&[b'n'; 5]), Bytes::Built(&[b'v'; 6]));
    drop(arguments);
    assert_eq!(flags(&found), [Flag::BytesLimit]);
    assert_eq!(all(&found, Var::Args), owned(&[("nnnnn", "vvvvvv")]));
    assert_eq!(single(&found, Var::ArgsCombinedSize), b"11.000000");
}

/// The room for the decoded URI is that of the URI as it came.
#[test]
fn an_encoded_uri_needs_room_for_its_escapes() {
    let head = Head {
        remote_addr: b"",
        unique_id: b"",
        ..head(b"/%41")
    };
    let names = Names::new(&rules());
    for (bytes, uri, left_out) in [(20, "", true), (21, "/A", false)] {
        let limits = Limits {
            bytes,
            ..Limits::default()
        };
        let found = Request::new(&head, [], &names, &limits);
        assert_eq!(single(&found, Var::RequestUri), uri.as_bytes());
        assert_eq!(found.has(Flag::BytesLimit), left_out, "{bytes}");
    }
}

/// Else a sender hides the body from the rules with headers before the Content-Type.
#[test]
fn a_content_type_that_is_left_out_still_selects_the_parser() {
    let headers: [(&[u8], &[u8]); 2] = [(b"X", b"1"), (b"Content-Type", FORM)];
    let few = Limits {
        headers: 1,
        ..Limits::default()
    };
    let small = Limits {
        bytes: 14 + 9 + 8 + 2,
        ..Limits::default()
    };
    for (limits, flag) in [(few, Flag::HeadersLimit), (small, Flag::BytesLimit)] {
        let found = limited(b"/", &headers, &limits);
        assert_eq!(flags(&found), [flag]);
        assert_eq!(all(&found, Var::RequestHeaders), owned(&[("X", "1")]));
        assert_eq!(found.processor(), Some(Processor::Form), "{flag:?}");
    }
}

#[test]
fn the_last_content_type_counts_and_a_second_one_is_told() {
    let text: &[u8] = b"text/plain";
    let parts: &[u8] = b"multipart/form-data; boundary=b";
    let one = request(b"/", &[(b"Content-Type", FORM)]);
    assert_eq!(flags(&one), []);
    assert_eq!(one.content_type(), FORM);
    assert_eq!(request(b"/", &[]).content_type(), b"");

    for (headers, last, processor) in [
        ([FORM, parts], parts, Processor::Multipart),
        ([parts, FORM], FORM, Processor::Form),
        ([parts, text], text, Processor::Multipart),
        ([FORM, FORM], FORM, Processor::Form),
    ] {
        let headers = headers.map(|value| (&b"content-type"[..], value));
        let found = request(b"/", &headers);
        assert_eq!(flags(&found), [Flag::DuplicateContentType]);
        assert_eq!(found.content_type(), last);
        assert_eq!(found.processor(), Some(processor));
    }

    // A header over the limit still counts.
    let few = Limits {
        headers: 1,
        ..Limits::default()
    };
    let headers: [(&[u8], &[u8]); 2] = [(b"Content-Type", FORM), (b"Content-Type", parts)];
    let found = limited(b"/", &headers, &few);
    assert_eq!(
        flags(&found),
        [Flag::HeadersLimit, Flag::DuplicateContentType]
    );
    assert_eq!(found.content_type(), parts);
    assert_eq!(found.processor(), Some(Processor::Multipart));
}

#[test]
fn a_body_without_arguments_needs_no_bytes() {
    let limits = Limits {
        bytes: 18 + 9 + 8 + 8,
        ..Limits::default()
    };
    let mut found = limited(b"/?a=1", &[], &limits);
    assert_eq!(flags(&found), []);
    drop(found.body_arguments(&[], &Names::new(&rules())));
    assert_eq!(flags(&found), []);
    assert_eq!(single(&found, Var::ArgsCombinedSize), b"2.000000");
}

/// Work per byte, also for the shapes that made a parser quadratic. A quadratic
/// one takes minutes on these.
#[test]
fn long_heads_take_little_time() {
    let limits = Limits {
        arguments: usize::MAX,
        cookies: usize::MAX,
        headers: usize::MAX,
        bytes: 32 << 20,
    };
    let start = Instant::now();
    // Blanks to a cookie that a header value keeps: they are inside it.
    let blanks = [&b"x;"[..], &b" ".repeat(1 << 21), b"a=1"].concat();
    let many = b"a;".repeat(1 << 19);
    let empty = b"; ".repeat(1 << 19);
    let equals = b"=".repeat(1 << 20);
    for (cookie, count) in [(&blanks, 2), (&many, 1 << 19), (&empty, 0), (&equals, 1)] {
        let found = limited(b"/", &[(b"Cookie", cookie)], &limits);
        assert_eq!(all(&found, Var::RequestCookies).len(), count);
    }
    let escapes = [&b"/"[..], &b"%".repeat(1 << 20)].concat();
    let found = limited(&escapes, &[], &limits);
    assert_eq!(single(&found, Var::RequestUri), escapes);
    let target = [&b"/?"[..], &b"a&".repeat(1 << 19)].concat();
    let found = limited(&target, &[], &limits);
    assert_eq!(all(&found, Var::Args).len(), 1 << 19);
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
}
