// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The form parser itself: what it borrows, what it says about dropped input, and
//! that it agrees with a plain version of itself on made-up bodies.

use waf_engine::body::{Bytes, Error, File, Flag, Limits, Processor, Sink, form, parse};

#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    /// Name and value, and whether each is borrowed from the body.
    arguments: Vec<(Vec<u8>, Vec<u8>, bool, bool)>,
    flags: Vec<Flag>,
}

impl<'b> Sink<'b> for Seen {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        let body = |bytes| matches!(bytes, Bytes::Body(_));
        self.arguments
            .push((name.to_vec(), value.to_vec(), body(name), body(value)));
    }

    fn file(&mut self, file: File<'b, '_>) {
        panic!("a form has no {file:?}");
    }

    fn filename(&mut self, _: Bytes<'b, '_>, filename: Bytes<'b, '_>) {
        panic!("a form has no {filename:?}");
    }

    fn part_header(&mut self, _: Bytes<'b, '_>, line: Bytes<'b, '_>) {
        panic!("a form has no {line:?}");
    }

    fn flag(&mut self, flag: Flag) {
        self.flags.push(flag);
    }
}

fn run(body: &[u8], arguments: usize) -> (Seen, Result<(), Error>) {
    let mut seen = Seen::default();
    let result = form::parse(body, arguments, &mut seen);
    (seen, result)
}

#[test]
fn only_changed_text_is_copied() {
    let (seen, result) = run(b"plain=text&a+b=text&c=%41&d%31=+", 10);
    let kept: Vec<_> = seen.arguments.iter().map(|a| (a.2, a.3)).collect();
    assert_eq!(
        kept,
        [(true, true), (false, true), (true, false), (false, false)]
    );
    assert_eq!(seen.arguments[3].0, b"d1");
    assert_eq!(seen.arguments[3].1, b" ");
    assert_eq!((seen.flags, result), (vec![], Ok(())));
}

#[test]
fn arguments_over_the_limit_are_reported() {
    for limit in 0..5 {
        let (seen, result) = run(b"a=1&b=2&c=3", limit);
        assert_eq!(seen.arguments.len(), limit.min(3), "{limit}");
        if limit < 3 {
            assert_eq!(seen.flags, [Flag::ArgumentsLimit], "{limit}");
            assert_eq!(result, Err(Error::ArgumentsLimit), "{limit}");
        } else {
            assert_eq!((seen.flags, result), (vec![], Ok(())), "{limit}");
        }
    }
    // Nothing is left out here.
    assert_eq!(run(b"", 0), (Seen::default(), Ok(())));
}

#[test]
fn a_flag_is_given_once() {
    let (seen, _) = run(b"a=%&b=%&c=%&d=%", 2);
    assert_eq!(seen.flags, [Flag::UrlEncoded, Flag::ArgumentsLimit]);
}

#[test]
fn a_body_over_the_no_files_limit_is_not_parsed() {
    let limits = Limits {
        no_files: 3,
        ..Limits::default()
    };
    let mut seen = Seen::default();
    assert_eq!(
        parse(Processor::Form, b"", b"a=1", &limits, &mut seen),
        Ok(())
    );
    assert_eq!(seen.arguments.len(), 1);
    let mut seen = Seen::default();
    let result = parse(Processor::Form, b"", b"a=12", &limits, &mut seen);
    assert_eq!(result, Err(Error::NoFilesLimit));
    assert_eq!(seen.arguments, []);
    assert_eq!(seen.flags, [Flag::InboundData]);
}

type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

/// The same rules without any search or borrowing.
fn plain(body: &[u8]) -> (Pairs, bool) {
    let mut out = Vec::new();
    let mut bad = false;
    let mut pairs: Vec<&[u8]> = body.split(|&b| b == b'&').collect();
    if pairs.last() == Some(&&b""[..]) {
        pairs.pop();
    }
    for pair in pairs {
        let mut parts = pair.splitn(2, |&b| b == b'=');
        let mut decoded = [Vec::new(), Vec::new()];
        for (which, part) in decoded.iter_mut().zip([parts.next(), parts.next()]) {
            let part = part.unwrap_or_default();
            // As in 3.0.19 the value has the last word.
            let mut at = 0;
            while at < part.len() {
                let hex = part.get(at + 1..at + 3).and_then(|two| {
                    let two = std::str::from_utf8(two).ok()?;
                    let digits = two.bytes().all(|b| b.is_ascii_hexdigit());
                    digits.then(|| u8::from_str_radix(two, 16).expect("two digits"))
                });
                match (part[at], hex) {
                    (b'%', Some(byte)) => {
                        which.push(byte);
                        at += 2;
                    }
                    (b'+', _) => which.push(b' '),
                    (byte, _) => which.push(byte),
                }
                at += 1;
            }
        }
        bad |= pair.splitn(2, |&b| b == b'=').nth(1).is_some_and(|value| {
            value.iter().enumerate().any(|(at, &b)| {
                b == b'%'
                    && !value
                        .get(at + 1..at + 3)
                        .is_some_and(|two| two.iter().all(u8::is_ascii_hexdigit))
            })
        });
        let [name, value] = decoded;
        out.push((name, value));
    }
    (out, bad)
}

/// Every text of `len` bytes out of the ones that matter.
fn texts(len: u32) -> impl Iterator<Item = Vec<u8>> {
    const BYTES: [u8; 7] = *b"&=%+4gA";
    (0..BYTES.len().pow(len)).map(move |number| {
        let digit = |at| BYTES[number / BYTES.len().pow(at) % BYTES.len()];
        (0..len).map(digit).collect()
    })
}

fn check(body: &[u8]) {
    let shown = body.escape_ascii();
    let (expected, bad) = plain(body);
    let (seen, result) = run(body, usize::MAX);
    assert_eq!(result, Ok(()));
    let all = seen.arguments.iter();
    let got: Pairs = all.map(|a| (a.0.clone(), a.1.clone())).collect();
    assert_eq!(got, expected, "{shown}");
    assert_eq!(seen.flags.contains(&Flag::UrlEncoded), bad, "{shown}");

    // A limit changes what is reported, never whether an escape is flagged.
    let (cut, _) = run(body, 1);
    assert_eq!(cut.arguments[..], seen.arguments[..expected.len().min(1)]);
    assert_eq!(cut.flags.contains(&Flag::UrlEncoded), bad, "{shown}");
    let over = cut.flags.contains(&Flag::ArgumentsLimit);
    assert_eq!(over, expected.len() > 1, "{shown}");
}

#[test]
fn short_bodies_agree_with_the_plain_version() {
    for len in 0..=6 {
        texts(len).for_each(|body| check(&body));
    }
}

/// The parser goes from one way of searching to another after 32 bytes.
#[test]
fn long_pairs_agree_with_the_plain_version() {
    for text in texts(4) {
        for pad in 24..36 {
            for head in ["", "x=", "+=%4", "&"] {
                let mut body = head.as_bytes().to_vec();
                body.resize(pad, b'x');
                body.extend_from_slice(&text);
                check(&body);
                body.extend_from_slice(b"xx%41=+&y=%");
                check(&body);
            }
        }
    }
}

/// Fails when a name or value that is said to be borrowed has no place in the body.
struct InBody<'b>(&'b [u8], usize);

impl<'b> Sink<'b> for InBody<'b> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        for bytes in [name, value] {
            assert!(bytes.range_in(self.0).is_some(), "{:?}", self.0);
        }
        self.1 += 1;
    }

    fn file(&mut self, _: File<'b, '_>) {}
    fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}
    fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}
    fn flag(&mut self, _: Flag) {}
}

#[test]
fn an_empty_value_is_borrowed_from_the_body_too() {
    let long = "n".repeat(40);
    for (body, pairs) in [
        ("a", 1),
        ("a&b=1", 2),
        ("&", 1),
        ("&&", 2),
        ("a=", 1),
        ("=", 1),
        ("b=1&a", 2),
        (&long, 1),
    ] {
        let mut sink = InBody(body.as_bytes(), 0);
        assert_eq!(form::parse(body.as_bytes(), 10, &mut sink), Ok(()));
        assert_eq!(sink.1, pairs, "{body}");
    }
    // Where each value is: an empty one is at the end of its name or after its `=`.
    for (body, ranges) in [
        ("a", vec![(1, 1)]),
        ("a&b=1", vec![(1, 1), (4, 5)]),
        ("b=1&a", vec![(2, 3), (5, 5)]),
        ("a=", vec![(2, 2)]),
    ] {
        let mut sink = Values(body.as_bytes(), Vec::new());
        assert_eq!(form::parse(body.as_bytes(), 10, &mut sink), Ok(()));
        assert_eq!(sink.1, ranges, "{body}");
    }
}

/// The place in the body of each value, as start and end.
struct Values<'b>(&'b [u8], Vec<(usize, usize)>);

impl<'b> Sink<'b> for Values<'b> {
    fn argument(&mut self, _: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        let range = value
            .range_in(self.0)
            .expect("a borrowed value is in the body");
        self.1.push((range.start, range.end));
    }

    fn file(&mut self, _: File<'b, '_>) {}
    fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}
    fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}
    fn flag(&mut self, _: Flag) {}
}
