// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What the vectors do not show: a body that arrives in pieces gives the same
//! result as a whole one, and the time grows with the input, not with its square.
//! A test that needs a parser is ignored until the parser is there.

mod body_support;

use std::hint::black_box;
use std::time::{Duration, Instant};

use body_support::Outcome;
use body_support::adapters::{self, Adapter, NotImplemented};
use body_support::compare::{compare, parse_pieces};
use body_support::vectors::{Vector, load};
use waf_engine::body::{self, Bytes, File, Flag, Processor, Sink};

/// Every position up to 200 bytes, then about 50 spread over the rest.
fn cuts(len: usize) -> Vec<usize> {
    let mut out: Vec<usize> = (1..len.min(201)).collect();
    if len > 201 {
        let step = (len - 201).div_ceil(50);
        out.extend((201..len).step_by(step));
        // The last byte on its own.
        if out.last() != Some(&(len - 1)) {
            out.push(len - 1);
        }
    }
    out
}

/// Each body cut in two must give what the whole body gives.
fn split(
    cases: &[Vector],
    parse: impl Fn(&Vector, &[&[u8]]) -> Result<Outcome, NotImplemented>,
) -> Result<(), String> {
    for vector in cases {
        let whole = parse(vector, &[&vector.body]).map_err(|_| "not implemented")?;
        for at in cuts(vector.body.len()) {
            let (head, tail) = vector.body.split_at(at);
            let got = parse(vector, &[head, tail]).map_err(|_| "not implemented")?;
            if got != whole {
                let differences = compare(&whole, &got);
                return Err(format!(
                    "{:?} cut at {at}: {differences:?} (no difference listed: order or message)",
                    vector.name
                ));
            }
        }
    }
    Ok(())
}

fn split_type(kind: &str, adapter: Adapter) {
    let result = split(&load(kind), |v, chunks| parse_pieces(adapter, v, chunks));
    if let Err(failure) = result {
        panic!("{kind}: {failure}");
    }
}

#[test]
fn form_split() {
    split_type("form", adapters::form);
}

#[test]
fn json_split() {
    split_type("json", adapters::json);
}

#[test]
fn multipart_split() {
    split_type("multipart", adapters::multipart);
}

#[test]
fn xml_split() {
    split_type("xml", adapters::xml);
}

/// The large body is this many times the small one. A small step such as 2 does not
/// tell linear from square growth on a busy host.
const STEP: usize = 8;

/// Linear growth gives about `STEP` times the time, square growth `STEP` times that
/// (64). The limit is well away from both.
const MAX_RATIO: f64 = 20.0;

/// How many times the time of the small body the large one takes, from the fastest
/// of several rounds. The two sizes are timed in turn, so that load on the host
/// hits both. The small body is parsed `STEP` times in a row: both measurements are
/// then about as long, so one is no more likely than the other to run undisturbed or
/// on a fast core from start to end. While the ratio is over the limit there are
/// more rounds, which bring both times down to what the parser needs; square growth
/// stays over it.
fn fastest(mut time: impl FnMut(&[u8]) -> Duration, small: &[u8], large: &[u8]) -> f64 {
    let mut best = [Duration::MAX; 2];
    let mut ratio = f64::MAX;
    for round in 1..=50 {
        best[0] = best[0].min((0..STEP).map(|_| time(small)).sum());
        best[1] = best[1].min(time(large));
        ratio = STEP as f64 * best[1].as_secs_f64() / best[0].as_secs_f64().max(1e-9);
        if round >= 9 && ratio <= MAX_RATIO {
            break;
        }
    }
    ratio
}

/// `body(n)` against `body(STEP * n)`.
fn scaling(
    body: impl Fn(usize) -> Vec<u8>,
    n: usize,
    time: impl FnMut(&[u8]) -> Duration,
) -> Result<(), String> {
    let (small, large) = (body(n), body(STEP * n));
    let ratio = fastest(time, &small, &large);
    if ratio > MAX_RATIO {
        return Err(format!(
            "{} and {} bytes: {ratio:.1} times the time",
            small.len(),
            large.len()
        ));
    }
    Ok(())
}

/// Counts and keeps nothing, so that only the parser is timed. A sink that keeps
/// copies of what it gets adds allocations and page faults, and their cost grows
/// faster than the body does when the host is busy.
struct Count(usize);

impl<'b> Sink<'b> for Count {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        self.0 += black_box(name.len() + value.len());
    }
    fn file(&mut self, file: File<'b, '_>) {
        black_box(file);
    }
    fn filename(&mut self, name: Bytes<'b, '_>, filename: Bytes<'b, '_>) {
        black_box((name, filename));
    }
    fn part_header(&mut self, name: Bytes<'b, '_>, line: Bytes<'b, '_>) {
        black_box((name, line));
    }
    fn xml_text(&mut self, text: Bytes<'b, '_>) {
        black_box(text);
    }
    fn xml_attribute(&mut self, value: Bytes<'b, '_>) {
        black_box(value);
    }
    fn flag(&mut self, flag: Flag) {
        black_box(flag);
    }
}

fn scale(processor: Processor, content_type: &str, shape: &str, body: impl Fn(usize) -> Vec<u8>) {
    // No limit is in the way of a large body.
    let open = body::Limits {
        arguments: usize::MAX,
        no_files: usize::MAX,
        ..body::Limits::default()
    };
    let time = |bytes: &[u8]| {
        let mut sink = Count(0);
        let start = Instant::now();
        let result = body::parse(
            processor,
            content_type.as_bytes(),
            black_box(bytes),
            &open,
            &mut sink,
        );
        let spent = start.elapsed();
        // A refused body would be timed as fast.
        assert!(black_box(result).is_ok(), "{shape}: the body was refused");
        black_box(sink.0);
        spent
    };
    if let Err(failure) = scaling(body, 1024, time) {
        panic!("{shape}: {failure}");
    }
}

fn wrap(head: &str, unit: impl Fn(usize) -> String, tail: &str, n: usize) -> Vec<u8> {
    let mut out = String::from(head);
    for i in 0..n {
        out.push_str(&unit(i));
    }
    out.push_str(tail);
    out.into_bytes()
}

#[test]
fn form_scaling() {
    let ct = "application/x-www-form-urlencoded";
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(Processor::Form, ct, shape, body);
    run("many pairs", &|n| {
        wrap("", |i| format!("a{i}=%41+&"), "", n)
    });
    run("one long value", &|n| {
        wrap("a=", |_| "%41+%zz".into(), "", n)
    });
    run("separators", &|n| wrap("", |_| "&&&&=".into(), "", n));
}

#[test]
fn json_scaling() {
    let ct = "application/json";
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(Processor::Json, ct, shape, body);
    run("many elements", &|n| {
        wrap("[", |_| "1234567,".into(), "1]", n)
    });
    run("many keys", &|n| {
        wrap("{", |i| format!("\"k{i}\":1,"), "\"z\":1}", n)
    });
    run("escapes", &|n| {
        wrap("[\"", |_| r"\u0041\\".into(), "\"]", n)
    });
}

#[test]
fn multipart_scaling() {
    let ct = "multipart/form-data; boundary=XyZ";
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(Processor::Multipart, ct, shape, body);
    let part = "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n";
    run("many parts", &|n| {
        wrap("", |_| format!("{part}v\r\n"), "--XyZ--\r\n", n)
    });
    run("near boundaries", &|n| {
        wrap(part, |_| "\r\n--Xy\r\n-\r".into(), "\r\n--XyZ--\r\n", n)
    });
    run("many line breaks in one value", &|n| {
        wrap(part, |_| "\r\n".into(), "\r\n--XyZ--\r\n", n)
    });
    run("file parts with long names", &|n| {
        let name = r#"a\"b"#.repeat(40);
        let head = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=";
        wrap(
            "",
            |_| format!("{head}\"{name}\"\r\n\r\nv\r\n"),
            "--XyZ--\r\n",
            n,
        )
    });
    // All in one part, short enough to stay under the limit for its headers.
    run("header lines with many names", &|n| {
        let head = &part[..part.len() - 2];
        wrap(head, |i| format!("{i:x}:\r\n"), "\r\nv\r\n--XyZ--\r\n", n)
    });
    run("dash lines with blanks", &|n| {
        let unit = |_| format!("\r\n--{}x", " \t".repeat(40));
        wrap(part, unit, "\r\n--XyZ--\r\n", n)
    });
}

/// The most hostile boundary for a search: dashes, in a body of dashes.
#[test]
fn multipart_dash_boundary_scaling() {
    let boundary = "-".repeat(300);
    let ct = format!("multipart/form-data; boundary={boundary}");
    let head = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n");
    let tail = format!("\r\n--{boundary}--\r\n");
    let run = |shape, line: String| {
        scale(Processor::Multipart, &ct, shape, |n| {
            wrap(&head, |_| line.clone(), &tail, n / 4)
        });
    };
    run("one dash short", format!("\r\n-{boundary}"));
    run("boundary in a line", format!("\r\nx--{boundary}"));
    run("short lines", "\r\n---------".into());
}

#[test]
fn xml_scaling() {
    let ct = "text/xml";
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(Processor::Xml, ct, shape, body);
    run("many elements", &|n| {
        wrap("<a>", |_| "<b>t</b>".into(), "</a>", n)
    });
    run("many attributes", &|n| {
        wrap("<a", |i| format!(" a{i}=\"v\""), "/>", n)
    });
    run("split text", &|n| {
        wrap("<a>", |_| "x<!---->&amp;".into(), "</a>", n)
    });
    run("line ends", &|n| wrap("<a>", |_| "\r\nx".into(), "</a>", n));
    run("references in one value", &|n| {
        wrap("<a b='", |_| "&amp;\t".into(), "'/>", n)
    });
    run("many namespaces", &|n| {
        wrap("<a", |i| format!(" xmlns:p{i}=\"v\""), "/>", n)
    });
    run("characters that start like U+FFFE", &|n| {
        wrap("<a>", |_| "\u{ff01}\u{fffd}".into(), "</a>", n)
    });
    run("two byte encoding", &|n| {
        let head = "<?xml version='1.0' encoding='EUC-JP'?><a>";
        let mut body = head.as_bytes().to_vec();
        body.extend(b"\xa4\xa2\xa1\xc1".repeat(n));
        body.extend_from_slice(b"</a>");
        body
    });
}

// Controls: the shapes must be able to fail.

#[test]
fn cut_positions() {
    assert_eq!(cuts(0), Vec::<usize>::new());
    assert_eq!(cuts(1), Vec::<usize>::new());
    assert_eq!(cuts(4), [1, 2, 3]);
    assert_eq!(cuts(201), (1..201).collect::<Vec<_>>());
    for len in [202, 250, 251, 252, 5000, 100_000] {
        let cuts = cuts(len);
        assert_eq!(cuts[..200], (1..201).collect::<Vec<_>>()[..]);
        assert_eq!(cuts.last(), Some(&(len - 1)));
        assert!(cuts.windows(2).all(|w| w[0] < w[1]));
        assert!(cuts.len() <= 251, "{len}: {}", cuts.len());
    }
}

/// A fake parser that loses a byte when a cut falls on it.
#[test]
fn a_parser_that_depends_on_the_cut_is_noticed() {
    let cases = load("form");
    let sizes = |chunks: &[&[u8]], lose: bool| {
        let lost = lose && chunks.len() > 1 && chunks[0].ends_with(b"%");
        let len: usize = chunks.iter().map(|c| c.len()).sum();
        Ok(Outcome {
            args_combined_size: Some((len - usize::from(lost)) as u64),
            ..Outcome::default()
        })
    };
    assert_eq!(split(&cases, |_, c| sizes(c, false)), Ok(()));
    let failure = split(&cases, |_, c| sizes(c, true)).expect_err("a difference");
    assert!(failure.contains("args_combined_size"), "{failure}");
}

/// Made-up times: no test here depends on the clock.
#[test]
fn square_growth_is_noticed() {
    let body = |n| vec![b'a'; n];
    let linear = |b: &[u8]| Duration::from_nanos(b.len() as u64);
    let square = |b: &[u8]| Duration::from_nanos((b.len() as u64).pow(2));
    assert_eq!(scaling(body, 1000, linear), Ok(()));
    assert!(scaling(body, 1000, square).is_err());
}
