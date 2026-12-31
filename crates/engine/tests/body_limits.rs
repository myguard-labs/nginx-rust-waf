// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What the vectors do not show: a body that arrives in pieces gives the same
//! result as a whole one, and the time grows with the input, not with its square.
//! A test that needs a parser is ignored until the parser is there.

mod body_support;

use std::hint::black_box;
use std::time::{Duration, Instant};

use body_support::adapters::{self, Adapter, NotImplemented};
use body_support::compare::{compare, parse_pieces};
use body_support::vectors::{Vector, load};
use body_support::{Input, Limits, Outcome, XmlIntoArgs};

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
#[ignore = "json parser not implemented"]
fn json_split() {
    split_type("json", adapters::json);
}

#[test]
fn multipart_split() {
    split_type("multipart", adapters::multipart);
}

#[test]
#[ignore = "xml parser not implemented"]
fn xml_split() {
    split_type("xml", adapters::xml);
}

/// The fastest of several runs, the two sizes in turn so that load on the host
/// hits both.
fn fastest(mut time: impl FnMut(&[u8]) -> Duration, small: &[u8], large: &[u8]) -> f64 {
    let mut best = [Duration::MAX; 2];
    for _ in 0..7 {
        best[0] = best[0].min(time(small));
        best[1] = best[1].min(time(large));
    }
    best[1].as_secs_f64() / best[0].as_secs_f64().max(1e-9)
}

/// Twice the input may take about twice the time. Square growth gives 4.
const MAX_RATIO: f64 = 3.0;

fn scaling(
    body: impl Fn(usize) -> Vec<u8>,
    n: usize,
    time: impl FnMut(&[u8]) -> Duration,
) -> Result<(), String> {
    let (small, large) = (body(n), body(2 * n));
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

/// No limit is in the way of a large body.
fn open_limits() -> Limits {
    Limits {
        body: 1 << 30,
        no_files: 1 << 30,
        arguments: 1 << 30,
        xml_into_args: XmlIntoArgs::Off,
        ..Limits::default()
    }
}

fn scale(adapter: Adapter, content_type: &str, shape: &str, body: impl Fn(usize) -> Vec<u8>) {
    let time = |bytes: &[u8]| {
        let input = Input {
            content_type: Some(content_type.as_bytes()),
            chunks: &[bytes],
            limits: open_limits(),
        };
        let start = Instant::now();
        let out = adapter(black_box(&input)).expect("a parser");
        let spent = start.elapsed();
        // A refused body would be timed as fast.
        assert!(!black_box(&out).error, "{shape}: the body was refused");
        spent
    };
    if let Err(failure) = scaling(body, 4096, time) {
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
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(adapters::form, ct, shape, body);
    run("many pairs", &|n| {
        wrap("", |i| format!("a{i}=%41+&"), "", n)
    });
    run("one long value", &|n| {
        wrap("a=", |_| "%41+%zz".into(), "", n)
    });
    run("separators", &|n| wrap("", |_| "&&&&=".into(), "", n));
}

#[test]
#[ignore = "json parser not implemented"]
fn json_scaling() {
    let ct = "application/json";
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(adapters::json, ct, shape, body);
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
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(adapters::multipart, ct, shape, body);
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
        scale(adapters::multipart, &ct, shape, |n| {
            wrap(&head, |_| line.clone(), &tail, n / 4)
        });
    };
    run("one dash short", format!("\r\n-{boundary}"));
    run("boundary in a line", format!("\r\nx--{boundary}"));
    run("short lines", "\r\n---------".into());
}

#[test]
#[ignore = "xml parser not implemented"]
fn xml_scaling() {
    let ct = "text/xml";
    let run = |shape, body: &dyn Fn(usize) -> Vec<u8>| scale(adapters::xml, ct, shape, body);
    run("many elements", &|n| {
        wrap("<a>", |_| "<b>t</b>".into(), "</a>", n)
    });
    run("many attributes", &|n| {
        wrap("<a", |i| format!(" a{i}=\"v\""), "/>", n)
    });
    run("split text", &|n| {
        wrap("<a>", |_| "x<!---->&amp;".into(), "</a>", n)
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
