// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Time per operator call, for three lengths and for a value that matches and one that
//! does not, one group per family of operators:
//!
//!     cargo bench --package waf-engine --bench operators [-- <family>...]
//!
//! Every figure is the median of 25 samples in ns per call, with the middle half of the
//! samples as the spread. Where there is another way to the same result, the two take
//! turns, so noise hits them alike:
//!
//! - "at request time": `Comparison::matches`, for an argument that holds a macro.
//! - "facts first": `may_match` with the facts of the value, then `call`. The facts are
//!   worked out once per value for all operators; the "facts" family times that.
//!
//! The last column is the time of the other way divided by the time of `call`.

use std::hint::black_box;
use std::time::{Duration, Instant};
use waf_engine::operators::{Captures, Comparison, Facts, KeyPattern, Operator, Options};

const SAMPLES: usize = 25;
const SAMPLE_TIME: Duration = Duration::from_millis(2);
const LENGTHS: [usize; 3] = [20, 200, 16384];

/// Text with nothing in it that the operators below look for.
const PLAIN: &[u8] = b"name=value and some more words in a row/with/a/path.html?x=1 ";

/// Median and middle half, in ns per call, of each of the functions.
fn measure<const N: usize>(mut functions: [&mut dyn FnMut(); N]) -> [[f64; 3]; N] {
    let mut run = |which: usize, times: u32| {
        let start = Instant::now();
        for _ in 0..times {
            functions[which]();
        }
        start.elapsed()
    };
    let times: [u32; N] = std::array::from_fn(|which| {
        let mut times = 1;
        while run(which, times) < SAMPLE_TIME {
            times *= 2;
        }
        times
    });
    let mut samples: [Vec<f64>; N] = std::array::from_fn(|_| Vec::new());
    for _ in 0..SAMPLES {
        for which in 0..N {
            let time = run(which, times[which]);
            samples[which].push(time.as_nanos() as f64 / f64::from(times[which]));
        }
    }
    samples.map(|mut s| {
        s.sort_by(f64::total_cmp);
        [s[SAMPLES / 2], s[SAMPLES / 4], s[SAMPLES * 3 / 4]]
    })
}

fn row(name: &str, kind: &str, bytes: usize, this: [f64; 3], other: Option<(&str, [f64; 3])>) {
    let cell = |[median, low, high]: [f64; 3]| format!("{median:.1} ({low:.1}-{high:.1})");
    let (way, time, ratio) = match other {
        Some((way, time)) => (way, cell(time), format!("{:.1}x", time[0] / this[0])),
        None => ("-", "-".into(), "-".into()),
    };
    println!(
        "{name:<22}{kind:<6}{bytes:>6} {:>32} {way:>16} {time:>32} {:>9.3} {ratio:>6}",
        cell(this),
        this[0] / bytes as f64,
    );
}

/// `PLAIN`, repeated up to `bytes`.
fn plain(bytes: usize) -> Vec<u8> {
    PLAIN.iter().copied().cycle().take(bytes).collect()
}

/// Plain text of `bytes` with `part` at the start or at the end of it.
fn with(part: &[u8], bytes: usize, at_end: bool) -> Vec<u8> {
    let mut value = plain(bytes.saturating_sub(part.len()));
    if at_end {
        value.extend_from_slice(part);
    } else {
        value.splice(0..0, part.iter().copied());
    }
    value.truncate(bytes);
    value
}

fn compile(name: &str, argument: &[u8]) -> Operator {
    Operator::compile(name, argument, &[], Options::default()).expect(name)
}

/// The value must give the verdict its row is labelled with.
fn check(operator: &Operator, value: &[u8], matched: bool, name: &str) {
    let outcome = operator.call(value, None);
    assert_eq!(outcome.matched, matched, "{name} {}", value.len());
    assert!(!outcome.incomplete, "{name} {}", value.len());
    assert!(!matched || operator.may_match(&Facts::of(value)), "{name}");
}

/// One operator against one value, alone.
fn alone(name: &str, kind: &str, operator: &Operator, value: &[u8], matched: bool) {
    check(operator, value, matched, name);
    let [this] = measure([&mut || {
        black_box(operator.call(black_box(value), None));
    }]);
    row(name, kind, value.len(), this, None);
}

/// One operator against one value, alone and with the facts asked first.
fn gated(name: &str, kind: &str, operator: &Operator, value: &[u8], matched: bool) {
    check(operator, value, matched, name);
    let facts = Facts::of(value);
    let [this, other] = measure([
        &mut || {
            black_box(operator.call(black_box(value), None));
        },
        &mut || {
            let may = operator.may_match(black_box(&facts));
            black_box(may && operator.call(black_box(value), None).matched);
        },
    ]);
    row(name, kind, value.len(), this, Some(("facts first", other)));
}

/// The cost of a call that also stores what was matched.
fn captured(name: &str, operator: &Operator, value: &[u8]) {
    check(operator, value, true, name);
    let mut captures = Captures::new();
    let [this] = measure([&mut || {
        black_box(operator.call(black_box(value), Some(&mut captures)));
    }]);
    row(name, "hit", value.len(), this, None);
}

/// The string and number operators, and the one that always matches.
fn compare() {
    for bytes in LENGTHS {
        let value = plain(bytes);
        let number = format!("{:<width$}", 42, width = bytes).into_bytes();
        let cases: [(&str, &[u8], Vec<u8>, bool); 17] = [
            ("beginsWith", b"GET /", with(b"GET /", bytes, false), true),
            ("beginsWith", b"GET /", value.clone(), false),
            ("endsWith", b".php", with(b".php", bytes, true), true),
            ("endsWith", b".php", value.clone(), false),
            ("contains", b"passwd", with(b"passwd", bytes, true), true),
            ("contains", b"passwd", value.clone(), false),
            ("streq", &value, value.clone(), true),
            ("streq", b"POST", value.clone(), false),
            ("within", &value, value.clone(), true),
            ("within", b"GET HEAD POST OPTIONS", value.clone(), false),
            ("eq", b"42", number.clone(), true),
            ("eq", b"7", number.clone(), false),
            ("ge", b"42", number.clone(), true),
            ("gt", b"42", number.clone(), false),
            ("lt", b"43", number.clone(), true),
            ("lt", b"7", number.clone(), false),
            ("le", b"42", number.clone(), true),
        ];
        for (name, argument, value, matched) in cases {
            let operator = compile(name, argument);
            check(&operator, &value, matched, name);
            let comparison = Comparison::from_name(name).expect(name);
            let [this, other] = measure([
                &mut || {
                    black_box(operator.call(black_box(&value), None));
                },
                &mut || {
                    black_box(comparison.matches(black_box(argument), black_box(&value)));
                },
            ]);
            let kind = if matched { "hit" } else { "miss" };
            row(name, kind, bytes, this, Some(("at request time", other)));
        }
        alone(
            "unconditionalMatch",
            "hit",
            &compile("unconditionalMatch", b""),
            &value,
            true,
        );
    }
}

/// `@pm` with a few phrases and `@pmFromFile` with a list as long as those of rule sets.
fn phrases() {
    let few = compile("pm", b"/etc/passwd boot.ini <script javascript: onerror=");
    // Words of letters that follow no pattern, so that no byte is in all of them: the
    // search could skip ahead to such a byte.
    let mut state = 1_u64;
    let mut letter = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        b'a' + (state >> 59) as u8 % 26
    };
    let words: Vec<Vec<u8>> = (0..2000)
        .map(|_| std::iter::repeat_with(&mut letter).take(9).collect())
        .collect();
    let (lines, last) = (words.join(&b'\n'), &words[1999]);
    let many = Operator::compile(
        "pmFromFile",
        b"list",
        &[("list", &lines)],
        Options::default(),
    )
    .expect("pmFromFile");
    for bytes in LENGTHS {
        let miss = plain(bytes);
        let hit = with(b"/etc/passwd", bytes, true);
        gated("pm", "hit", &few, &hit, true);
        gated("pm", "miss", &few, &miss, false);
        captured("pm capture", &few, &hit);
        gated("pmFromFile", "hit", &many, &with(last, bytes, true), true);
        gated("pmFromFile", "miss", &many, &miss, false);
    }
}

/// `@ipMatch`. A value is one address, so the lengths do not apply.
fn address() {
    let few = compile("ipMatch", b"127.0.0.1,::1,10.0.0.0/8");
    let many: Vec<String> = (0..1000)
        .map(|i| format!("10.{}.{}.0/24", i / 250, i % 250))
        .collect();
    let many = compile("ipMatch", many.join(",").as_bytes());
    for (value, matched) in [
        (&b"10.3.7.9"[..], true),
        (b"192.168.100.200", false),
        (b"2001:db8:85a3::8a2e:370:7334", false),
    ] {
        let kind = if matched { "hit" } else { "miss" };
        alone("ipMatch 3", kind, &few, value, matched);
        alone("ipMatch 1000", kind, &many, value, matched);
    }
}

/// The checks of the bytes themselves. They match what is wrong, so "miss" reads all.
fn encoding() {
    let range = compile("validateByteRange", b"9,10,13,32-126,128-255");
    let url = compile("validateUrlEncoding", b"");
    let utf8 = compile("validateUtf8Encoding", b"");
    for bytes in LENGTHS {
        let escaped: Vec<u8> = b"a%20b+c%3D"
            .iter()
            .copied()
            .cycle()
            .take(bytes / 10 * 10)
            .collect();
        let accents: Vec<u8> = "\u{e9}t\u{e9} \u{65e5}\u{672c} "
            .bytes()
            .cycle()
            .take(bytes / 13 * 13)
            .collect();
        alone(
            "validateByteRange",
            "hit",
            &range,
            &with(b"\0", bytes, true),
            true,
        );
        alone("validateByteRange", "miss", &range, &plain(bytes), false);
        alone(
            "validateUrlEncoding",
            "hit",
            &url,
            &with(b"%zz", bytes, true),
            true,
        );
        alone("validateUrlEncoding", "miss", &url, &escaped, false);
        alone(
            "validateUtf8Encoding",
            "hit",
            &utf8,
            &with(b"\xff ", bytes, true),
            true,
        );
        alone("validateUtf8Encoding", "miss", &utf8, &accents, false);
    }
}

/// A regular expression on the keys of a collection. A value is one key, so the
/// lengths do not apply.
fn key_pattern() {
    let pattern = KeyPattern::compile(b"^x-forwarded-").expect("key pattern");
    for (key, matched) in [(&b"X-Forwarded-For"[..], true), (b"User-Agent", false)] {
        assert_eq!(pattern.is_match(key), matched);
        let [this] = measure([&mut || {
            black_box(pattern.is_match(black_box(key)));
        }]);
        let kind = if matched { "hit" } else { "miss" };
        row("key pattern", kind, key.len(), this, None);
    }
}

/// `@rx`: a pattern that the facts can rule out, one that they cannot, and captures.
fn pattern() {
    let words = compile("rx", br"(?i)\b(?:union\s+select|sleep\s*\()");
    let tag = compile("rx", br"<\s*(script|iframe)[\s/>]");
    let anchored = compile("rx", br"^(?:GET|POST) /");
    for bytes in LENGTHS {
        let miss = plain(bytes);
        let union = with(b" UNION SELECT", bytes, true);
        let script = with(b"<script ", bytes, true);
        gated("rx words", "hit", &words, &union, true);
        gated("rx words", "miss", &words, &miss, false);
        gated("rx tag", "hit", &tag, &script, true);
        gated("rx tag", "miss", &tag, &miss, false);
        gated(
            "rx anchored",
            "hit",
            &anchored,
            &with(b"GET /", bytes, false),
            true,
        );
        gated("rx anchored", "miss", &anchored, &miss, false);
        captured("rx words capture", &words, &union);
        captured("rx tag capture", &tag, &script);
    }
}

/// `@detectSQLi` and `@detectXSS`, on a value without any sign of an attack and on one
/// that starts with one.
fn injection() {
    let sqli = compile("detectSQLi", b"");
    let xss = compile("detectXSS", b"");
    let word = |bytes| {
        b"value"
            .iter()
            .copied()
            .cycle()
            .take(bytes)
            .collect::<Vec<u8>>()
    };
    for bytes in LENGTHS {
        let union = with(b"1' union select 1,2 -- ", bytes.max(32), false);
        let script = with(b"<script>alert(1)</script>", bytes.max(32), false);
        gated("detectSQLi", "hit", &sqli, &union, true);
        gated("detectSQLi", "miss", &sqli, &plain(bytes), false);
        gated("detectSQLi word", "miss", &sqli, &word(bytes), false);
        gated("detectXSS", "hit", &xss, &script, true);
        gated("detectXSS", "miss", &xss, &word(bytes), false);
    }
}

/// What the facts of a value cost, once per value.
fn facts() {
    for bytes in LENGTHS {
        let value = plain(bytes);
        let [this] = measure([&mut || {
            black_box(Facts::of(black_box(&value)));
        }]);
        row("Facts::of", "-", bytes, this, None);
    }
}

fn main() {
    let families: [(&str, fn()); 8] = [
        ("compare", compare),
        ("phrases", phrases),
        ("address", address),
        ("encoding", encoding),
        ("pattern", pattern),
        ("keys", key_pattern),
        ("injection", injection),
        ("facts", facts),
    ];
    // Cargo passes --bench.
    let names: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    assert!(
        names.iter().all(|n| families.iter().any(|(f, _)| f == n)),
        "families: {}",
        families.map(|(f, _)| f).join(" ")
    );
    println!(
        "{:<22}{:<6}{:>6} {:>32} {:>16} {:>32} {:>9} {:>6}",
        "operator", "value", "bytes", "call ns", "other way", "other ns", "ns/byte", "ratio"
    );
    for (name, family) in families {
        if names.is_empty() || names.iter().any(|n| n == name) {
            family();
        }
    }
}
