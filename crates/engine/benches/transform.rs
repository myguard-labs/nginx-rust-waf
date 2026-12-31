// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Time per transformation, against the plain version, for three lengths and for input
//! that changes and input that does not:
//!
//!     cargo bench --package waf-engine --bench transform [-- <name>...]
//!
//! Every figure is the median of 25 samples in ns per call, with the middle half of the
//! samples as the spread. Both versions take turns, so noise hits them alike.

#[path = "../tests/transform_support/plain.rs"]
mod plain;

use std::hint::black_box;
use std::time::{Duration, Instant};
use waf_engine::transform::{Buffers, Transformation};

const SAMPLES: usize = 25;
const SAMPLE_TIME: Duration = Duration::from_millis(2);

/// Text that is repeated up to the wanted length: unchanged, changed now and then, and
/// changed all the time. The first change is within the shortest length.
fn texts(transformation: Transformation) -> [(&'static str, &'static [u8]); 3] {
    use Transformation as T;
    let same: &[u8] = b"name=value and some more words in a row/with/a/path.html?x=1 ";
    let (same, sparse, dense): (&[u8], &[u8], &[u8]) = match transformation {
        T::None => (same, b"", b""),
        T::Base64Decode | T::HexEncode | T::Sha1 | T::Length => (
            b"",
            b"VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZy4=\r\n",
            b"V-G=h-l=I-H=F-1=a-W=N-r=",
        ),
        T::CmdLine => (
            b"name=value and some more words in a row/with/a/path.html?x=1 ",
            b"echo the command; cat some/file/with/a/longer/name.txt and next more ",
            b"C^a't \"/E\\tc/P^a'S's,; ",
        ),
        T::CompressWhitespace => (
            same,
            b"select name\n from users where the name is not a long one and so on ",
            b"a  \t b \n\n c\t",
        ),
        T::CssDecode | T::JsDecode | T::EscapeSeqDecode => (
            same,
            b"var a = '\\x41'; b = document.getElementById('some-id'); a = b + 1; ",
            b"\\x41\\u0062\\143\\n\\61 ",
        ),
        T::HtmlEntityDecode => (
            b"name=value&other=another-value&third=3&and-some-more-text=yes ",
            b"text with a &lt;b> tag in it, and then some, it goes on for a while ",
            b"&lt;&#x41;&#66&quot;&amp;",
        ),
        T::Lowercase => (
            same,
            b"The quick brown fox jumps over the lazy dog and then on. ",
            b"THE QUICK BROWN FOX",
        ),
        T::NormalizePath | T::NormalizePathWin => (
            b"/some/directory/with/files/and/an/index.html",
            b"/some/with/../files//directory/and/an/index.html",
            b"/a/../b/./c//",
        ),
        T::RemoveCommentsChar | T::ReplaceComments => (
            b"/some/path/with-dashes/and * stars <b> and more words in a row ",
            b"select name /* a comment */ from users where the name is long ",
            b"a/**/b/*c*/",
        ),
        T::RemoveNulls => (
            same,
            b"some words, a nul\0 and then one followed by some more words here ",
            b"a\0b\0c\0",
        ),
        T::RemoveWhitespace => (
            b"name=value&and=a-long-value-without-any-white-space/in/it?x=1",
            b"The quick brown fox jumps over the lazy dog and then on. ",
            b"a \t b\n",
        ),
        T::UrlDecodeUni => (
            same,
            b"name=some+words%20and-then-a-longer-value-that-goes-on-for-a-while&b=c",
            b"%27%20%4f%52%u0031=1+",
        ),
        T::Utf8ToUnicode => (
            same,
            "One \u{e9} with a long name, and after that just plain words again. ".as_bytes(),
            "\u{65e5}\u{672c}\u{8a9e}\u{e9}\u{1f600}".as_bytes(),
        ),
    };
    [("same", same), ("sparse", sparse), ("dense", dense)]
}

/// Median and middle half, in ns per call, of each of the two.
fn compare(mut first: impl FnMut(), mut second: impl FnMut()) -> [[f64; 3]; 2] {
    let mut run = |which: usize, times: u32| {
        let start = Instant::now();
        for _ in 0..times {
            if which == 0 { first() } else { second() }
        }
        start.elapsed()
    };
    let times = [0, 1].map(|which| {
        let mut times = 1;
        while run(which, times) < SAMPLE_TIME {
            times *= 2;
        }
        times
    });
    let mut samples = [Vec::new(), Vec::new()];
    for _ in 0..SAMPLES {
        for which in [0, 1] {
            let time = run(which, times[which]);
            samples[which].push(time.as_nanos() as f64 / f64::from(times[which]));
        }
    }
    samples.map(|mut s| {
        s.sort_by(f64::total_cmp);
        [s[SAMPLES / 2], s[SAMPLES / 4], s[SAMPLES * 3 / 4]]
    })
}

fn main() {
    // Cargo passes --bench.
    let names: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let wanted = |name: &str| names.is_empty() || names.iter().any(|n| n == name);
    println!(
        "{:<20}{:<8}{:>6} {:>32} {:>32} {:>9} {:>6}",
        "transformation", "input", "bytes", "engine ns/call", "plain ns/call", "ns/byte", "gain"
    );
    let row = |name: &str, kind: &str, bytes: usize, [engine, plain]: [[f64; 3]; 2]| {
        let cell = |[median, low, high]: [f64; 3]| format!("{median:.1} ({low:.1}-{high:.1})");
        println!(
            "{name:<20}{kind:<8}{bytes:>6} {:>32} {:>32} {:>9.3} {:>5.1}x",
            cell(engine),
            cell(plain),
            engine[0] / bytes as f64,
            plain[0] / engine[0],
        );
    };
    for transformation in Transformation::ALL {
        if !wanted(transformation.name()) {
            continue;
        }
        for (kind, text) in texts(transformation) {
            if text.is_empty() {
                continue;
            }
            for bytes in [20, 200, 16384] {
                let input: Vec<u8> = text.iter().copied().cycle().take(bytes).collect();
                let mut out = Vec::new();
                let changed = transformation.apply_into(&input, &mut out);
                assert_eq!(
                    changed,
                    kind != "same",
                    "{} {kind} {bytes}",
                    transformation.name()
                );
                let result = compare(
                    || {
                        black_box(transformation.apply_into(black_box(&input), &mut out));
                    },
                    || {
                        black_box(plain::apply(transformation, black_box(&input)));
                    },
                );
                row(transformation.name(), kind, bytes, result);
            }
        }
    }
    if wanted("chain") {
        use Transformation as T;
        // The longest chain that many rules share.
        let chain = [
            T::Utf8ToUnicode,
            T::UrlDecodeUni,
            T::HtmlEntityDecode,
            T::JsDecode,
            T::CssDecode,
            T::RemoveNulls,
        ];
        let attack = "\u{e9}t\u{e9}=%3Cscript%3Ealert(\\x27&lt;1&gt;\\27)%3C/script%3E+and+text ";
        for (kind, text) in [
            ("same", "name=value and some more words "),
            ("changed", attack),
        ] {
            for bytes in [20, 200, 16384] {
                let input: Vec<u8> = text.bytes().cycle().take(bytes).collect();
                let mut buffers = Buffers::default();
                let result = compare(
                    || {
                        black_box(buffers.run(&chain, black_box(&input)));
                    },
                    || {
                        let steps = chain.iter();
                        let value = black_box(&input).clone();
                        black_box(steps.fold(value, |value, step| plain::apply(*step, &value)));
                    },
                );
                row("chain of 6", kind, bytes, result);
            }
        }
    }
}
