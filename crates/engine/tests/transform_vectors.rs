// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Every case of `vectors/t/*.tv`, the results of libmodsecurity 3.0.19, run through the
//! transformation of the same name. `vectors/FORMAT` describes the files.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;
use waf_engine::transform::{Buffers, Transformation};

/// Cases per file. A lost or added line must be noticed here.
const CASES: [(&str, usize); 20] = [
    ("base64Decode", 594),
    ("cmdLine", 593),
    ("compressWhitespace", 590),
    ("cssDecode", 599),
    ("escapeSeqDecode", 595),
    ("hexEncode", 584),
    ("htmlEntityDecode", 597),
    ("jsDecode", 594),
    ("length", 592),
    ("lowercase", 591),
    ("none", 588),
    ("normalizePath", 600),
    ("normalizePathWin", 592),
    ("removeCommentsChar", 594),
    ("removeNulls", 588),
    ("removeWhitespace", 586),
    ("replaceComments", 593),
    ("sha1", 584),
    ("urlDecodeUni", 597),
    ("utf8toUnicode", 596),
];

/// How many differences are printed; all are counted.
const SHOWN: usize = 12;

struct Case {
    line: usize,
    input: Vec<u8>,
    output: Vec<u8>,
}

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/t")
}

fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// The bytes of a field: "-", or chunks "HEX" and "HEX*COUNT" joined by ",".
fn field(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    if text == "-" {
        return Some(bytes);
    }
    for chunk in text.split(',') {
        let (hex, count) = match chunk.split_once('*') {
            Some((hex, count)) => (hex, count.parse::<usize>().ok().filter(|&n| n > 0)?),
            None => (chunk, 1),
        };
        if hex.is_empty() || hex.len() % 2 != 0 {
            return None;
        }
        let part = hex
            .as_bytes()
            .chunks(2)
            .map(|pair| Some(hex_digit(pair[0])? << 4 | hex_digit(pair[1])?))
            .collect::<Option<Vec<u8>>>()?;
        for _ in 0..count {
            bytes.extend_from_slice(&part);
        }
    }
    Some(bytes)
}

fn load(name: &str) -> Vec<Case> {
    let path = directory().join(format!("{name}.tv"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("vector file {name}.tv is missing: {error}"));
    let mut cases = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let parsed = line
            .split_once(' ')
            .and_then(|(input, output)| Some((field(input)?, field(output)?)));
        let Some((input, output)) = parsed else {
            panic!("{name}.tv line {}: not two fields of bytes", index + 1);
        };
        cases.push(Case {
            line: index + 1,
            input,
            output,
        });
    }
    assert!(!cases.is_empty(), "{name}.tv has no case");
    cases
}

/// The length and a window of 40 bytes that starts a little before `at`.
fn excerpt(bytes: &[u8], at: usize) -> String {
    let start = at.saturating_sub(8).min(bytes.len());
    let end = bytes.len().min(start + 40);
    format!(
        "{} bytes, from {start}: \"{}\"",
        bytes.len(),
        bytes[start..end].escape_ascii()
    )
}

#[test]
fn every_transformation_has_one_file() {
    let found: BTreeSet<String> = std::fs::read_dir(directory())
        .unwrap_or_else(|error| panic!("the vector directory tests/vectors/t is missing: {error}"))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let ours: BTreeSet<String> = Transformation::ALL
        .iter()
        .map(|t| format!("{}.tv", t.name()))
        .collect();
    let listed: BTreeSet<String> = CASES.iter().map(|(n, _)| format!("{n}.tv")).collect();
    assert_eq!(ours.len(), 20);
    assert_eq!(listed, ours, "the case counts name other transformations");
    assert_eq!(found, ours, "vector files and transformations differ");
}

#[test]
fn results_equal_libmodsecurity() {
    let mut report = String::new();
    let mut differences = 0usize;
    // Kept across all cases, so that old content in it would show up.
    let mut out = Vec::new();
    for (name, count) in CASES {
        let transformation = Transformation::from_name(name)
            .unwrap_or_else(|| panic!("no transformation for {name}.tv"));
        let cases = load(name);
        assert_eq!(cases.len(), count, "number of cases in {name}.tv");
        for case in cases {
            let changed = transformation.apply_into(&case.input, &mut out);
            let got: &[u8] = if changed { &out } else { &case.input };
            let applied = transformation.apply(&case.input);
            let changes = case.input != case.output;
            let borrowed = matches!(applied, Cow::Borrowed(_));
            if got == case.output
                && *applied == *case.output
                && changed == changes
                && borrowed != changes
            {
                continue;
            }
            differences += 1;
            if differences > SHOWN {
                continue;
            }
            let at = got
                .iter()
                .zip(&case.output)
                .take_while(|(a, b)| a == b)
                .count();
            writeln!(
                report,
                "{name} line {}: changed={changed} borrowed={borrowed}\n  input  {}\n  wanted {}\n  actual {}",
                case.line,
                excerpt(&case.input, at),
                excerpt(&case.output, at),
                excerpt(got, at),
            )
            .unwrap();
            if *applied != *got {
                writeln!(report, "  apply  {}", excerpt(&applied, at)).unwrap();
            }
        }
    }
    assert!(differences == 0, "{differences} differences\n{report}");
}

/// A chain equals its steps one by one. The inputs are those of the vectors, without the
/// very long ones, which cost seconds here and are covered by the test above.
#[test]
fn chains_equal_their_steps() {
    use Transformation as T;
    let chains: [&[T]; 6] = [
        &[],
        &[T::None],
        &[T::Lowercase, T::None],
        &[
            T::UrlDecodeUni,
            T::HtmlEntityDecode,
            T::JsDecode,
            T::CssDecode,
            T::RemoveNulls,
        ],
        &[T::Base64Decode, T::HexEncode, T::Length],
        &T::ALL,
    ];
    let mut buffers = Buffers::default();
    for (name, _) in CASES {
        for case in load(name).into_iter().filter(|c| c.input.len() <= 4096) {
            for chain in chains {
                let mut value = case.input.clone();
                let mut changed = false;
                for step in chain {
                    let next = step.apply(&value).into_owned();
                    changed |= next != value;
                    value = next;
                }
                let got = buffers.run(chain, &case.input);
                assert!(
                    got == changed.then_some(value.as_slice()),
                    "{name} line {}: chain {chain:?} differs from its steps",
                    case.line
                );
            }
        }
    }
}
