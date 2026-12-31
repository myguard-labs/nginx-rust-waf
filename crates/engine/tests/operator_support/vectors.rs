// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Reads vectors/op/ (see vectors/FORMAT) and vectors/op-crs/ (see its FORMAT).

use std::path::PathBuf;

use super::adapter::Captures;

/// Every file in vectors/op/ and its number of cases.
pub const OPERATORS: [(&str, usize); 19] = [
    ("beginsWith", 207),
    ("contains", 207),
    ("detectSQLi", 324),
    ("detectXSS", 324),
    ("endsWith", 207),
    ("eq", 176),
    ("ge", 176),
    ("gt", 176),
    ("ipMatch", 85),
    ("lt", 176),
    ("pm", 144),
    ("pmFromFile", 152),
    ("rx", 746),
    ("streq", 207),
    ("unconditionalMatch", 5),
    ("validateByteRange", 105),
    ("validateUrlEncoding", 116),
    ("validateUtf8Encoding", 145),
    ("within", 207),
];

/// No field of a vector is longer.
const MAX_FIELD: usize = 1 << 24;

#[derive(Clone, Debug)]
pub struct Case {
    pub line: usize,
    pub argument: Vec<u8>,
    pub data: Vec<u8>,
    pub input: Vec<u8>,
    pub matched: bool,
    pub captures: Captures,
}

/// A case of vectors/op-crs/: the argument is that of a CRS rule.
#[derive(Debug)]
pub struct CrsCase {
    pub rule: u32,
    pub link: usize,
    pub case: Case,
}

pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

pub fn read(file: &str) -> String {
    let path = dir().join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn load(operator: &str) -> Vec<Case> {
    parse(&read(&format!("op/{operator}.tv"))).unwrap_or_else(|e| panic!("{operator}.tv: {e}"))
}

pub fn load_crs() -> Vec<CrsCase> {
    let text = read("op-crs/rx.tv");
    parse_crs(&text).unwrap_or_else(|e| panic!("op-crs/rx.tv: {e}"))
}

fn lines(text: &str) -> impl Iterator<Item = (usize, Vec<&str>)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#'))
        .map(|(number, line)| (number + 1, line.split(' ').collect()))
}

pub fn parse(text: &str) -> Result<Vec<Case>, String> {
    lines(text)
        .map(|(line, words)| {
            let [argument, data, rest @ ..] = &words[..] else {
                return Err(format!("line {line}: too few fields"));
            };
            case(line, field(argument)?, field(data)?, rest)
        })
        .collect()
}

pub fn parse_crs(text: &str) -> Result<Vec<CrsCase>, String> {
    lines(text)
        .map(|(line, words)| {
            let bad = || format!("line {line}: bad rule or link");
            let [rule, link, rest @ ..] = &words[..] else {
                return Err(bad());
            };
            Ok(CrsCase {
                rule: rule.parse().map_err(|_| bad())?,
                link: link.parse().map_err(|_| bad())?,
                case: case(line, Vec::new(), Vec::new(), rest)?,
            })
        })
        .collect()
}

/// The words "input match [capture...]".
fn case(line: usize, argument: Vec<u8>, data: Vec<u8>, words: &[&str]) -> Result<Case, String> {
    let [input, matched, captures @ ..] = words else {
        return Err(format!("line {line}: too few fields"));
    };
    Ok(Case {
        line,
        argument,
        data,
        input: field(input)?,
        matched: match *matched {
            "0" => false,
            "1" => true,
            _ => return Err(format!("line {line}: match is not 0 or 1")),
        },
        captures: captures
            .iter()
            .map(|&word| (word != "!").then(|| field(word)).transpose())
            .collect::<Result<_, _>>()?,
    })
}

/// "-" for no bytes, else chunks "HEX" or "HEX*COUNT" joined by ",".
pub fn field(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if text == "-" {
        return Ok(out);
    }
    for chunk in text.split(',') {
        let bad = || format!("bad chunk {chunk:?}");
        let (hex, count) = match chunk.split_once('*') {
            Some((hex, count)) => (hex, count.parse::<usize>().map_err(|_| bad())?),
            None => (chunk, 1),
        };
        if hex.is_empty()
            || !hex.len().is_multiple_of(2)
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(bad());
        }
        let unit = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).map_err(|_| bad()))
            .collect::<Result<Vec<u8>, String>>()?;
        let size = count
            .checked_mul(unit.len())
            .and_then(|size| size.checked_add(out.len()))
            .filter(|&size| size <= MAX_FIELD)
            .ok_or_else(bad)?;
        while out.len() < size {
            out.extend_from_slice(&unit);
        }
    }
    Ok(out)
}
