// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Compares a parser's [`Outcome`] with the reference one, and runs a vector file
//! with the listed differences.

use std::fmt::{Debug, Write};

use super::adapters::{Adapter, NotImplemented};
use super::vectors::{self, Vector};
use super::{Input, Outcome, Pairs};

/// The names a known difference can use.
pub const FIELDS: [&str; 18] = [
    "status",
    "args",
    "args_post",
    "files",
    "files_names",
    "files_sizes",
    "multipart_filename",
    "part_headers",
    "error",
    "error_msg",
    "processor",
    "flags",
    "url_error",
    "inbound_data_error",
    "args_combined_size",
    "files_combined_size",
    "xml_text",
    "xml_attrs",
];

#[derive(Debug)]
pub struct Difference {
    pub field: &'static str,
    pub text: String,
}

/// Every field in which `got` is not what `expected` says.
pub fn compare(expected: &Outcome, got: &Outcome) -> Vec<Difference> {
    // All fields are named here, so that a new one cannot be forgotten.
    let Outcome {
        status,
        args,
        args_post,
        files,
        files_names,
        files_sizes,
        multipart_filename,
        part_headers,
        error,
        error_msg,
        processor,
        flags,
        url_error,
        inbound_data_error,
        args_combined_size,
        files_combined_size,
        xml_text,
        xml_attrs,
    } = expected;
    let mut out = Vec::new();
    scalar(&mut out, "status", status, &got.status);
    set(&mut out, "args", args, &got.args, pair);
    set(&mut out, "args_post", args_post, &got.args_post, pair);
    set(&mut out, "files", files, &got.files, pair);
    set(&mut out, "files_names", files_names, &got.files_names, pair);
    set(&mut out, "files_sizes", files_sizes, &got.files_sizes, pair);
    let name = &got.multipart_filename;
    set(
        &mut out,
        "multipart_filename",
        multipart_filename,
        name,
        pair,
    );
    set(
        &mut out,
        "part_headers",
        part_headers,
        &got.part_headers,
        pair,
    );
    scalar(&mut out, "error", error, &got.error);
    if head(error_msg) != head(&got.error_msg) {
        push(
            &mut out,
            "error_msg",
            both(&bytes(error_msg), &bytes(&got.error_msg)),
        );
    }
    if *processor != got.processor {
        push(
            &mut out,
            "processor",
            both(&bytes(processor), &bytes(&got.processor)),
        );
    }
    set(&mut out, "flags", flags, &got.flags, |(name, value)| {
        format!("{name}={}", bytes(value))
    });
    scalar(&mut out, "url_error", url_error, &got.url_error);
    let data = &got.inbound_data_error;
    scalar(&mut out, "inbound_data_error", inbound_data_error, data);
    let size = &got.args_combined_size;
    scalar(&mut out, "args_combined_size", args_combined_size, size);
    let size = &got.files_combined_size;
    scalar(&mut out, "files_combined_size", files_combined_size, size);
    list(&mut out, "xml_text", xml_text, &got.xml_text);
    list(&mut out, "xml_attrs", xml_attrs, &got.xml_attrs);
    out
}

/// The part of a message that does not come from a library: up to the first ": ".
fn head(msg: &[u8]) -> &[u8] {
    let end = msg.windows(2).position(|w| w == b": ");
    &msg[..end.unwrap_or(msg.len())]
}

/// Escaped, and cut when long.
pub fn bytes(value: &[u8]) -> String {
    const SHOWN: usize = 60;
    let cut = &value[..value.len().min(SHOWN)];
    let mut out = format!("\"{}\"", cut.escape_ascii());
    if value.len() > SHOWN {
        let _ = write!(out, "... ({} bytes)", value.len());
    }
    out
}

fn pair((name, value): &(Vec<u8>, Vec<u8>)) -> String {
    format!("{}={}", bytes(name), bytes(value))
}

fn both(expected: &str, got: &str) -> String {
    format!("expected {expected}, got {got}")
}

fn push(out: &mut Vec<Difference>, field: &'static str, text: String) {
    out.push(Difference { field, text });
}

fn scalar<T: PartialEq + Debug>(out: &mut Vec<Difference>, field: &'static str, a: &T, b: &T) {
    if a != b {
        push(out, field, both(&format!("{a:?}"), &format!("{b:?}")));
    }
}

/// Compares two collections without their order, keeping duplicates.
fn set<T: Ord>(
    out: &mut Vec<Difference>,
    field: &'static str,
    expected: &[T],
    got: &[T],
    show: impl Fn(&T) -> String,
) {
    let mut expected: Vec<&T> = expected.iter().collect();
    let mut got: Vec<&T> = got.iter().collect();
    expected.sort();
    got.sort();
    if expected == got {
        return;
    }
    let (mut a, mut b) = (0, 0);
    let (mut missing, mut extra) = (Vec::new(), Vec::new());
    while a < expected.len() || b < got.len() {
        if b == got.len() || (a < expected.len() && expected[a] < got[b]) {
            missing.push(expected[a]);
            a += 1;
        } else if a == expected.len() || got[b] < expected[a] {
            extra.push(got[b]);
            b += 1;
        } else {
            a += 1;
            b += 1;
        }
    }
    let shown = |entries: &[&T]| {
        let first: Vec<String> = entries.iter().take(3).map(|e| show(e)).collect();
        format!("{} [{}]", entries.len(), first.join(", "))
    };
    let text = format!(
        "only expected: {}; only got: {}",
        shown(&missing),
        shown(&extra)
    );
    push(out, field, text);
}

fn list(out: &mut Vec<Difference>, field: &'static str, expected: &[Vec<u8>], got: &[Vec<u8>]) {
    if expected == got {
        return;
    }
    let at = expected.iter().zip(got).take_while(|(a, b)| a == b).count();
    let show = |list: &[Vec<u8>]| list.get(at).map_or("nothing".into(), |v| bytes(v));
    let text = format!(
        "{} and {} entries, first difference at {at}: {}",
        expected.len(),
        got.len(),
        both(&show(expected), &show(got))
    );
    push(out, field, text);
}

/// A case in which the engine must not do what the reference does.
pub struct Known {
    pub file: String,
    pub case: String,
    pub must: Vec<String>,
    pub may: Vec<String>,
    pub reason: String,
}

/// Lines "file | case | must differ | may differ | reason".
pub fn known(text: &str) -> Result<Vec<Known>, String> {
    let mut out: Vec<Known> = Vec::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let [file, case, must, may, reason] = parts[..] else {
            return Err(format!("not five fields: {line:?}"));
        };
        let fields = |text: &str| -> Result<Vec<String>, String> {
            if text == "-" {
                return Ok(Vec::new());
            }
            text.split(',')
                .map(|name| match FIELDS.contains(&name) {
                    true => Ok(name.to_string()),
                    false => Err(format!("no field {name:?}: {line:?}")),
                })
                .collect()
        };
        let (must, may) = (fields(must)?, fields(may)?);
        if must.is_empty() || reason.is_empty() {
            return Err(format!("nothing must differ, or no reason: {line:?}"));
        }
        if out.iter().any(|k| k.file == file && k.case == case) {
            return Err(format!("listed twice: {line:?}"));
        }
        out.push(Known {
            file: file.into(),
            case: case.into(),
            must,
            may,
            reason: reason.into(),
        });
    }
    Ok(out)
}

pub fn known_list() -> Vec<Known> {
    known(&vectors::read("known-differences")).unwrap_or_else(|e| panic!("known-differences: {e}"))
}

/// What is wrong with one result: differences that are not listed, and listed
/// ones that are not there.
pub fn judge(expected: &Outcome, got: &Outcome, known: Option<&Known>) -> Vec<String> {
    let differences = compare(expected, got);
    let must = known.map_or(&[][..], |k| &k.must[..]);
    let may = known.map_or(&[][..], |k| &k.may[..]);
    let listed = |field: &str| must.iter().chain(may).any(|f| f == field);
    let mut out: Vec<String> = differences
        .iter()
        .filter(|d| !listed(d.field))
        .map(|d| format!("{}: {}", d.field, d.text))
        .collect();
    for field in must {
        if !differences.iter().any(|d| d.field == field) {
            out.push(format!(
                "{field}: listed as a known difference, but does not differ"
            ));
        }
    }
    out
}

/// Parses the body of a vector given in pieces.
pub fn parse_pieces(
    adapter: Adapter,
    vector: &Vector,
    chunks: &[&[u8]],
) -> Result<Outcome, NotImplemented> {
    adapter(&Input {
        content_type: vector.content_type.as_deref(),
        chunks,
        limits: vector.limits,
    })
}

/// Runs every case, the body in one piece. `parse` stands for the adapter.
pub fn run(
    kind: &str,
    cases: &[Vector],
    known: &[Known],
    parse: impl Fn(&Vector) -> Result<Outcome, NotImplemented>,
) -> Result<(), String> {
    let file = format!("{kind}.tv");
    let mut failures = String::new();
    let mut used = 0;
    for vector in cases {
        let got = parse(vector).map_err(|_| format!("{file}: not implemented"))?;
        let entry = known
            .iter()
            .find(|k| k.file == file && k.case == vector.name);
        used += usize::from(entry.is_some());
        for line in judge(&vector.expected, &got, entry) {
            let _ = writeln!(failures, "{file}, {:?}: {line}", vector.name);
        }
    }
    let listed = known.iter().filter(|k| k.file == file).count();
    if used != listed {
        let _ = writeln!(failures, "{file}: a known difference names no case");
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

/// The pairs of a list of names and values, for tests.
pub fn pairs(list: &[(&str, &str)]) -> Pairs {
    list.iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}
