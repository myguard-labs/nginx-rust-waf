// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Reads the files in vectors/body/; vectors/body/FORMAT describes them.

use std::collections::HashSet;
use std::path::PathBuf;

use super::{Limits, Outcome, Pairs, XmlIntoArgs};

/// No field of a vector is longer.
const MAX_FIELD: usize = 1 << 24;

pub struct Vector {
    pub name: String,
    pub limits: Limits,
    pub content_type: Option<Vec<u8>>,
    pub body: Vec<u8>,
    pub expected: Outcome,
}

pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/body")
}

pub fn read(file: &str) -> String {
    let path = dir().join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn load(kind: &str) -> Vec<Vector> {
    let file = format!("{kind}.tv");
    parse(&read(&file)).unwrap_or_else(|e| panic!("{file}: {e}"))
}

/// The cases of one file. The comment before a case is its name.
pub fn parse(text: &str) -> Result<Vec<Vector>, String> {
    let mut cases = Vec::new();
    let mut names = HashSet::new();
    let mut name = None;
    for (number, line) in text.lines().enumerate() {
        let at = |e: String| format!("line {}: {e}", number + 1);
        if let Some(comment) = line.strip_prefix('#') {
            name = Some(comment.trim());
            continue;
        }
        let name = name
            .take()
            .ok_or_else(|| at("case without a name".into()))?;
        if !names.insert(name) {
            return Err(at(format!("second case named {name:?}")));
        }
        cases.push(case(name, line).map_err(at)?);
    }
    Ok(cases)
}

fn case(name: &str, line: &str) -> Result<Vector, String> {
    let mut words = line.split(' ');
    let (Some(conf), Some(content_type), Some(body)) = (words.next(), words.next(), words.next())
    else {
        return Err("fewer than three fields".into());
    };
    let content_type = field(content_type)?;
    Ok(Vector {
        name: name.into(),
        limits: limits(&field(conf)?)?,
        content_type: (!content_type.is_empty()).then_some(content_type),
        body: field(body)?,
        expected: results(words)?,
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
            Some((hex, count)) => (hex, decimal(count)?),
            None => (chunk, 1),
        };
        if hex.is_empty() || !hex.len().is_multiple_of(2) {
            return Err(bad());
        }
        let digit = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(bad()),
        };
        let unit = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| Ok(digit(p[0])? * 16 + digit(p[1])?))
            .collect::<Result<Vec<u8>, String>>()?;
        let size = usize::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(unit.len()))
            .and_then(|size| size.checked_add(out.len()))
            .filter(|&size| size <= MAX_FIELD)
            .ok_or_else(bad)?;
        while out.len() < size {
            out.extend_from_slice(&unit);
        }
    }
    Ok(out)
}

fn decimal(text: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad number {text:?}"));
    }
    text.parse().map_err(|_| format!("bad number {text:?}"))
}

/// The directives a case adds to the base configuration.
pub fn limits(conf: &[u8]) -> Result<Limits, String> {
    let mut limits = Limits::default();
    let conf = std::str::from_utf8(conf).map_err(|e| e.to_string())?;
    for line in conf.lines() {
        let (directive, value) = line
            .split_once(' ')
            .ok_or_else(|| format!("bad directive {line:?}"))?;
        match directive {
            "SecRequestBodyLimit" => limits.body = decimal(value)?,
            "SecRequestBodyNoFilesLimit" => limits.no_files = decimal(value)?,
            "SecRequestBodyJsonDepthLimit" => limits.json_depth = decimal(value)?,
            "SecArgumentsLimit" => limits.arguments = decimal(value)?,
            "SecUploadFileLimit" => limits.upload_files = decimal(value)?,
            "SecRequestBodyLimitAction" => {
                limits.process_partial = match value {
                    "ProcessPartial" => true,
                    "Reject" => false,
                    _ => return Err(format!("bad directive {line:?}")),
                }
            }
            "SecParseXmlIntoArgs" => {
                limits.xml_into_args = match value {
                    "Off" => XmlIntoArgs::Off,
                    "On" => XmlIntoArgs::On,
                    "OnlyArgs" => XmlIntoArgs::OnlyArgs,
                    _ => return Err(format!("bad directive {line:?}")),
                }
            }
            _ => return Err(format!("unknown directive {line:?}")),
        }
    }
    Ok(limits)
}

/// The words "TAG:FIELD[:FIELD]" after the body.
fn results<'a>(words: impl Iterator<Item = &'a str>) -> Result<Outcome, String> {
    let mut out = Outcome::default();
    let mut scalars = HashSet::new();
    for word in words {
        let bad = || format!("bad result {word:?}");
        let parts: Vec<&str> = word.split(':').collect();
        let tag = parts[0];
        let pairs: Option<&mut Pairs> = match tag {
            "g" => Some(&mut out.args),
            "a" => Some(&mut out.args_post),
            "f" => Some(&mut out.files),
            "n" => Some(&mut out.files_names),
            "s" => Some(&mut out.files_sizes),
            "fn" => Some(&mut out.multipart_filename),
            "h" => Some(&mut out.part_headers),
            _ => None,
        };
        if let Some(pairs) = pairs {
            let [_, key, value] = parts[..] else {
                return Err(bad());
            };
            pairs.push((field(key)?, field(value)?));
            continue;
        }
        if tag == "flag" {
            let [_, name, value] = parts[..] else {
                return Err(bad());
            };
            out.flags.push((name.into(), field(value)?));
            continue;
        }
        let [_, value] = parts[..] else {
            return Err(bad());
        };
        match tag {
            "x" => out.xml_text.push(field(value)?),
            "xa" => out.xml_attrs.push(field(value)?),
            _ if !scalars.insert(tag) => return Err(format!("second {tag:?}")),
            "st" => out.status = Some(u16::try_from(decimal(value)?).map_err(|_| bad())?),
            "err" => out.error = boolean(&field(value)?)?,
            "msg" => out.error_msg = field(value)?,
            "proc" => out.processor = field(value)?,
            "urlerr" => out.url_error = boolean(&field(value)?)?,
            "inerr" => out.inbound_data_error = boolean(&field(value)?)?,
            "asize" => out.args_combined_size = Some(size(&field(value)?)?),
            "fsize" => out.files_combined_size = Some(size(&field(value)?)?),
            _ => return Err(bad()),
        }
    }
    if !scalars.contains("err") {
        return Err("no \"err\" result".into());
    }
    Ok(out)
}

fn boolean(value: &[u8]) -> Result<bool, String> {
    match value {
        // "-": the variable was never set.
        b"" | b"0" => Ok(false),
        b"1" => Ok(true),
        _ => Err(format!("not 0 or 1: {value:?}")),
    }
}

/// 3.0.19 writes some sizes as a float, "6.000000".
fn size(value: &[u8]) -> Result<u64, String> {
    let text = std::str::from_utf8(value).map_err(|e| e.to_string())?;
    decimal(text.strip_suffix(".000000").unwrap_or(text))
}
