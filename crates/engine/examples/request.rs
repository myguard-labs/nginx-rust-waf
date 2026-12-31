// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The engine as a line program, with the input and output of the "request" command of
//! `ci/reference/reference.cc`, for the CRS regression run (`ci/regression`).
//!
//! `request RULES`: stdin has one request per line, "METHOD URI VERSION BODY [NAME VALUE]...",
//! each field hex or "-" (empty). VERSION is without "HTTP/". For each request one line:
//! "ids=... scores=...", and " `left_out=`..." when a limit left something out. What the
//! loader left out goes to stderr at the start. The limits are the defaults of the engine.
//!
//! `decision RULES`: the same lines, and between ids and scores " decision=" with "-" or
//! "PHASE:STATUS:RULE:URL" of the rule that refuses, URL "!" or the redirect address in hex.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits as LoadLimits, Loader, Source, Support, load, wildcard_match};
use waf_engine::transaction::{Decision, Engine, Event, Flag, Limits, Transaction};

const SCORES: [&str; 16] = [
    "anomaly_score",
    "blocking_inbound_anomaly_score",
    "detection_inbound_anomaly_score",
    "inbound_anomaly_score",
    "inbound_anomaly_score_pl1",
    "inbound_anomaly_score_pl2",
    "inbound_anomaly_score_pl3",
    "inbound_anomaly_score_pl4",
    "http_violation_score",
    "lfi_score",
    "php_injection_score",
    "rce_score",
    "rfi_score",
    "session_fixation_score",
    "sql_injection_score",
    "xss_score",
];

/// Rule files from disk. A relative name is looked up next to the file that names it.
/// Wildcards are only in the last part of a path.
struct Disk;

fn resolve(name: &str, from: &str) -> PathBuf {
    Path::new(from)
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(name)
}

/// The file, with at most one byte more than `limit`, so that the loader sees it is too big.
fn read(path: &Path, limit: usize) -> Result<Source<'static>, String> {
    let name = path.to_str().ok_or("the path is not UTF-8")?;
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| error.to_string())?;
    Ok(Source {
        name: name.to_owned().into(),
        bytes: bytes.into(),
    })
}

impl Loader for Disk {
    fn include(&self, pattern: &str, from: &str, limit: usize) -> Result<Vec<Source<'_>>, String> {
        let path = resolve(pattern, from);
        if !pattern.contains(['*', '?']) {
            return Ok(vec![read(&path, limit)?]);
        }
        let (Some(folder), Some(last)) = (path.parent(), path.file_name()) else {
            return Err("not found".into());
        };
        // The folder of a bare name is empty.
        let listed = if folder.as_os_str().is_empty() {
            Path::new(".")
        } else {
            folder
        };
        let mut found = Vec::new();
        for entry in std::fs::read_dir(listed).map_err(|error| error.to_string())? {
            let name = entry.map_err(|error| error.to_string())?.file_name();
            if wildcard_match(last.as_encoded_bytes(), name.as_encoded_bytes()) {
                found.push(folder.join(name));
            }
        }
        if found.is_empty() {
            return Err("not found".into());
        }
        found.sort();
        let mut left = limit;
        let mut sources = Vec::with_capacity(found.len());
        for path in found {
            let source = read(&path, left)?;
            left = left.saturating_sub(source.bytes.len());
            sources.push(source);
        }
        Ok(sources)
    }

    fn data(&self, name: &str, from: &str, limit: usize) -> Result<Source<'_>, String> {
        read(&resolve(name, from), limit)
    }
}

fn engine(rules: &str) -> Result<Arc<Engine>, String> {
    let limits = LoadLimits::default();
    let first = read(Path::new(rules), limits.bytes as usize)?;
    let loaded = load(first, &Disk, &Support::crs(), &limits).map_err(|e| e.to_string())?;
    for skip in &loaded.report.skips {
        eprintln!("{skip}");
    }
    let program = Program::new(loaded.rules);
    for refused in program.refused() {
        eprintln!("{refused}");
    }
    eprintln!(
        "left out when loading: {} skips, {} refused",
        loaded.report.skips.len(),
        program.refused().len()
    );
    Ok(Arc::new(Engine::new(program, Limits::default())))
}

fn decode(field: &[u8]) -> Result<Vec<u8>, String> {
    if field == b"-" {
        return Ok(Vec::new());
    }
    let digit = |byte: u8| char::from(byte).to_digit(16);
    field
        .chunks(2)
        .map(|pair| match *pair {
            #[allow(clippy::cast_possible_truncation)]
            [high, low] => Some((digit(high)? * 16 + digit(low)?) as u8),
            _ => None,
        })
        .collect::<Option<_>>()
        .ok_or_else(|| "bad hex field".to_owned())
}

fn show(phase: u8, decision: &Decision) -> String {
    let url = decision.redirect.as_deref().map_or_else(
        || "!".to_owned(),
        |url| url.iter().map(|byte| format!("{byte:02x}")).collect(),
    );
    format!("{phase}:{}:{}:{url}", decision.status, decision.id)
}

/// The answer to one request line.
fn answer(
    engine: &Arc<Engine>,
    line: &[u8],
    number: u64,
    with_decision: bool,
) -> Result<String, String> {
    let fields = line
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty())
        .map(decode)
        .collect::<Result<Vec<_>, _>>()?;
    let [method, target, version, body, headers @ ..] = fields.as_slice() else {
        return Err("want METHOD URI VERSION BODY [HEADER VALUE]...".into());
    };
    if headers.len() % 2 != 0 {
        return Err("a header without a value".into());
    }
    let protocol = [b"HTTP/", version.as_slice()].concat();
    let unique_id = number.to_string();
    let head = Head {
        method,
        target,
        protocol: &protocol,
        remote_addr: b"127.0.0.1",
        unique_id: unique_id.as_bytes(),
    };
    let (pairs, _) = headers.as_chunks::<2>();
    let headers = pairs
        .iter()
        .map(|[name, value]| (name.as_slice(), value.as_slice()));
    let mut transaction = Transaction::new(engine.clone(), &head, headers);
    let first = transaction.request_headers().map(|d| show(1, d));
    let second = transaction.request_body(body).map(|d| show(2, d));
    let decided = first.or(second);

    let mut ids: Vec<u64> = Vec::new();
    for event in transaction.events() {
        if let Event::Rule(message) = event
            && message.log
            && !ids.contains(&message.id)
        {
            ids.push(message.id);
        }
    }
    let ids: Vec<_> = ids.iter().map(u64::to_string).collect();
    let mut out = String::from("ids=");
    out += if ids.is_empty() { "-" } else { "" };
    out += &ids.join(",");
    if with_decision {
        out += " decision=";
        out += decided.as_deref().unwrap_or("-");
    }
    out += " scores=";
    let start = out.len();
    for name in SCORES {
        if let Some(value) = transaction.tx(name.as_bytes()) {
            let comma = if out.len() == start { "" } else { "," };
            let _ = write!(out, "{comma}{name}:{}", value.escape_ascii());
        }
    }
    if out.len() == start {
        out.push('-');
    }
    let left_out: Vec<_> = Flag::ALL
        .iter()
        .filter(|&&flag| flag.left_out() && transaction.has(flag))
        .map(|flag| flag.name())
        .collect();
    if !left_out.is_empty() {
        let _ = write!(out, " left_out={}", left_out.join(","));
    }
    Ok(out)
}

fn run(rules: &str, with_decision: bool) -> Result<(), String> {
    let engine = engine(rules)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    for number in 1.. {
        line.clear();
        if input
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            break;
        }
        if line.trim_ascii().is_empty() || line.starts_with(b"#") {
            continue;
        }
        let out = answer(&engine, &line, number, with_decision)?;
        writeln!(output, "{out}")
            .and_then(|()| output.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (rules, with_decision) = match arguments.as_slice() {
        [rules] => (rules, false),
        [mode, rules] if mode == "decision" => (rules, true),
        _ => {
            eprintln!("usage: request [decision] RULES");
            return ExitCode::from(2);
        }
    };
    match run(rules, with_decision) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}
