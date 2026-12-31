// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Reads what the tests need from the pinned CRS: the @rx arguments and the values
//! of its regression tests. ci/fetch-crs.sh puts it in .build/crs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn dir() -> PathBuf {
    let dir = std::env::var_os("WAF_CRS_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.build/crs"),
        PathBuf::from,
    );
    assert!(
        dir.join("rules").is_dir(),
        "{}: no CRS; run ci/fetch-crs.sh",
        dir.display()
    );
    dir
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    out.sort();
    out
}

/// The words of a directive; quotes group, a backslash keeps the next character.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let Some(&first) = chars.peek() else {
            return out;
        };
        let quote = chars.next_if(|_| first == '"' || first == '\'');
        let mut word = String::new();
        while let Some(c) = chars.next() {
            if quote == Some(c) || (quote.is_none() && c.is_whitespace()) {
                break;
            }
            word.push(c);
            if c == '\\' {
                word.extend(chars.next());
            }
        }
        out.push(word);
    }
}

/// The @rx argument of every SecRule, by rule id and place in its chain.
pub fn rx_arguments() -> BTreeMap<(u32, usize), String> {
    arguments(|operator| match operator.strip_prefix("@rx ") {
        Some(argument) => Some(argument.trim_start()),
        None => (!operator.starts_with('@')).then_some(operator),
    })
}

/// The same for the @pm arguments that are written in the rules.
pub fn pm_arguments() -> BTreeMap<(u32, usize), String> {
    arguments(|operator| operator.strip_prefix("@pm "))
}

/// The data files that @pmFromFile can name, with their content.
pub fn data_files() -> Vec<(String, Vec<u8>)> {
    files(&dir().join("rules"))
        .into_iter()
        .filter(|path| path.extension().is_some_and(|e| e == "data"))
        .map(|path| {
            let name = path.file_name().and_then(|n| n.to_str()).expect("name");
            let content = std::fs::read(&path).expect("data file");
            (name.to_owned(), content)
        })
        .collect()
}

/// The argument of every SecRule whose operator `pick` knows.
fn arguments(pick: fn(&str) -> Option<&str>) -> BTreeMap<(u32, usize), String> {
    let mut found = BTreeMap::new();
    for path in files(&dir().join("rules")) {
        if path.extension().is_none_or(|e| e != "conf") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("rule file");
        let mut line = String::new();
        let mut chain = None;
        for raw in text.lines() {
            if let Some(head) = raw.strip_suffix('\\') {
                line.push_str(if line.is_empty() {
                    head
                } else {
                    head.trim_start()
                });
                continue;
            }
            line.push_str(if line.is_empty() {
                raw
            } else {
                raw.trim_start()
            });
            let words = words(&std::mem::take(&mut line));
            let [directive, _, operator, rest @ ..] = &words[..] else {
                continue;
            };
            if directive != "SecRule" {
                continue;
            }
            let actions: Vec<&str> = rest
                .first()
                .map_or(Vec::new(), |a| a.split(',').map(str::trim).collect());
            let key = chain.unwrap_or_else(|| {
                let id = actions.iter().find_map(|a| a.strip_prefix("id:"));
                let id = id.and_then(|id| id.parse().ok());
                (
                    id.unwrap_or_else(|| panic!("{}: rule without id", path.display())),
                    0,
                )
            });
            let operator = operator.strip_prefix('!').unwrap_or(operator);
            if let Some(argument) = pick(operator) {
                found.insert(key, argument.to_owned());
            }
            chain = actions.contains(&"chain").then_some((key.0, key.1 + 1));
        }
    }
    found
}

/// The lines of each rule's regression test file: real requests, attacks included,
/// read as plain values.
pub fn regression_lines() -> BTreeMap<u32, Vec<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let tests = files(&dir().join("tests/regression/tests"));
    for folder in tests.into_iter().filter(|p| p.is_dir()) {
        for path in files(&folder) {
            let Some(rule) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
            else {
                continue;
            };
            let text = std::fs::read(&path).expect("regression file");
            let lines = text
                .split(|&b| b == b'\n')
                .map(|line| line.trim_ascii().to_vec())
                .filter(|line| !line.is_empty())
                .collect();
            out.insert(rule, lines);
        }
    }
    out
}
