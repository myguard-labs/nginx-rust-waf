// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The `SecLang` parser on arbitrary bytes. No input may panic, and every error and skip
//! names one of the files and a line inside it.
//!
//! The byte 0x1e splits the input: the first part is `main.conf`, the next ones are the
//! files that it can name. A missing part is a missing file.

#![no_main]

use libfuzzer_sys::fuzz_target;
use waf_engine::seclang::{Limits, MemoryLoader, Source, Support, load};

const NAMES: [&str; 4] = ["main.conf", "more.conf", "words.data", "sub/extra.conf"];

/// Small, so that a file that includes itself is soon stopped.
const LIMITS: Limits = Limits {
    depth: 4,
    files: 16,
    bytes: 1 << 20,
    references: 1 << 16,
};

fuzz_target!(|data: &[u8]| {
    let parts: Vec<&[u8]> = data.splitn(NAMES.len(), |&b| b == 0x1e).collect();
    let files: MemoryLoader = NAMES.into_iter().zip(parts.iter().copied()).collect();
    let first = Source {
        name: NAMES[0].into(),
        bytes: parts[0].into(),
    };
    // A line number from 1 to the one after the last newline.
    let placed = |file: &str, line: u32| {
        NAMES.iter().zip(&parts).any(|(&name, part)| {
            let lines = part.split(|&b| b == b'\n').count();
            name == file && line >= 1 && line as usize <= lines
        })
    };
    match load(first, &files, &Support::crs(), &LIMITS) {
        Ok(loaded) => {
            for phase in 1..=5 {
                for rule in loaded.rules.phase(phase) {
                    assert!(!loaded.rules.rule(rule).is_empty());
                }
            }
            for skip in &loaded.report.skips {
                assert!(placed(&skip.file, skip.line), "{skip}");
            }
        }
        // A first file over the limit has no line.
        Err(error) if error.line == 0 => {
            assert!(
                error.file == NAMES[0] && parts[0].len() > LIMITS.bytes as usize,
                "{error}"
            );
        }
        Err(error) => assert!(placed(&error.file, error.line), "{error}"),
    }
});
