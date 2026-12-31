// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Text from files and paths, made safe for nginx's log.

/// The start of a text, on one line: what can act on a terminal or end a log line is
/// escaped. The result has at most `max` bytes, plus `...` when something was cut off.
pub fn shown(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max));
    for c in text.chars() {
        let end = out.len();
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
        if out.len() > max {
            out.truncate(end);
            out.push_str("...");
            break;
        }
    }
    out
}
