// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

use std::fmt;

/// Why a rule file could not be loaded. `line` is 0 when the problem has no line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub file: String,
    pub line: u32,
    pub message: String,
}

impl Error {
    pub(crate) fn new(file: &str, line: u32, message: impl Into<String>) -> Self {
        Self {
            file: file.to_owned(),
            line,
            // Messages can quote names from the rule files and from the loader.
            message: printable(&message.into()),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let file = printable(&self.file);
        write!(f, "{file}:{}: {}", self.line, self.message)
    }
}

impl std::error::Error for Error {}

/// A syntax problem at a position in the text that is being parsed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Syntax<'a> {
    /// What is left of the text from the problem on. It gives the line.
    pub rest: &'a [u8],
    pub message: String,
}

pub(crate) fn syntax<T>(rest: &[u8], message: impl Into<String>) -> Result<T, Syntax<'_>> {
    Err(Syntax {
        rest,
        message: message.into(),
    })
}

/// Text without control characters and without what else can end a line in a log viewer, so
/// that it cannot act on a terminal or split a log line.
pub(crate) fn printable(text: &str) -> String {
    let unprintable = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    text.replace(unprintable, " ")
}

/// Untrusted text for a message: printable, on one line and not too long.
pub(crate) fn show(text: &[u8]) -> String {
    const MAX: usize = 80;
    let cut = &text[..text.len().min(MAX)];
    let mut out = printable(&String::from_utf8_lossy(cut));
    if text.len() > MAX {
        out.push_str("...");
    }
    out
}

/// What was left out, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Unsupported {
    /// A rule for a phase that the caller does not run.
    Phase,
    Directive,
    Variable,
    Selector,
    Operator,
    Transformation,
    Action,
    Ctl,
    /// `setvar` on another collection than TX.
    Collection,
    /// A variable inside `%{...}`.
    Macro,
    /// The last rule says `chain`, but no rule follows.
    OpenChain,
    /// A directive hidden by a comment line that ends in a backslash.
    InComment,
    /// An update or removal for a rule that does not exist.
    NoSuchRule,
    /// An id range that updates the targets of its first id only, as in 3.0.19.
    IdRange,
}

/// One thing that was not loaded. A skipped rule takes its whole chain with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    pub file: String,
    pub line: u32,
    /// Id of the skipped rule. `None` for a rule without one and for other directives.
    pub id: Option<u64>,
    /// Number of `SecRule` or `SecAction` lines that were left out.
    pub rules: u32,
    pub reason: Unsupported,
    /// The name that is not supported, as written.
    pub item: String,
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: ", printable(&self.file), self.line)?;
        match (self.id, self.rules) {
            (Some(id), _) => write!(f, "rule {id} skipped: ")?,
            (None, 0) => f.write_str("skipped: ")?,
            (None, _) => f.write_str("rule without id skipped: ")?,
        }
        let item = &self.item;
        match self.reason {
            Unsupported::Phase => write!(f, "phase {item} is not supported"),
            Unsupported::Directive => write!(f, "directive {item} is not supported"),
            Unsupported::Variable => write!(f, "variable {item} is not supported"),
            Unsupported::Selector => write!(f, "selector {item} is not supported"),
            Unsupported::Operator => write!(f, "operator {item} is not supported"),
            Unsupported::Transformation => write!(f, "transformation {item} is not supported"),
            Unsupported::Action => write!(f, "action {item} is not supported"),
            Unsupported::Ctl => write!(f, "ctl:{item} is not supported"),
            Unsupported::Collection => write!(f, "setvar on {item} is not supported"),
            Unsupported::Macro => write!(f, "macro {item} is not supported"),
            Unsupported::OpenChain => f.write_str("the chain has no last rule"),
            Unsupported::InComment => write!(
                f,
                "{item} is part of the comment above it, which ends in a backslash"
            ),
            Unsupported::NoSuchRule => write!(f, "{item} matches no rule"),
            Unsupported::IdRange => write!(
                f,
                "id range {item} only changes the targets of its first id, as in 3.0.19"
            ),
        }
    }
}
