// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

use std::borrow::Cow;
use std::collections::BTreeMap;

/// A named text: a rule file or a data file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source<'a> {
    /// Used in messages, and as `from` for the names inside this file.
    pub name: Cow<'a, str>,
    pub bytes: Cow<'a, [u8]>,
}

/// Finds the files that rules name. The parser itself never touches a disk, so rules from
/// memory and from disk give the same result.
///
/// An error is a short reason, such as "not found". The parser adds the place.
pub trait Loader {
    /// The files for an `Include`, in the order in which they must be read. `pattern` can
    /// have wildcards. No file at all is an error.
    ///
    /// `from` is the name of the file with the `Include`. More than `limit` bytes in total
    /// are refused by the parser, so there is no need to read more.
    ///
    /// # Errors
    ///
    /// When there is no such file or it cannot be read.
    fn include(&self, pattern: &str, from: &str, limit: usize) -> Result<Vec<Source<'_>>, String>;

    /// The data file for an operator such as `@pmFromFile`.
    ///
    /// # Errors
    ///
    /// When there is no such file or it cannot be read.
    fn data(&self, name: &str, from: &str, limit: usize) -> Result<Source<'_>, String>;
}

/// Files in memory. A relative name is looked up next to the file that names it.
#[derive(Debug, Default, Clone)]
pub struct MemoryLoader {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemoryLoader {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a file, or replaces it.
    pub fn insert(&mut self, name: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        self.files.insert(name.into(), bytes.into());
    }

    fn source<'a>(name: &'a str, bytes: &'a [u8]) -> Source<'a> {
        Source {
            name: name.into(),
            bytes: bytes.into(),
        }
    }
}

impl<N: Into<String>, B: Into<Vec<u8>>> FromIterator<(N, B)> for MemoryLoader {
    fn from_iter<I: IntoIterator<Item = (N, B)>>(files: I) -> Self {
        let mut loader = Self::new();
        for (name, bytes) in files {
            loader.insert(name, bytes);
        }
        loader
    }
}

/// `name` as seen from the directory of the file `from`.
fn resolve(name: &str, from: &str) -> String {
    match from.rfind('/') {
        Some(slash) if !name.starts_with('/') => format!("{}{name}", &from[..=slash]),
        _ => name.to_owned(),
    }
}

/// `*` is any text and `?` any byte, both without `/`.
#[must_use]
pub fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where to go on when the text after the last `*` does not fit.
    let mut retry = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                retry = Some((p, t));
                continue;
            }
            Some(b'?') if text[t] != b'/' => {
                p += 1;
                t += 1;
                continue;
            }
            Some(&byte) if byte == text[t] && byte != b'?' => {
                p += 1;
                t += 1;
                continue;
            }
            _ => {}
        }
        match retry {
            Some((after, at)) if text[at] != b'/' => {
                p = after;
                t = at + 1;
                retry = Some((after, t));
            }
            _ => return false,
        }
    }
    pattern[p..].iter().all(|&byte| byte == b'*')
}

impl Loader for MemoryLoader {
    fn include(&self, pattern: &str, from: &str, _: usize) -> Result<Vec<Source<'_>>, String> {
        let pattern = resolve(pattern, from);
        let found: Vec<_> = if pattern.contains(['*', '?']) {
            self.files
                .iter()
                .filter(|(name, _)| wildcard_match(pattern.as_bytes(), name.as_bytes()))
                .map(|(name, bytes)| Self::source(name, bytes))
                .collect()
        } else {
            let file = self.files.get_key_value(&pattern);
            file.map(|(name, bytes)| Self::source(name, bytes))
                .into_iter()
                .collect()
        };
        if found.is_empty() {
            return Err("not found".into());
        }
        Ok(found)
    }

    fn data(&self, name: &str, from: &str, _: usize) -> Result<Source<'_>, String> {
        self.files
            .get_key_value(&resolve(name, from))
            .map(|(name, bytes)| Self::source(name, bytes))
            .ok_or_else(|| "not found".into())
    }
}
