// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Rule files on disk. All file access of the module is here; the engine has none.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use waf_engine::seclang::{Loader, Source, wildcard_match};

/// Finds what a rule file names. A relative name is looked up next to that file.
pub struct Disk;

/// Reads a whole file of at most `limit` bytes. The error is a short reason.
pub fn read(path: &str, limit: usize) -> Result<Vec<u8>, String> {
    let reason = |error: io::Error| error.to_string();
    let about = fs::metadata(path).map_err(reason)?;
    // Opening a FIFO would wait for a writer.
    if !about.is_file() {
        return Err("not a regular file".into());
    }
    let size = usize::try_from(about.len()).unwrap_or(limit).min(limit);
    let mut bytes = Vec::with_capacity(size + 1);
    let file = File::open(path).map_err(reason)?;
    // One byte more shows that the file is too large.
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(reason)?;
    if bytes.len() > limit {
        return Err("over the size limit for all rule files and data files".into());
    }
    Ok(bytes)
}

impl Loader for Disk {
    fn include(&self, pattern: &str, from: &str, limit: usize) -> Result<Vec<Source<'_>>, String> {
        if !pattern.contains(['*', '?']) {
            return Ok(vec![source(beside(pattern, from), limit)?]);
        }
        let mut left = limit;
        let mut sources = Vec::new();
        for path in matching(pattern, from)? {
            let shown = path.display().to_string();
            let source = source(path, left).map_err(|reason| format!("{shown}: {reason}"))?;
            left -= source.bytes.len();
            sources.push(source);
        }
        if sources.is_empty() {
            return Err("not found".into());
        }
        Ok(sources)
    }

    fn data(&self, name: &str, from: &str, limit: usize) -> Result<Source<'_>, String> {
        source(beside(name, from), limit)
    }
}

/// An absolute `name` stays as it is.
fn beside(name: &str, from: &str) -> PathBuf {
    Path::new(from).with_file_name(name)
}

fn source(path: PathBuf, limit: usize) -> Result<Source<'static>, String> {
    let name = path.into_os_string().into_string();
    let name = name.map_err(|_| "the file name is not valid UTF-8")?;
    let bytes = read(&name, limit)?;
    Ok(Source {
        name: name.into(),
        bytes: bytes.into(),
    })
}

/// The paths that fit a pattern in the file `from`, sorted by their bytes. As in a shell, a
/// wildcard does not match a dot at the start of a name: an editor keeps its own files under
/// such names.
fn matching(pattern: &str, from: &str) -> Result<Vec<PathBuf>, String> {
    // A `*` or `?` in the name of this directory is not a wildcard. An absolute pattern
    // replaces it.
    let mut found = vec![beside("", from)];
    let mut wild = false;
    for part in Path::new(pattern).components() {
        if part == Component::CurDir {
            continue;
        }
        let name = part.as_os_str().as_encoded_bytes();
        if !matches!(part, Component::Normal(_)) || !name.iter().any(|b| b"*?".contains(b)) {
            for path in &mut found {
                path.push(part);
            }
            if wild {
                // Not every directory that fits has this name in it.
                let mut kept = Vec::new();
                for path in found {
                    if present(&path, fs::symlink_metadata(&path))?.is_some() {
                        kept.push(path);
                    }
                }
                found = kept;
            }
            continue;
        }
        wild = true;
        let mut next = Vec::new();
        for directory in found {
            let here = if directory.as_os_str().is_empty() {
                Path::new(".")
            } else {
                &directory
            };
            let Some(entries) = present(here, fs::read_dir(here))? else {
                continue;
            };
            for entry in entries {
                let entry = entry.map_err(|error| format!("{}: {error}", here.display()))?;
                let entry = entry.file_name();
                let bytes = entry.as_encoded_bytes();
                let hidden = bytes.starts_with(b".") && !name.starts_with(b".");
                if !hidden && wildcard_match(name, bytes) {
                    next.push(directory.join(entry));
                }
            }
        }
        next.sort();
        found = next;
    }
    Ok(found)
}

/// `None` when there is no such path. Any other failure is an error: the files behind it
/// would be left out in silence.
fn present<T>(path: &Path, result: io::Result<T>) -> Result<Option<T>, String> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::present;
    use std::io::{self, ErrorKind};
    use std::path::Path;

    #[test]
    fn non_absence_io_errors_are_reported() {
        let path = Path::new("rules");
        assert_eq!(present(path, Ok(42)).unwrap(), Some(42));
        for kind in [ErrorKind::NotFound, ErrorKind::NotADirectory] {
            assert_eq!(
                present::<()>(path, Err(io::Error::from(kind))).unwrap(),
                None
            );
        }
        assert_eq!(
            present::<()>(
                path,
                Err(io::Error::new(ErrorKind::PermissionDenied, "denied"))
            )
            .unwrap_err(),
            "rules: denied"
        );
    }
}
