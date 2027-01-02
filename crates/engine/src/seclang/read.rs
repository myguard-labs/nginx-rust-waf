// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Reads the rule files, follows `Include` and lists the directives in order.

use std::cell::{Cell, OnceCell};

use super::Limits;
use super::error::{Error, Syntax};
use super::lexer::{Directive, Item, Lexer};
use super::loader::{Loader, Source};
use super::pool::index32;
use super::target::count_lines;

/// The place of a directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub file: u32,
    pub line: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Statement<'f> {
    pub place: Place,
    pub directive: Directive<'f>,
}

/// The files that were read. They stay until the rule set is done, so that everything in
/// between can point into them.
pub(crate) struct Files<'l> {
    /// Enough for the highest number of files, so that a file never moves.
    slots: Box<[OnceCell<Source<'l>>]>,
    used: Cell<usize>,
    bytes_left: Cell<usize>,
}

impl<'l> Files<'l> {
    pub fn new(limits: &Limits) -> Self {
        Self {
            slots: (0..limits.files).map(|_| OnceCell::new()).collect(),
            used: Cell::new(0),
            bytes_left: Cell::new(limits.bytes as usize),
        }
    }

    /// Stores a file; `Err` has the reason.
    fn add(&self, source: Source<'l>) -> Result<u32, String> {
        self.charge(source.bytes.len())?;
        let index = self.used.get();
        let Some(slot) = self.slots.get(index) else {
            return Err(format!("more than {} files", self.slots.len()));
        };
        self.used.set(index + 1);
        slot.get_or_init(|| source);
        Ok(index32(index))
    }

    pub fn bytes_left(&self) -> usize {
        self.bytes_left.get()
    }

    /// Counts bytes that were read.
    pub fn charge(&self, bytes: usize) -> Result<(), String> {
        let left = self.bytes_left.get().checked_sub(bytes);
        self.bytes_left
            .set(left.ok_or("the files are larger than the limit in total")?);
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Source<'l>> {
        self.slots.iter().map_while(OnceCell::get)
    }

    pub fn name(&self, file: u32) -> &str {
        self.slots
            .get(file as usize)
            .and_then(OnceCell::get)
            .map_or("", |source| &source.name)
    }

    fn bytes(&self, file: u32) -> &[u8] {
        self.slots
            .get(file as usize)
            .and_then(OnceCell::get)
            .map_or(&[], |source| &source.bytes)
    }

    pub fn error(&self, place: Place, message: impl Into<String>) -> Error {
        Error::new(self.name(place.file), place.line, message)
    }

    /// The place of a mistake in a slice of this file.
    pub fn syntax(&self, file: u32, problem: Syntax<'_>) -> Error {
        let bytes = self.bytes(file);
        let at = (problem.rest.as_ptr() as usize).saturating_sub(bytes.as_ptr() as usize);
        let line = count_lines(&bytes[..at.min(bytes.len())]) + 1;
        Error::new(self.name(file), line, problem.message)
    }
}

/// A file that is not read to the end yet.
struct Open<'f> {
    file: u32,
    depth: usize,
    /// `line` is the line on which `counted` starts.
    line: u32,
    counted: &'f [u8],
    lexer: Lexer<'f>,
}

pub(crate) fn read<'f, 'l: 'f>(
    first: Source<'l>,
    files: &'f Files<'l>,
    loader: &'l dyn Loader,
    limits: &Limits,
) -> Result<Vec<Statement<'f>>, Error> {
    let open = |file: u32, depth: usize| Open {
        file,
        depth,
        line: 1,
        counted: files.bytes(file),
        lexer: Lexer {
            rest: files.bytes(file),
        },
    };
    let name = first.name.clone().into_owned();
    let first = files.add(first).map_err(|e| Error::new(&name, 0, e))?;

    let mut statements = Vec::new();
    let mut stack = vec![open(first, 0)];
    while let Some(top) = stack.last_mut() {
        let next = top.lexer.next();
        let next = next.map_err(|problem| files.syntax(top.file, problem))?;
        let Some((start, item)) = next else {
            stack.pop();
            continue;
        };
        let passed = top.counted.len() - start.len();
        top.line += count_lines(&top.counted[..passed]);
        top.counted = start;
        let place = Place {
            file: top.file,
            line: top.line,
        };

        let path = match item {
            Item::Include(path) => path,
            Item::Directive(directive) => {
                statements.push(Statement { place, directive });
                continue;
            }
        };
        let path = std::str::from_utf8(path)
            .map_err(|_| files.error(place, "the file name is not valid UTF-8"))?;
        let depth = top.depth + 1;
        if depth > limits.depth {
            return Err(files.error(place, format!("more than {} nested files", limits.depth)));
        }
        let found = loader
            .include(path, files.name(place.file), files.bytes_left())
            .map_err(|reason| files.error(place, format!("cannot include {path}: {reason}")))?;
        // The contract of `Loader`: otherwise the include would vanish in silence.
        if found.is_empty() {
            return Err(files.error(place, format!("cannot include {path}: not found")));
        }
        let from = stack.len();
        for source in found {
            let file = files
                .add(source)
                .map_err(|reason| files.error(place, format!("cannot include {path}: {reason}")))?;
            stack.push(open(file, depth));
        }
        // The first file must be on top.
        stack[from..].reverse();
    }
    Ok(statements)
}
