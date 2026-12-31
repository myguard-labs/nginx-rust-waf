// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Loads rules written in `SecLang`, the language of `ModSecurity` and the OWASP CRS.
//!
//! [`load`] reads a first file and everything it includes through a [`Loader`], and returns
//! a [`RuleSet`] made for running plus a [`Report`]. Three things can go wrong:
//!
//! - A rule needs something that the caller does not support, see [`Support`]. The rule is
//!   left out with its whole chain, and the report says so. The other rules still work.
//! - Broken syntax or a missing file is an [`Error`] with file and line.
//! - The input is larger than the [`Limits`]. That is an [`Error`] too.
//!
//! Behaviour follows libmodsecurity 3.0.19. The known differences:
//!
//! - A `SecUnicodeMapFile` whose file has no entries for the code page, or a broken one, is
//!   an error, and so is code page 0. There the map stays almost empty or unused, in
//!   silence. A file name with blanks needs quotes here.
//! - An unknown `@name` skips the rule. There it becomes a regular expression.
//! - A chain without a last rule is skipped and reported. There it is loaded.
//! - A `SecAction` with `chain` is skipped and reported. There it runs, and `chain` binds
//!   nothing.
//! - A directive that a comment swallows, because the comment ends in a backslash, is
//!   reported. There it disappears in silence.
//! - An update or removal directive that fits no rule is reported.
//! - A `ctl:ruleRemoveById` that finds only `SecAction`s, and no id of a skipped rule, is
//!   reported. There it removes nothing either, in silence.
//! - The ends of an id range compare as numbers, not as text.
//! - An id range in `SecRuleUpdateTargetById` and `ctl:ruleRemoveTargetById` changes the
//!   targets of its first id only, as there, and is reported. A range whose end is lower
//!   than its start is an error. There it is read as its start.
//! - Blanks around the variables of a quoted list are allowed. There they are an error.
//! - `ARGS:ab|!ARGS:/a/` leaves out `ab`. There an exclusion by regular expression in the
//!   rule itself does not count for a variable that the rule names in full.
//! - A `ctl` that removes a target with a key that cannot exist, such as `ARGS:`, skips its
//!   rule and is reported. There it does nothing, in silence.
//! - An unknown variable skips the rule. There it is an error.
//! - Quotes around the value of `ctl`, `status` or `allow`, as in `ctl:'...'`, are accepted.
//!   There they are an error.
//! - `redirect` without an address is an error. There it goes to the rest of the line.
//! - `ARGS:` at the end of an unquoted update is an error. There it is accepted.
//! - `"ARGS:\"`, a key that is one backslash, and a last action such as `msg:m\"` are
//!   errors: the backslash escapes the closing quote. There the first loads, and the second
//!   loads when no quote follows it in the file.
//! - A directive that ends in a backslash and has a directive on the next line is an error.
//!   In many such cases it loads there, and the next line is a directive of its own.
//! - `proxy` in `SecDefaultAction` is an error, and so is another disruptive action that
//!   the caller does not support.
//! - Of `SecDefaultAction` only the phase, the disruptive actions, `status`, `t:` and the
//!   log flags are used. The other actions in it are reported and do nothing.
//! - Some text that is an error there loads here: a quoted list of variables that goes on
//!   after a backslash, a line break in the quoted list of `SecDefaultAction`, quotes
//!   in what `SecRuleRemoveById` or a skipped directive names, a line break without a
//!   backslash between two actions, and an id list of `SecRuleRemoveById`, quoted or not,
//!   that goes on after a backslash.
//! - An id with anything else in it, such as `1\2`, `1;2` or `'1'`, and a list of ids in
//!   `SecRuleUpdateTargetById` are errors. There most of them load.

mod action;
mod build;
mod error;
mod finish;
mod lexer;
mod loader;
mod pool;
mod read;
mod rules;
mod support;
mod target;

pub(crate) use error::printable;
pub use error::{Error, Skip, Unsupported};
pub use loader::{Loader, MemoryLoader, Source, wildcard_match};
pub use pool::{Id, Pool};
pub use rules::*;
pub use support::{Action, CtlName, Name, Op, Set, Support, Transform, Var};

/// Bounds on the work for one [`load`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How deep files can include each other. The first file has depth 0.
    pub depth: usize,
    /// Number of rule files. A file counts every time it is included.
    pub files: usize,
    /// Bytes in all rule files and data files.
    pub bytes: u32,
    /// How often a directive or `ctl` can point at a rule, plus how many transformations
    /// and disruptive actions rules take from `SecDefaultAction`, all added up.
    pub references: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            depth: 16,
            files: 1000,
            bytes: 64 << 20,
            references: 4 << 20,
        }
    }
}

/// How many of each directive were read, supported or not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub files: usize,
    pub sec_rule: usize,
    pub sec_action: usize,
    pub sec_default_action: usize,
    pub sec_marker: usize,
    pub sec_component_signature: usize,
    pub sec_unicode_map_file: usize,
    pub sec_rule_engine: usize,
    pub sec_rule_remove: usize,
    pub sec_rule_update_target_by_id: usize,
    /// By tag or by message.
    pub sec_rule_update_target_other: usize,
    /// Directives that are not supported.
    pub other: usize,
}

/// What happened while loading.
#[derive(Debug, Default)]
pub struct Report {
    pub counts: Counts,
    /// Everything that was left out. Log each of them. What `SecDefaultAction` says comes
    /// first and updates and removals without a rule come last; the rest is in the order
    /// of the files. A chain counts from its end: a directive left out between its links
    /// comes before it.
    pub skips: Vec<Skip>,
}

impl Report {
    /// Number of `SecRule` and `SecAction` lines that were left out.
    #[must_use]
    pub fn skipped_rules(&self) -> usize {
        self.skips.iter().map(|skip| skip.rules as usize).sum()
    }
}

#[derive(Debug)]
pub struct Loaded {
    pub rules: RuleSet,
    pub report: Report,
}

/// Loads `first` and all files that it includes.
///
/// # Errors
///
/// For broken syntax, a missing file and input over a limit.
pub fn load(
    first: Source<'_>,
    loader: &dyn Loader,
    support: &Support,
    limits: &Limits,
) -> Result<Loaded, Error> {
    let files = read::Files::new(limits);
    let statements = read::read(first, &files, loader, limits)?;
    let mut builder = build::Builder::new(&files, loader, support, limits);
    builder.run(&statements)?;
    finish::finish(builder)
}
