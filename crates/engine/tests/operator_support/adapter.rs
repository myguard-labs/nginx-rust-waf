// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The interface the operator tests use. This is the only file that knows the
//! engine's operators.
//!
//! To connect one: give it an arm in `compile`, remove its name from `PENDING` and
//! remove the reason from its lines in `operator_vectors.rs` and `operator_limits.rs`.

use waf_engine::operators::{self, CompileError, Facts};

/// TX.0, TX.1, ... in that order; `None` is a number that was not set.
pub type Captures = Vec<Option<Vec<u8>>>;

/// How to compile. The result of a call must not depend on it.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Off: run the full match on every value, without a literal search first.
    pub prefilter: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { prefilter: true }
    }
}

#[derive(Debug)]
pub enum Error {
    /// The engine has no such operator yet.
    NotImplemented,
    /// The operator refuses the argument or the data.
    Refused(String),
}

/// A compiled operator. Negation and macro expansion are the engine's, not its.
pub trait Operator {
    /// Matches one value. It clears `captures` and then holds what a rule with
    /// "capture" gets; after no match it stays empty.
    fn call(&self, value: &[u8], captures: &mut Captures) -> bool;

    /// Only the start of the value was inspected.
    fn incomplete(&self, _value: &[u8]) -> bool {
        false
    }

    /// A literal search runs before the full match.
    fn prefiltered(&self) -> bool {
        false
    }

    /// Places where the pattern given to the regex library is not the argument's text.
    fn rewrites(&self) -> usize {
        0
    }
}

/// `data` holds the files the argument may name, as (name, content).
pub type Compile =
    dyn Fn(&str, &[u8], &[(&str, &[u8])], Options) -> Result<Box<dyn Operator>, Error>;

/// The operators without code. Their tests are ignored.
pub const PENDING: &[&str] = &[];

impl Operator for operators::Operator {
    fn call(&self, value: &[u8], captures: &mut Captures) -> bool {
        captures.clear();
        if !self.may_match(&Facts::of(value)) {
            return false;
        }
        let mut own = operators::Captures::new();
        let outcome = operators::Operator::call(self, value, Some(&mut own));
        assert_eq!(operators::Operator::call(self, value, None), outcome);
        captures.extend((0..own.len()).map(|n| own.get(value, n).map(<[u8]>::to_vec)));
        outcome.matched
    }

    fn incomplete(&self, value: &[u8]) -> bool {
        operators::Operator::call(self, value, None).incomplete
    }

    fn prefiltered(&self) -> bool {
        self.has_needs()
    }

    fn rewrites(&self) -> usize {
        self.rewrites()
    }
}

pub fn compile(
    name: &str,
    argument: &[u8],
    data: &[(&str, &[u8])],
    options: Options,
) -> Result<Box<dyn Operator>, Error> {
    let options = operators::Options {
        prefilter: options.prefilter,
        ..operators::Options::default()
    };
    match operators::Operator::compile(name, argument, data, options) {
        Ok(operator) => Ok(Box::new(operator)),
        Err(CompileError::Unknown) => Err(Error::NotImplemented),
        Err(CompileError::Refused(reason)) => Err(Error::Refused(reason)),
    }
}
