// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Extra checks: code of the caller that looks at the values of a request after the
//! rules of a phase. A check reports findings. It cannot change TX or what a rule does,
//! and `ctl` removes nothing from what it sees. After `ctl:ruleEngine=Off` no check runs,
//! also not the one of the phase that set it.

use std::fmt;

use super::report::{Flag, Flags};
use super::variables::Body;
use super::{Choice, Limits};
use crate::request;
use crate::seclang::Var;

/// A check of one phase. One instance serves all requests, also at the same time.
///
/// The work it does is its own: no limit of the engine stops it, so it has to have one.
pub trait Check: Send + Sync {
    fn run(&self, view: &View<'_>, found: &mut Findings<'_>);
}

/// The checks of an engine, for each phase in the order in which they run.
#[derive(Default)]
pub struct Checks {
    /// Phase 1. There is no body yet.
    pub headers: Vec<Box<dyn Check>>,
    /// Phase 2.
    pub body: Vec<Box<dyn Check>>,
}

impl fmt::Debug for Checks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checks")
            .field("headers", &self.headers.len())
            .field("body", &self.body.len())
            .finish()
    }
}

/// What a check told about a request. Rule matches are not here, but in the events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// 1 or 2.
    pub phase: usize,
    /// The place of the check in the list of its phase.
    pub check: usize,
    /// Any bytes, cut at [`Limits::text`].
    pub text: Box<[u8]>,
}

/// The values of the request, as rules see them.
#[derive(Clone, Copy)]
pub struct View<'a> {
    request: request::View<'a>,
    body: &'a Body<'a>,
    choice: Choice,
}

impl<'a> View<'a> {
    /// Calls `take` with the name and the value of everything in a variable. The name is
    /// empty for one that is not a collection. `TX` and the `MATCHED_*` variables give
    /// nothing.
    pub fn each(&self, var: Var, mut take: impl FnMut(&'a [u8], &'a [u8])) {
        if let Some(values) = self.body.request_values(self.request, var) {
            for value in values {
                take(value.name, value.value);
            }
        } else {
            self.body.each(var, self.choice, |name, value| {
                take(name, value);
                true
            });
        }
    }
}

/// What the checks told about a request, and which limits left some of it out.
#[derive(Debug, Default)]
pub(super) struct Found {
    pub list: Vec<Finding>,
    pub flags: Flags,
}

/// Where a check reports.
pub struct Findings<'a> {
    found: &'a mut Found,
    limits: &'a Limits,
    phase: usize,
    check: usize,
}

impl Findings<'_> {
    /// Keeps a finding. A request keeps [`Limits::events`] of them, apart from the
    /// events; one more sets [`Flag::EventsLimit`], and a longer text than
    /// [`Limits::text`] sets [`Flag::TextLimit`]. Only `Transaction::has` tells these:
    /// rules do not see them, and there is no event.
    pub fn report(&mut self, text: &[u8]) {
        if self.found.list.len() >= self.limits.events {
            self.found.flags.insert(Flag::EventsLimit);
            return;
        }
        let kept = text.get(..self.limits.text);
        if kept.is_some_and(|kept| kept.len() < text.len()) {
            self.found.flags.insert(Flag::TextLimit);
        }
        self.found.list.push(Finding {
            phase: self.phase,
            check: self.check,
            text: kept.unwrap_or(text).into(),
        });
    }
}

/// Runs the checks of a phase.
pub(super) fn run(
    checks: &Checks,
    phase: usize,
    request: request::View<'_>,
    body: &Body<'_>,
    choice: Choice,
    found: &mut Found,
    limits: &Limits,
) {
    let of_phase = if phase == 1 {
        &checks.headers
    } else {
        &checks.body
    };
    for (index, check) in of_phase.iter().enumerate() {
        let view = View {
            request,
            body,
            choice,
        };
        let mut findings = Findings {
            found: &mut *found,
            limits,
            phase,
            check: index,
        };
        check.run(&view, &mut findings);
    }
}
