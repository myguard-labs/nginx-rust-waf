// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Runs the rules on one request, with the order of libmodsecurity 3.0.19, and says
//! whether they refuse it: see [`Decision`]. The caller has to act on that.
//!
//! What a value does when it matches comes before the next value: captures, then
//! `MATCHED_VAR` and the like, then every `setvar`. That also holds for a link of a chain
//! that fails later on. When the whole chain has matched, `ctl`, `skipAfter` and the
//! message follow, the last link first, so that those of the first link win.
//!
//! The work on one request has limits. What is left out because of one is never silent:
//! see [`Flag`].

mod cache;
mod check;
mod eval;
mod report;
mod variables;

use std::sync::Arc;

pub use check::{Check, Checks, Finding, Findings, View};
pub use report::{Decision, Event, Flag, Message};

use crate::body::{self, Processor};
use crate::program::Program;
use crate::request::{self, Head, Names, Request};
use crate::seclang::BodyProcessor;
use crate::tx;

use cache::Cache;
use check::Found;
use eval::{Run, State};
use report::Flags;
use variables::{Body, NoVariables};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub request: request::Limits,
    /// `arguments` is not used: the body gets what the query left of the limit in
    /// `request`.
    pub body: body::Limits,
    /// Bytes of the TX variables, see [`tx::Tx::new`].
    pub tx: usize,
    /// How many values can match in one link of a rule. It does not look at the rest. With
    /// multiMatch every result of a value that matches counts.
    pub matches: usize,
    /// How many events are kept, those of flags included. The first event of each [`Flag`]
    /// is always kept, also when there is no room. The findings of checks are counted
    /// apart, up to the same number.
    pub events: usize,
    /// Bytes of the names and values that `MATCHED_VARS` keeps for one rule.
    pub matched: usize,
    /// Bytes that operators, transformations, `setvar` and copies of values can take in
    /// one request. A value or text of up to 64 bytes is not counted, and still works when
    /// nothing is left: so the rules that add up scores do too. A macro such as
    /// `%{ARGS.a}` takes 8 for each value that is looked at to find it.
    pub work: usize,
    /// Bytes of a message, and of its data.
    pub text: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            request: request::Limits::default(),
            body: body::Limits::default(),
            tx: tx::DEFAULT_LIMIT,
            matches: 1000,
            events: 100,
            matched: 4 << 20,
            work: 512 << 20,
            text: 2048,
        }
    }
}

/// What all requests with the same rules share.
#[derive(Debug)]
pub struct Engine {
    program: Program,
    names: Names,
    limits: Limits,
    checks: Checks,
}

impl Engine {
    #[must_use]
    pub fn new(program: Program, limits: Limits) -> Self {
        let names = Names::new(program.rules());
        Self {
            program,
            names,
            limits,
            checks: Checks::default(),
        }
    }

    /// The same engine with these checks.
    #[must_use]
    pub fn with_checks(mut self, checks: Checks) -> Self {
        self.checks = checks;
        self
    }

    #[must_use]
    pub fn program(&self) -> &Program {
        &self.program
    }
}

/// The body type, as rules and headers choose it.
#[derive(Clone, Copy, Debug)]
struct Choice {
    /// JSON or XML from a rule. As in 3.0.19 it goes before `kind`, also when a later rule
    /// chooses a form.
    forced: Option<BodyProcessor>,
    kind: Option<Processor>,
    /// `REQBODY_PROCESSOR`: what was chosen last.
    name: &'static str,
}

impl Choice {
    fn new(kind: Option<Processor>) -> Self {
        Self {
            forced: None,
            kind,
            name: kind.map_or("", Processor::name),
        }
    }

    fn set(&mut self, processor: BodyProcessor) {
        let (forced, kind, name) = match processor {
            BodyProcessor::UrlEncoded => (None, Some(Processor::Form), "URLENCODED"),
            BodyProcessor::Multipart => (None, Some(Processor::Multipart), "MULTIPART"),
            BodyProcessor::Json => (Some(processor), None, "JSON"),
            BodyProcessor::Xml => (Some(processor), None, "XML"),
        };
        self.forced = forced.or(self.forced);
        self.kind = kind.or(self.kind);
        self.name = name;
    }
}

/// One request on its way through the rules.
#[derive(Debug)]
pub struct Transaction {
    engine: Arc<Engine>,
    request: Request,
    state: State,
    found: Found,
    /// See [`Transaction::body_cut`].
    cut: bool,
}

impl Transaction {
    /// Reads the request head. `headers` are in the order in which they came. No rule
    /// runs yet.
    pub fn new<'a>(
        engine: Arc<Engine>,
        head: &Head<'_>,
        headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    ) -> Self {
        let request = Request::new(head, headers, &engine.names, &engine.limits.request);
        let mut state = State::new(
            &engine.limits,
            Choice::new(request.processor()),
            engine.program.rules().mode,
        );
        state.read_flags(&request, Flags::default());
        Self {
            engine,
            request,
            state,
            found: Found::default(),
            cut: false,
        }
    }

    /// Runs the rules of phase 1. Call it once, before [`Transaction::request_body`]. Gives
    /// the decision when a rule refuses the request.
    pub fn request_headers(&mut self) -> Option<&Decision> {
        if self.state.is_done() {
            return None;
        }
        let mut body = Body::default();
        body.query_urlencoded = self.request.has(request::Flag::UrlEncoded);
        self.run(1, &body)
    }

    /// Tells the rules that [`Transaction::request_body`] gets only the start of the body.
    /// Call it before that.
    pub fn body_cut(&mut self) {
        self.cut = true;
        let mut flags = Flags::default();
        flags.insert(Flag::InboundData);
        self.state.read_flags(&self.request, flags);
    }

    /// Parses the whole body, empty when there is none, and runs the rules of phase 2.
    /// Call it once. Gives the decision when a rule of this phase refuses the request.
    ///
    /// After a decision in phase 1, `allow`, `allow:request` or `ctl:ruleEngine=Off` the
    /// body is not read: no rule and no check runs, and nothing is reported about it.
    pub fn request_body(&mut self, bytes: &[u8]) -> Option<&Decision> {
        if self.state.is_done() {
            return None;
        }
        let mut body = Body::parse(
            bytes,
            self.state.choice,
            &mut self.request,
            &self.engine.names,
            &self.engine.limits.body,
        );
        body.cut = self.cut;
        body.query_urlencoded = self.request.has(request::Flag::UrlEncoded);
        self.state.read_flags(&self.request, body.flags);
        self.run(2, &body)
    }

    fn run(&mut self, phase: usize, body: &Body<'_>) -> Option<&Decision> {
        let Engine {
            program,
            limits,
            checks,
            ..
        } = &*self.engine;
        Run::new(program, limits, &self.request, body, &mut self.state)
            .phase(phase, &mut Cache::default());
        if !self.state.skips_checks() {
            check::run(
                checks,
                phase,
                self.request.view(body.bytes),
                body,
                self.state.choice,
                &mut self.found,
                limits,
            );
        }
        self.state.decision.as_ref()
    }

    /// What was reported so far, in order.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        self.state.report.events()
    }

    /// What the checks told so far, in order.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.found.list
    }

    /// Whether this was seen in the request so far, by the rules or by a check.
    #[must_use]
    pub fn has(&self, flag: Flag) -> bool {
        self.state.report.has(flag) || self.found.flags.has(flag)
    }

    /// The TX variable `name`, in any case, if it is set.
    #[must_use]
    pub fn tx(&self, name: &[u8]) -> Option<&[u8]> {
        self.state.tx.get(name, &NoVariables)
    }
}
