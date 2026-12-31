// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The rule set: plain arrays that are only read after loading. Names, texts, patterns and
//! lists are stored once and used by number.

use std::ops::Range;

use super::pool::{Id, Pool};
use super::support::{Action, CtlName, Op, Transform, Var};
use crate::transform::UnicodeMap;

// Kinds of numbers. They have no values.
/// Bytes as written.
#[derive(Debug)]
pub enum Str {}
/// Name of a TX variable or a selector, in lower case.
#[derive(Debug)]
pub enum Key {}
/// Text with macros, split into parts.
#[derive(Debug)]
pub enum Text {}
/// Transformations in the order in which they run.
#[derive(Debug)]
pub enum Chain {}
/// Variables to inspect, or to leave out.
#[derive(Debug)]
pub enum TargetList {}
#[derive(Debug)]
pub enum EffectList {}
#[derive(Debug)]
pub enum TagList {}
/// Indexes of rules or links, rising.
#[derive(Debug)]
pub enum IndexList {}

/// A piece of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    Literal(Id<Str>),
    Macro { var: Var, key: Option<Id<Key>> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Selector {
    /// The whole collection, or a variable without keys.
    All,
    Key(Id<Key>),
    /// A regular expression on the key, without the slashes.
    Regex(Id<Str>),
}

/// One variable of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Target {
    pub selector: Selector,
    pub var: Var,
    /// `&NAME`: the number of values instead of the values.
    pub count: bool,
    /// The key of `Selector::Key` as written, for a count and for TX: these report the
    /// name from the rule. Empty for every other target.
    pub written: Id<Str>,
}

/// Rules with the same operator, argument and data share one `Operator`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Operator {
    pub op: Op,
    /// The argument as written.
    pub argument: Id<Str>,
    /// The same argument in parts, when it has macros that this operator expands.
    pub macros: Option<Id<Text>>,
    /// Indexes in `RuleSet::data`, as a list in `RuleSet::indexes`, for an operator that
    /// reads files. One per file name in the argument, in its order.
    pub data: Option<Id<IndexList>>,
}

/// What a file for `@pmFromFile` had in it. Nothing was interpreted.
#[derive(Debug)]
pub struct Data {
    pub name: Box<str>,
    pub bytes: Box<[u8]>,
}

/// Something a link does when it matches, in the order in which it runs: first the status of
/// `SecDefaultAction`, then its own actions as written, and last its disruptive action.
/// `block` was replaced by the disruptive actions of `SecDefaultAction`, all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    SetVar {
        name: TxName,
        value: Assign,
    },
    Ctl(Ctl),
    /// `status`: for this rule or a later one that refuses the request. It counts in every
    /// [`Mode`].
    Status(u16),
    /// Counts only when the mode is [`Mode::On`] at this place in the list.
    Disrupt(Disruptive),
    /// An action that only the table of the caller allows.
    Other {
        action: Action,
        value: Id<Text>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxName {
    /// The number of the name and the name as written.
    Fixed(Id<Key>, Id<Str>),
    /// Has macros; the result compares without case.
    Dynamic(Id<Text>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Assign {
    Set(Id<Text>),
    Add(Number),
    Subtract(Number),
    Unset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Number {
    Fixed(i32),
    /// Has macros. A result that is not a number counts as 0.
    Dynamic(Id<Text>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ctl {
    /// Do not run these rules, by index in `RuleSet::rules`, for the rest of the request.
    RemoveRules(Id<IndexList>),
    /// Leave out this variable in these links, by index in `RuleSet::links`. A count goes
    /// too when its variable and key are the same.
    RemoveTarget {
        links: Id<IndexList>,
        target: Target,
    },
    BodyProcessor(BodyProcessor),
    /// `ruleEngine`: for the rest of the request. After `Off` no later phase runs.
    RuleEngine(Mode),
    /// An option that only the table of the caller allows.
    Other {
        name: CtlName,
        value: Id<Str>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BodyProcessor {
    UrlEncoded,
    Multipart,
    Xml,
    Json,
}

/// One `SecRule` or `SecAction`. Has only what is needed to run it; see `Meta` for the rest.
#[derive(Debug, Clone, Copy)]
pub struct Link {
    pub targets: Id<TargetList>,
    /// What to leave out of the targets. Only what can matter for these targets. It does
    /// not change a count: `&ARGS|!ARGS:a` still counts `a`.
    pub exclusions: Id<TargetList>,
    /// Index in `RuleSet::operators`. `None` for a `SecAction`, which always matches.
    pub operator: Option<u32>,
    pub transforms: Id<Chain>,
    pub effects: Id<EffectList>,
    /// `skipAfter`: go on with this rule. It can be the end of the phase.
    pub skip_to: Option<u32>,
    /// `!@op`
    pub negated: bool,
    pub capture: bool,
    pub multi_match: bool,
}

/// `SecRuleEngine`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Mode {
    On,
    /// The rules run and report, and none refuses a request. Also without `SecRuleEngine`.
    #[default]
    DetectionOnly,
    Off,
}

impl Mode {
    /// In any case, as in the rules.
    pub(crate) fn from_name(name: &[u8]) -> Option<Self> {
        [
            ("On", Self::On),
            ("DetectionOnly", Self::DetectionOnly),
            ("Off", Self::Off),
        ]
        .iter()
        .find(|(known, _)| name.eq_ignore_ascii_case(known.as_bytes()))
        .map(|&(_, mode)| mode)
    }
}

/// What a rule wants to do with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Disruptive {
    /// Goes on, and forgets the status and the redirect that were set before.
    Pass,
    Deny,
    Drop,
    Allow(Allow),
    /// The address. A macro can put any byte of the request in it, CR and LF too.
    Redirect(Id<Text>),
}

/// What `allow` leaves out. The logging phase always runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Allow {
    /// `allow`: the rest of this phase, and every later one.
    All,
    /// `allow:request`: the rest of phases 1 and 2.
    Request,
    /// `allow:phase`: the rest of this phase.
    Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Severity {
    Emergency,
    Alert,
    Critical,
    Error,
    Warning,
    Notice,
    Info,
    Debug,
}

/// What is needed for a log line. One for every link.
#[derive(Debug, Clone, Copy)]
pub struct Meta {
    /// 0 for a link without an id.
    pub id: u64,
    pub msg: Option<Id<Text>>,
    pub logdata: Option<Id<Text>>,
    pub ver: Option<Id<Str>>,
    pub rev: Option<Id<Str>>,
    /// Texts, because a tag can have macros.
    pub tags: Id<TagList>,
    /// Index in `RuleSet::files`.
    pub file: u32,
    pub line: u32,
    pub severity: Option<Severity>,
    /// `block` was used. A `SecAction` with it reports without a `msg` and with `nolog` too.
    pub block: bool,
    pub log: bool,
    pub audit_log: bool,
}

#[derive(Debug)]
pub struct RuleSet {
    /// The last `SecRuleEngine`.
    pub mode: Mode,
    /// First link of every rule, in the order in which they run, and the number of links at
    /// the end.
    pub(crate) starts: Box<[u32]>,
    /// The end of every phase in the rules.
    pub(crate) phase_ends: [u32; 5],
    pub links: Box<[Link]>,
    pub meta: Box<[Meta]>,
    pub operators: Box<[Operator]>,
    pub data: Box<[Data]>,
    pub files: Box<[Box<str>]>,
    pub strings: Pool<Str, u8>,
    /// Numbers 0 to 9 are the names "0" to "9", for captures.
    pub keys: Pool<Key, u8>,
    pub texts: Pool<Text, Part>,
    pub transforms: Pool<Chain, Transform>,
    pub targets: Pool<TargetList, Target>,
    pub effects: Pool<EffectList, Effect>,
    pub tags: Pool<TagList, Id<Text>>,
    pub indexes: Pool<IndexList, u32>,
    /// `SecComponentSignature`
    pub signatures: Box<[Id<Str>]>,
    /// `SecUnicodeMapFile`, for all rules.
    pub unicode_map: Option<Box<UnicodeMap>>,
}

impl RuleSet {
    /// Number of rules; a chain is one rule.
    #[must_use]
    pub fn len(&self) -> usize {
        self.starts.len() - 1
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// For a caller that cannot refuse a request: every `On` becomes `DetectionOnly`, the one
    /// of `SecRuleEngine` and those of `ctl:ruleEngine`. Without it a rule that refuses would
    /// end the inspection. True when there was one.
    pub fn detection_only(&mut self) -> bool {
        let mut on = self.mode == Mode::On;
        if on {
            self.mode = Mode::DetectionOnly;
        }
        for effect in self.effects.items_mut() {
            if *effect == Effect::Ctl(Ctl::RuleEngine(Mode::On)) {
                *effect = Effect::Ctl(Ctl::RuleEngine(Mode::DetectionOnly));
                on = true;
            }
        }
        on
    }

    /// The rules of a phase, 1 to 5. Other phases have none.
    #[must_use]
    pub fn phase(&self, phase: usize) -> Range<usize> {
        let end = |phase: usize| self.phase_ends.get(phase).copied().unwrap_or(0) as usize;
        match phase {
            1 => 0..end(0),
            2..=5 => end(phase - 2)..end(phase - 1),
            _ => 0..0,
        }
    }

    /// The links of a rule, as indexes in `links` and `meta`. The rule matches when all of
    /// them match.
    ///
    /// # Panics
    ///
    /// When there is no such rule.
    #[must_use]
    pub fn rule(&self, rule: usize) -> Range<usize> {
        self.starts[rule] as usize..self.starts[rule + 1] as usize
    }

    /// Heap memory in bytes, without what the allocator adds.
    #[must_use]
    pub fn heap_size(&self) -> usize {
        let data: usize = self.data.iter().map(|d| d.name.len() + d.bytes.len()).sum();
        let files: usize = self.files.iter().map(|f| f.len()).sum();
        size_of_val(&*self.starts)
            + size_of_val(&*self.links)
            + size_of_val(&*self.meta)
            + size_of_val(&*self.operators)
            + size_of_val(&*self.data)
            + size_of_val(&*self.files)
            + size_of_val(&*self.signatures)
            + data
            + self
                .unicode_map
                .as_ref()
                .map_or(0, |_| UnicodeMap::HEAP_SIZE)
            + files
            + self.strings.heap_size()
            + self.keys.heap_size()
            + self.texts.heap_size()
            + self.transforms.heap_size()
            + self.targets.heap_size()
            + self.effects.heap_size()
            + self.tags.heap_size()
            + self.indexes.heap_size()
    }
}
