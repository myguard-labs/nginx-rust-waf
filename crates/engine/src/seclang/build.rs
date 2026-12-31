// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Turns directives into rules, one by one. What needs to know all rules, such as removals
//! and `skipAfter`, waits for `finish`.

use ahash::{AHashMap as HashMap, AHashSet as HashSet};
use std::ops::Range;

use memchr::memchr;

use super::action::{Actions, RawAction};
use super::error::{Error, Skip, Syntax, Unsupported, show, syntax};
use super::lexer::{Directive, skip_blanks};
use super::loader::Loader;
use super::pool::{Id, Interner, index32};
use super::read::{Files, Place, Statement};
use super::rules::{
    Allow, Assign, BodyProcessor, Chain, Ctl, Data, Disruptive, Effect, IndexList, Key, Meta, Mode,
    Number, Operator, Part, Selector, Severity, Str, TagList, Target, Text, TxName,
};
use super::support::{Action, CtlName, Name, Op, Support, Transform, Var};
use super::target::{
    Piece, Pieces, RawSelector, RawTarget, Sign, Targets, ctl_target, literal_text,
};
use super::{Counts, Limits, Report};
use crate::transform::UnicodeMap;

/// The first thing in a rule that is not supported. The rule is still read to the end,
/// because broken syntax must be found.
#[derive(Debug)]
pub(crate) struct Problem {
    reason: Unsupported,
    item: String,
}

fn problem<T>(reason: Unsupported, item: &[u8]) -> Result<T, Problem> {
    Err(Problem {
        reason,
        item: show(item),
    })
}

/// Counts work that can grow faster than the files.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Budget(pub u32);

impl Budget {
    pub fn spend(&mut self, references: usize) -> Result<(), &'static str> {
        const TOO_MANY: &str = "too many references to rules and inherited actions in total";
        let left = self.0.checked_sub(index32(references));
        self.0 = left.ok_or(TOO_MANY)?;
        Ok(())
    }
}

/// Broken syntax, or only something unsupported.
type Checked<'f, T> = Result<Result<T, Problem>, Syntax<'f>>;

/// Which rules a directive or `ctl` is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which<'f> {
    Ids(u64, u64),
    Tag(&'f [u8]),
    Msg(&'f [u8]),
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum DraftEffect<'f> {
    Ready(Effect),
    RemoveRules(Which<'f>),
    RemoveTarget(Which<'f>, Target),
}

/// A link whose lists still point into the temporary arrays of the builder.
#[derive(Debug, Clone)]
pub(crate) struct Draft<'f> {
    pub targets: Range<usize>,
    pub exclusions: Range<usize>,
    pub effects: Range<usize>,
    pub operator: Option<DraftOperator<'f>>,
    pub operator_index: Option<u32>,
    pub transforms: Id<Chain>,
    pub skip_after: Option<&'f [u8]>,
    pub negated: bool,
    pub capture: bool,
    pub multi_match: bool,
    pub meta: Meta,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DraftOperator<'f> {
    op: Op,
    argument: &'f [u8],
    macros: Option<Id<Text>>,
    /// The argument as it is read, when the operator expands macros and it has none.
    literal: Option<Id<Str>>,
}

/// A rule: links that follow each other in `Builder::links`.
#[derive(Debug, Clone)]
pub(crate) struct DraftRule {
    pub links: Range<usize>,
    pub phase: u8,
}

/// Rules and markers in the order of the files.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Entry<'f> {
    /// Index in `Builder::rules`; `None` when it was skipped.
    Rule(Option<usize>),
    Marker(&'f [u8]),
}

/// A removal or an update of the variables of rules.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Change<'f> {
    Remove(Which<'f>),
    AddTarget(Which<'f>, Target),
    Exclude(Which<'f>, Target),
}

/// `SecDefaultAction` for one phase.
#[derive(Debug, Default)]
struct Defaults {
    set: bool,
    /// All disruptive actions, in the order as written. `block` does every one of them.
    disruptive: Vec<Disruptive>,
    status: Option<u16>,
    log: Option<bool>,
    audit_log: Option<bool>,
    transforms: Vec<Transform>,
    /// A transformation that is not supported. It spoils every rule that inherits it.
    unsupported: Option<String>,
}

/// A chain that waits for its next rule.
struct OpenChain<'f> {
    place: Place,
    id: Option<u64>,
    phase: u8,
    entry: usize,
    links: Vec<Draft<'f>>,
    count: u32,
    problem: Option<(Place, Problem)>,
    mark: Mark,
}

/// Lengths of the pools, to forget what a skipped chain added.
#[derive(Debug, Clone, Copy)]
struct Mark {
    strings: usize,
    keys: usize,
    texts: usize,
    transforms: usize,
    tags: usize,
    targets: usize,
    exclusions: usize,
    effects: usize,
}

/// What the actions of one link say.
struct Settings<'f> {
    id: Option<u64>,
    phase: Option<u8>,
    chain: bool,
    /// The disruptive actions without `block`. Of a rule only the last one counts.
    disruptive: Vec<Effect>,
    /// The length of `Builder::effects` at every `block`: its place among the effects.
    blocks: Vec<usize>,
    log: Option<bool>,
    audit_log: Option<bool>,
    severity: Option<Severity>,
    msg: Option<Id<Text>>,
    logdata: Option<Id<Text>>,
    ver: Option<Id<Str>>,
    rev: Option<Id<Str>>,
    capture: bool,
    multi_match: bool,
    /// `t:none` was used, so the transformations of `SecDefaultAction` do not count.
    own_transforms: bool,
    transforms: Vec<Transform>,
    tags: Vec<Id<Text>>,
    skip_after: Option<&'f [u8]>,
}

pub(crate) struct Builder<'f, 'l> {
    pub files: &'f Files<'l>,
    loader: &'l dyn Loader,
    support: &'f Support,

    pub strings: Interner<Str, u8>,
    pub keys: Interner<Key, u8>,
    pub texts: Interner<Text, Part>,
    pub transforms: Interner<Chain, Transform>,
    pub tags: Interner<TagList, Id<Text>>,
    pub operators: Vec<Operator>,
    operator_index: HashMap<Operator, u32>,
    pub data: Vec<Data>,
    data_index: HashMap<String, u32>,
    /// The entries of the last `SecUnicodeMapFile`.
    pub unicode: Option<Vec<(u16, u8)>>,
    /// The last `SecRuleEngine`.
    pub mode: Mode,
    /// Lists of numbers: the data files of an operator here, rules and links later.
    pub(crate) indexes: Interner<IndexList, u32>,

    pub targets: Vec<Target>,
    pub exclusions: Vec<Target>,
    pub effects: Vec<DraftEffect<'f>>,
    pub links: Vec<Draft<'f>>,
    pub rules: Vec<DraftRule>,
    pub entries: Vec<Entry<'f>>,
    pub changes: Vec<(Place, Change<'f>)>,
    pub signatures: Vec<Id<Str>>,

    defaults: [Defaults; 5],
    open: Option<OpenChain<'f>>,
    ids: HashSet<u64>,
    /// Ids of skipped rules, so that an update for one of them is no surprise.
    pub skipped_ids: Vec<u64>,
    pub report: Report,
    pub budget: Budget,
    parts: Vec<Part>,
    lower: Vec<u8>,
}

impl<'f, 'l: 'f> Builder<'f, 'l> {
    pub fn new(
        files: &'f Files<'l>,
        loader: &'l dyn Loader,
        support: &'f Support,
        limits: &Limits,
    ) -> Self {
        let mut keys = Interner::new();
        for digit in b'0'..=b'9' {
            keys.intern(&[digit]);
        }
        Self {
            files,
            loader,
            support,
            strings: Interner::new(),
            keys,
            texts: Interner::new(),
            transforms: Interner::new(),
            tags: Interner::new(),
            operators: Vec::new(),
            operator_index: HashMap::new(),
            data: Vec::new(),
            data_index: HashMap::new(),
            unicode: None,
            mode: Mode::default(),
            indexes: Interner::new(),
            targets: Vec::new(),
            exclusions: Vec::new(),
            effects: Vec::new(),
            links: Vec::new(),
            rules: Vec::new(),
            entries: Vec::new(),
            changes: Vec::new(),
            signatures: Vec::new(),
            defaults: Default::default(),
            open: None,
            ids: HashSet::new(),
            skipped_ids: Vec::new(),
            report: Report::default(),
            budget: Budget(limits.references),
            parts: Vec::new(),
            lower: Vec::new(),
        }
    }

    pub fn run(&mut self, statements: &[Statement<'f>]) -> Result<(), Error> {
        let files = self.files;
        // These count for all rules, also for the rules above them.
        for Statement { place, directive } in statements {
            if let Directive::DefaultAction(actions) = directive {
                self.default_action(*place, actions)
                    .map_err(|problem| files.syntax(place.file, problem))?;
            }
        }
        for statement in statements {
            self.statement(statement)?;
        }
        if let Some(open) = self.open.take() {
            let last = Problem {
                reason: Unsupported::OpenChain,
                item: String::new(),
            };
            self.skip_chain(open, last);
        }
        self.report.counts.files = files.iter().count();
        Ok(())
    }

    fn statement(&mut self, statement: &Statement<'f>) -> Result<(), Error> {
        let files = self.files;
        let place = statement.place;
        let broken = |problem: Syntax<'_>| files.syntax(place.file, problem);
        let Counts {
            sec_rule,
            sec_action,
            sec_default_action,
            sec_marker,
            sec_component_signature,
            sec_unicode_map_file,
            sec_rule_engine,
            sec_rule_remove,
            sec_rule_update_target_by_id,
            sec_rule_update_target_other,
            other,
            ..
        } = &mut self.report.counts;
        match statement.directive {
            Directive::Rule {
                targets,
                operator,
                actions,
            } => {
                *sec_rule += 1;
                self.rule(place, targets, operator, actions)?;
            }
            Directive::Action(actions) => {
                *sec_action += 1;
                self.action_rule(place, actions)?;
            }
            Directive::DefaultAction(_) => *sec_default_action += 1,
            Directive::Marker(label) => {
                *sec_marker += 1;
                self.entries.push(Entry::Marker(label));
            }
            Directive::ComponentSignature(text) => {
                *sec_component_signature += 1;
                self.keep_marks();
                let text = self.strings.intern(text);
                self.signatures.push(text);
                self.keep_marks();
            }
            Directive::UnicodeMapFile(file, page) => {
                *sec_unicode_map_file += 1;
                self.unicode_map(place, file, page)?;
            }
            Directive::RuleEngine(mode) => {
                *sec_rule_engine += 1;
                self.mode = mode;
            }
            Directive::RemoveById(list) => {
                *sec_rule_remove += 1;
                for which in id_list(list).map_err(broken)? {
                    self.changes.push((place, Change::Remove(which)));
                }
            }
            Directive::RemoveByTag(tag) => {
                *sec_rule_remove += 1;
                let change = Change::Remove(Which::Tag(tag));
                self.changes.push((place, change));
            }
            Directive::RemoveByMsg(msg) => {
                *sec_rule_remove += 1;
                let change = Change::Remove(Which::Msg(msg));
                self.changes.push((place, change));
            }
            Directive::UpdateTargetById(ids, targets) => {
                *sec_rule_update_target_by_id += 1;
                let which = id_range(ids).map_err(broken)?;
                self.update(place, which, targets).map_err(broken)?;
            }
            Directive::UpdateTargetByTag(tag, targets) => {
                *sec_rule_update_target_other += 1;
                self.update(place, Which::Tag(tag), targets)
                    .map_err(broken)?;
            }
            Directive::UpdateTargetByMsg(msg, targets) => {
                *sec_rule_update_target_other += 1;
                self.update(place, Which::Msg(msg), targets)
                    .map_err(broken)?;
            }
            Directive::Other(name) => {
                *other += 1;
                self.skip(place, None, 0, Unsupported::Directive, show(name));
            }
            Directive::InComment(name) => {
                self.skip(place, None, 0, Unsupported::InComment, show(name));
            }
            // `read` replaced it by what is in the file.
            Directive::Include(_) => {}
        }
        Ok(())
    }

    pub fn skip(
        &mut self,
        place: Place,
        id: Option<u64>,
        rules: u32,
        reason: Unsupported,
        item: String,
    ) {
        self.report.skips.push(Skip {
            file: self.files.name(place.file).to_owned(),
            line: place.line,
            id,
            rules,
            reason,
            item,
        });
    }

    // Rules and chains

    fn rule(
        &mut self,
        place: Place,
        targets: &'f [u8],
        operator: &'f [u8],
        actions: Option<&'f [u8]>,
    ) -> Result<(), Error> {
        let files = self.files;
        let broken = |problem: Syntax<'_>| files.syntax(place.file, problem);
        let mark = self.mark();
        let mut unsupported = None;

        let target_start = (self.targets.len(), self.exclusions.len());
        self.add_targets(targets, &mut unsupported)
            .map_err(broken)?;
        let (negated, op) = self.operator(operator, &mut unsupported);
        let effect_start = self.effects.len();
        let settings = self.actions(actions, &mut unsupported).map_err(broken)?;

        let mut open = match self.open.take() {
            Some(open) => {
                if !settings.disruptive.is_empty() {
                    return Err(files.error(
                        place,
                        "only the first rule of a chain can have a disruptive action",
                    ));
                }
                open
            }
            None => {
                // 0 stands for no id.
                let Some(id) = settings.id.filter(|&id| id != 0) else {
                    return Err(files.error(place, "the rule has no id"));
                };
                if !self.ids.insert(id) {
                    return Err(files.error(place, format!("there is another rule with id {id}")));
                }
                self.start_chain(place, &settings, mark)
            }
        };
        self.inherit(&mut unsupported, &settings, open.phase);
        open.count += 1;
        if let (None, Some(problem)) = (&open.problem, unsupported) {
            open.problem = Some((place, problem));
        }
        if open.problem.is_none() {
            let head = open.links.first().map(|link| link.meta);
            let mut draft = self.draft(place, &settings, open.phase, head.as_ref())?;
            draft.targets = target_start.0..self.targets.len();
            draft.exclusions = target_start.1..self.exclusions.len();
            draft.effects = self.finish_effects(place, effect_start, &settings, open.phase)?;
            draft.operator = op;
            draft.negated = negated;
            open.links.push(draft);
        }
        if settings.chain {
            self.open = Some(open);
            return Ok(());
        }
        self.close_chain(open)
    }

    /// A `SecAction` stands alone, also with `chain` and between the rules of a chain.
    fn action_rule(&mut self, place: Place, actions: &'f [u8]) -> Result<(), Error> {
        let files = self.files;
        let mark = self.mark();
        let mut unsupported = None;
        let effect_start = self.effects.len();
        let settings = self
            .actions(Some(actions), &mut unsupported)
            .map_err(|problem| files.syntax(place.file, problem))?;

        let mut chain = self.start_chain(place, &settings, mark);
        chain.count = 1;
        self.inherit(&mut unsupported, &settings, chain.phase);
        if settings.chain && unsupported.is_none() {
            unsupported = Some(Problem {
                reason: Unsupported::Action,
                item: "chain in a SecAction".into(),
            });
        }
        // An unsupported phase was already found.
        if let (None, Some(problem)) = (&chain.problem, unsupported) {
            chain.problem = Some((place, problem));
        }
        if chain.problem.is_none() {
            let mut draft = self.draft(place, &settings, chain.phase, None)?;
            draft.effects = self.finish_effects(place, effect_start, &settings, chain.phase)?;
            chain.links.push(draft);
        }
        self.close_chain(chain)?;
        self.keep_marks();
        Ok(())
    }

    fn start_chain(&mut self, place: Place, settings: &Settings<'f>, mark: Mark) -> OpenChain<'f> {
        let phase = settings.phase.unwrap_or(DEFAULT_PHASE);
        self.entries.push(Entry::Rule(None));
        let supported = self.support.phases[usize::from(phase) - 1];
        OpenChain {
            place,
            id: settings.id,
            phase,
            entry: self.entries.len() - 1,
            links: Vec::new(),
            count: 0,
            problem: (!supported).then(|| {
                let item = phase.to_string();
                let reason = Unsupported::Phase;
                (place, Problem { reason, item })
            }),
            mark,
        }
    }

    /// A rule that inherits an unsupported transformation is not supported either.
    fn inherit(&self, unsupported: &mut Option<Problem>, settings: &Settings<'f>, phase: u8) {
        let defaults = &self.defaults[usize::from(phase) - 1];
        if let Some(item) = &defaults.unsupported
            && !settings.own_transforms
            && unsupported.is_none()
        {
            *unsupported = Some(Problem {
                reason: Unsupported::Transformation,
                item: item.clone(),
            });
        }
    }

    fn close_chain(&mut self, mut chain: OpenChain<'f>) -> Result<(), Error> {
        if let Some((place, problem)) = chain.problem.take() {
            chain.place = place;
            self.skip_chain(chain, problem);
            return Ok(());
        }
        for link in &mut chain.links {
            if let Some(operator) = link.operator {
                let place = Place {
                    file: link.meta.file,
                    line: link.meta.line,
                };
                link.operator_index = Some(self.add_operator(place, operator)?);
            }
        }
        let start = self.links.len();
        self.links.append(&mut chain.links);
        self.entries[chain.entry] = Entry::Rule(Some(self.rules.len()));
        self.rules.push(DraftRule {
            links: start..self.links.len(),
            phase: chain.phase,
        });
        Ok(())
    }

    fn skip_chain(&mut self, chain: OpenChain<'f>, problem: Problem) {
        self.forget(chain.mark);
        self.skipped_ids.extend(chain.id);
        self.skip(
            chain.place,
            chain.id,
            chain.count,
            problem.reason,
            problem.item,
        );
    }

    fn mark(&self) -> Mark {
        Mark {
            strings: self.strings.len(),
            keys: self.keys.len(),
            texts: self.texts.len(),
            transforms: self.transforms.len(),
            tags: self.tags.len(),
            targets: self.targets.len(),
            exclusions: self.exclusions.len(),
            effects: self.effects.len(),
        }
    }

    fn forget(&mut self, mark: Mark) {
        self.strings.truncate(mark.strings);
        self.keys.truncate(mark.keys);
        self.texts.truncate(mark.texts);
        self.transforms.truncate(mark.transforms);
        self.tags.truncate(mark.tags);
        self.targets.truncate(mark.targets);
        self.exclusions.truncate(mark.exclusions);
        self.effects.truncate(mark.effects);
    }

    /// Something else was stored while a chain is open. Skipping the chain must not take it
    /// along.
    fn keep_marks(&mut self) {
        let mark = self.mark();
        if let Some(open) = &mut self.open {
            open.mark = mark;
        }
    }

    fn draft(
        &mut self,
        place: Place,
        settings: &Settings<'f>,
        phase: u8,
        head: Option<&Meta>,
    ) -> Result<Draft<'f>, Error> {
        let defaults = &self.defaults[usize::from(phase) - 1];
        let log = settings.log.or(head.map(|h| h.log)).or(defaults.log);
        let audit_log = settings
            .audit_log
            .or(head.map(|h| h.audit_log))
            .or(defaults.audit_log);
        let transforms = if settings.own_transforms || defaults.transforms.is_empty() {
            self.transforms.intern(&settings.transforms)
        } else {
            let spent = self.budget.spend(defaults.transforms.len());
            spent.map_err(|reason| self.files.error(place, reason))?;
            let all = [&*defaults.transforms, &*settings.transforms].concat();
            self.transforms.intern(&all)
        };
        Ok(Draft {
            targets: 0..0,
            exclusions: 0..0,
            effects: 0..0,
            operator: None,
            operator_index: None,
            transforms,
            skip_after: settings.skip_after,
            negated: false,
            capture: settings.capture,
            multi_match: settings.multi_match,
            meta: Meta {
                id: settings.id.unwrap_or(0),
                msg: settings.msg,
                logdata: settings.logdata,
                ver: settings.ver,
                rev: settings.rev,
                tags: self.tags.intern(&settings.tags),
                file: place.file,
                line: place.line,
                severity: settings.severity,
                block: !settings.blocks.is_empty(),
                log: log.unwrap_or(true),
                audit_log: audit_log.unwrap_or(true),
            },
        })
    }

    /// Puts the effects of a link, which are the last ones, in the order in which 3.0.19
    /// runs them: the status of the defaults, its own ones with the disruptive defaults
    /// where it has `block`, and its disruptive action.
    fn finish_effects(
        &mut self,
        place: Place,
        start: usize,
        settings: &Settings<'f>,
        phase: u8,
    ) -> Result<Range<usize>, Error> {
        let defaults = &self.defaults[usize::from(phase) - 1];
        if defaults.status.is_some() || !settings.blocks.is_empty() {
            let own = self.effects.split_off(start);
            let ready = DraftEffect::Ready;
            let status = defaults.status.map(Effect::Status).map(ready);
            self.effects.extend(status);
            let mut done = 0;
            for &block in &settings.blocks {
                let spent = self.budget.spend(defaults.disruptive.len());
                spent.map_err(|reason| self.files.error(place, reason))?;
                self.effects.extend(&own[done..block - start]);
                done = block - start;
                let disruptive = defaults.disruptive.iter().copied();
                self.effects
                    .extend(disruptive.map(Effect::Disrupt).map(ready));
            }
            self.effects.extend(&own[done..]);
        }
        let last = settings.disruptive.last().copied().map(DraftEffect::Ready);
        self.effects.extend(last);
        Ok(start..self.effects.len())
    }

    // Variables

    /// Adds the variables of a rule to `targets` and `exclusions`.
    fn add_targets(
        &mut self,
        list: &'f [u8],
        unsupported: &mut Option<Problem>,
    ) -> Result<(), Syntax<'f>> {
        for raw in Targets::new(list) {
            let raw = raw?;
            match self.target(&raw) {
                Ok(target) if raw.sign == Sign::Exclude => self.exclusions.push(target),
                Ok(target) => self.targets.push(target),
                Err(problem) => first(unsupported, problem),
            }
        }
        Ok(())
    }

    fn target(&mut self, raw: &RawTarget<'f>) -> Result<Target, Problem> {
        let Some(var) = raw.var.filter(|&var| self.support.vars.has(var)) else {
            return problem(Unsupported::Variable, raw.name);
        };
        // These two are not XPath for us but names of what the body parser delivers.
        if var == Var::Xml && !matches!(raw.selector, RawSelector::Key(b"/*" | b"//@*")) {
            let item = match raw.selector {
                RawSelector::Key(path) => [b"XML:", path].concat(),
                _ => b"XML".to_vec(),
            };
            return problem(Unsupported::Selector, &item);
        }
        let count = raw.sign == Sign::Count;
        let written = match raw.selector {
            RawSelector::Key(key) if count || var == Var::Tx => key,
            _ => b"",
        };
        Ok(Target {
            var,
            count,
            written: self.strings.intern(written),
            selector: match raw.selector {
                RawSelector::None => Selector::All,
                RawSelector::Key(key) => Selector::Key(self.key(key)),
                RawSelector::Regex(regex) => Selector::Regex(self.strings.intern(regex)),
            },
        })
    }

    fn key(&mut self, name: &[u8]) -> Id<Key> {
        self.lower.clear();
        self.lower.extend(name.iter().map(u8::to_ascii_lowercase));
        self.keys.intern(&self.lower)
    }

    fn update(&mut self, place: Place, which: Which<'f>, list: &'f [u8]) -> Result<(), Syntax<'f>> {
        let known = self.changes.len();
        let mut unsupported = None;
        for raw in Targets::new(list) {
            let raw = raw?;
            match self.target(&raw) {
                Ok(target) => {
                    let change = match raw.sign {
                        Sign::Exclude => Change::Exclude(which, target),
                        Sign::Include | Sign::Count => Change::AddTarget(which, target),
                    };
                    self.changes.push((place, change));
                }
                Err(problem) => first(&mut unsupported, problem),
            }
        }
        // An update is all or nothing.
        if let Some(problem) = unsupported {
            self.changes.truncate(known);
            self.skip(place, None, 0, problem.reason, problem.item);
        }
        self.keep_marks();
        Ok(())
    }

    // Operators

    /// `!@op argument`. Without an `@` it is a regular expression.
    fn operator(
        &mut self,
        text: &'f [u8],
        unsupported: &mut Option<Problem>,
    ) -> (bool, Option<DraftOperator<'f>>) {
        let text = skip_blanks(text);
        let (negated, text) = match text {
            [b'!', rest @ ..] => (true, skip_blanks(rest)),
            _ => (false, text),
        };
        let (name, argument) = match text {
            [b'@', rest @ ..] => {
                let end = rest
                    .iter()
                    .position(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
                let (name, argument) = rest.split_at(end.unwrap_or(rest.len()));
                // One blank ends the name. The others belong to the argument.
                (name, argument.get(1..).unwrap_or_default())
            }
            _ => (&b"rx"[..], text),
        };
        let op = Op::from_name(name).filter(|&op| self.support.operators.has(op));
        let Some(op) = op else {
            let item = show(&[b"@", name].concat());
            let reason = Unsupported::Operator;
            first(unsupported, Problem { reason, item });
            return (negated, None);
        };
        let (mut macros, mut literal) = (None, None);
        if op.expands_macros() {
            match self.text(argument) {
                Ok(text) if self.has_macros(text) => macros = Some(text),
                Ok(text) => literal = Some(self.literal(text)),
                Err(problem) => first(unsupported, problem),
            }
        }
        let operator = DraftOperator {
            op,
            argument,
            macros,
            literal,
        };
        (negated, Some(operator))
    }

    fn has_macros(&self, text: Id<Text>) -> bool {
        let parts = self.texts.get(text);
        parts.iter().any(|part| matches!(part, Part::Macro { .. }))
    }

    /// The string of a text without macros.
    fn literal(&mut self, text: Id<Text>) -> Id<Str> {
        match self.texts.get(text) {
            &[Part::Literal(text)] => text,
            _ => self.strings.intern(b""),
        }
    }

    fn add_operator(&mut self, place: Place, draft: DraftOperator<'f>) -> Result<u32, Error> {
        let operator = Operator {
            op: draft.op,
            argument: draft
                .literal
                .unwrap_or_else(|| self.strings.intern(draft.argument)),
            macros: draft.macros,
            data: if draft.op.reads_file() {
                Some(self.add_data_list(place, draft.op, draft.argument)?)
            } else {
                None
            },
        };
        let next = index32(self.operators.len());
        let index = *self.operator_index.entry(operator).or_insert(next);
        if index == next {
            self.operators.push(operator);
        }
        Ok(index)
    }

    /// As libmodsecurity: the argument of `@pmFromFile` names files with blanks between
    /// them, the argument of `@ipMatchFromFile` is one name.
    fn add_data_list(
        &mut self,
        place: Place,
        op: Op,
        argument: &[u8],
    ) -> Result<Id<IndexList>, Error> {
        let name = std::str::from_utf8(argument)
            .map_err(|_| self.files.error(place, "the file name is not valid UTF-8"))?
            .trim();
        let mut list = Vec::new();
        if op == Op::PmFromFile {
            for name in name.split(' ').filter(|name| !name.is_empty()) {
                list.push(self.add_data(place, name)?);
            }
        }
        // Without a name the loader is asked for "", which it cannot read.
        if list.is_empty() {
            list.push(self.add_data(place, name)?);
        }
        Ok(self.indexes.intern(&list))
    }

    fn add_data(&mut self, place: Place, name: &str) -> Result<u32, Error> {
        let files = self.files;
        let missing = |reason| files.error(place, format!("cannot read {name}: {reason}"));
        let source = self
            .loader
            .data(name, files.name(place.file), files.bytes_left())
            .map_err(missing)?;
        files.charge(source.bytes.len()).map_err(missing)?;
        // A loader of the caller can give two files the same name.
        if let Some(&index) = self.data_index.get(&*source.name)
            && *self.data[index as usize].bytes == *source.bytes
        {
            return Ok(index);
        }
        let index = index32(self.data.len());
        self.data_index.insert(source.name.to_string(), index);
        self.data.push(Data {
            name: source.name.into(),
            bytes: source.bytes.into(),
        });
        Ok(index)
    }

    /// Reads the file now, so that a broken one stops the load. A later directive
    /// replaces the map, as in libmodsecurity.
    fn unicode_map(&mut self, place: Place, name: &[u8], page: &[u8]) -> Result<(), Error> {
        let files = self.files;
        let name = std::str::from_utf8(name)
            .map_err(|_| files.error(place, "the file name is not valid UTF-8"))?;
        // 0 would switch the map off in silence.
        let page = std::str::from_utf8(page)
            .ok()
            .filter(|page| page.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|page| page.parse().ok())
            .filter(|&page: &u32| page != 0)
            .ok_or_else(|| files.error(place, "the code page is not a number above 0"))?;
        let broken = |reason| files.error(place, format!("cannot read {name}: {reason}"));
        let source = self
            .loader
            .data(name, files.name(place.file), files.bytes_left())
            .map_err(broken)?;
        files.charge(source.bytes.len()).map_err(broken)?;
        self.unicode = Some(UnicodeMap::entries(&source.bytes, page).map_err(broken)?);
        Ok(())
    }

    // Texts

    /// Stores a text, split at its macros.
    fn text(&mut self, text: &[u8]) -> Result<Id<Text>, Problem> {
        self.parts.clear();
        // Without a macro the text is one part, however it was written.
        if let Some(text) = literal_text(text) {
            if !text.is_empty() {
                let part = Part::Literal(self.strings.intern(&text));
                self.parts.push(part);
            }
            return Ok(self.texts.intern(&self.parts));
        }
        for piece in Pieces::new(text) {
            let part = match piece {
                Piece::Literal(text) => Part::Literal(self.strings.intern(text)),
                Piece::Macro { text, var, key } => {
                    let var = var.filter(|&var| {
                        self.support.vars.has(var) && (key.is_none() || var.has_keys())
                    });
                    let Some(var) = var else {
                        return problem(Unsupported::Macro, text);
                    };
                    Part::Macro {
                        var,
                        key: key.map(|key| self.key(key)),
                    }
                }
            };
            self.parts.push(part);
        }
        Ok(self.texts.intern(&self.parts))
    }

    // Actions

    fn actions(
        &mut self,
        list: Option<&'f [u8]>,
        unsupported: &mut Option<Problem>,
    ) -> Result<Settings<'f>, Syntax<'f>> {
        let mut settings = Settings {
            id: None,
            phase: None,
            chain: false,
            disruptive: Vec::new(),
            blocks: Vec::new(),
            log: None,
            audit_log: None,
            severity: None,
            msg: None,
            logdata: None,
            ver: None,
            rev: None,
            capture: false,
            multi_match: false,
            own_transforms: false,
            transforms: Vec::new(),
            tags: Vec::new(),
            skip_after: None,
        };
        for raw in list.into_iter().flat_map(Actions::new) {
            let raw = raw?;
            let action = Action::from_name(raw.name);
            // A known action is checked whether it is supported or not.
            if let Some(action) = action {
                check_value(&raw, action)?;
            }
            let supported = action.is_some_and(|action| self.support.actions.has(action));
            // The id and the phase are read in any case: a report needs them.
            let report_only = matches!(action, Some(Action::Id | Action::Phase));
            if !supported && !report_only {
                let item = show(raw.name);
                let reason = Unsupported::Action;
                first(unsupported, Problem { reason, item });
            }
            // `chain` is read too, so that the whole chain is skipped.
            if let Some(action) = action
                && (supported || report_only || action == Action::Chain)
                && let Err(problem) = self.action(&raw, action, &mut settings)?
            {
                first(unsupported, problem);
            }
        }
        Ok(settings)
    }

    fn action(
        &mut self,
        raw: &RawAction<'f>,
        action: Action,
        to: &mut Settings<'f>,
    ) -> Checked<'f, ()> {
        let wrong = |what: &str| syntax(raw.at, format!("{} is not {what}", show(value(raw))));
        match action {
            Action::Id => match number(value(raw)) {
                Some(id) => to.id = Some(id),
                None => return wrong("a rule id"),
            },
            Action::Phase => match phase(value(raw)) {
                Some(phase) => to.phase = Some(phase),
                None => return wrong("a phase"),
            },
            Action::Status => match number(value(raw)) {
                Some(status @ 100..=599) => {
                    let effect = Effect::Status(status as u16);
                    self.effects.push(DraftEffect::Ready(effect));
                }
                _ => return wrong("an HTTP status"),
            },
            Action::Severity => match severity(value(raw)) {
                Some(severity) => to.severity = Some(severity),
                None => return wrong("a severity"),
            },
            Action::Chain => to.chain = true,
            Action::Capture => to.capture = true,
            Action::MultiMatch => to.multi_match = true,
            Action::Log => to.log = Some(true),
            Action::NoLog => to.log = Some(false),
            Action::AuditLog => (to.log, to.audit_log) = (Some(true), Some(true)),
            Action::NoAuditLog => (to.log, to.audit_log) = (Some(false), Some(false)),
            Action::Msg => match self.text(value(raw)) {
                Ok(text) => to.msg = Some(text),
                Err(problem) => return Ok(Err(problem)),
            },
            Action::LogData => match self.text(value(raw)) {
                Ok(text) => to.logdata = Some(text),
                Err(problem) => return Ok(Err(problem)),
            },
            Action::Tag => match self.text(value(raw)) {
                Ok(text) => to.tags.push(text),
                Err(problem) => return Ok(Err(problem)),
            },
            Action::Ver => to.ver = Some(self.strings.intern(value(raw))),
            Action::Rev => to.rev = Some(self.strings.intern(value(raw))),
            Action::T => return Ok(self.transform(value(raw), to)),
            Action::SkipAfter => to.skip_after = Some(value(raw)),
            Action::SetVar => {
                let effect = match self.set_var(raw)? {
                    Ok(effect) => effect,
                    Err(problem) => return Ok(Err(problem)),
                };
                self.effects.push(DraftEffect::Ready(effect));
            }
            Action::Ctl => return self.ctl(raw),
            // They only say how good the rule is.
            Action::Accuracy | Action::Maturity => {}
            Action::Block => to.blocks.push(self.effects.len()),
            Action::Deny => to.disruptive.push(Effect::Disrupt(Disruptive::Deny)),
            Action::Drop => to.disruptive.push(Effect::Disrupt(Disruptive::Drop)),
            Action::Pass => to.disruptive.push(Effect::Disrupt(Disruptive::Pass)),
            Action::Allow => {
                let allow = match raw.value.map(<[u8]>::to_ascii_lowercase).as_deref() {
                    None => Allow::All,
                    Some(b"request") => Allow::Request,
                    Some(b"phase") => Allow::Phase,
                    Some(_) => return wrong("a value for allow, which takes phase or request"),
                };
                to.disruptive
                    .push(Effect::Disrupt(Disruptive::Allow(allow)));
            }
            Action::Redirect if value(raw).is_empty() => return wrong("an address"),
            Action::Redirect | Action::Proxy => match self.text(value(raw)) {
                Ok(value) if action == Action::Redirect => {
                    to.disruptive
                        .push(Effect::Disrupt(Disruptive::Redirect(value)));
                }
                Ok(value) => to.disruptive.push(Effect::Other { action, value }),
                Err(problem) => return Ok(Err(problem)),
            },
            _ => match self.text(value(raw)) {
                Ok(value) => {
                    let effect = Effect::Other { action, value };
                    self.effects.push(DraftEffect::Ready(effect));
                }
                Err(problem) => return Ok(Err(problem)),
            },
        }
        Ok(Ok(()))
    }

    fn transform(&self, name: &[u8], to: &mut Settings<'f>) -> Result<(), Problem> {
        if name.eq_ignore_ascii_case(b"none") {
            to.transforms.clear();
            to.own_transforms = true;
            return Ok(());
        }
        match Transform::from_name(name).filter(|&t| self.support.transforms.has(t)) {
            Some(transform) => to.transforms.push(transform),
            None => return problem(Unsupported::Transformation, name),
        }
        Ok(())
    }

    /// `tx.name=value`, `tx.name=+1`, `tx.name` or `!tx.name`.
    fn set_var(&mut self, raw: &RawAction<'f>) -> Checked<'f, Effect> {
        let text = value(raw);
        let (unset, text) = match text {
            [b'!', rest @ ..] => (true, rest),
            _ => (false, text),
        };
        let equals = memchr(b'=', text);
        let variable = &text[..equals.unwrap_or(text.len())];
        let Some(dot) = memchr(b'.', variable) else {
            return syntax(raw.at, "setvar needs a name like tx.name");
        };
        let name = &variable[dot + 1..];
        if name.is_empty() || (unset && equals.is_some()) {
            return syntax(raw.at, "setvar needs a name like tx.name");
        }
        if !variable[..dot].eq_ignore_ascii_case(b"tx") {
            return Ok(problem(Unsupported::Collection, &variable[..dot]));
        }

        let amount = |builder: &mut Self, text: &[u8]| {
            let id = builder.text(text)?;
            Ok(if builder.has_macros(id) {
                Number::Dynamic(id)
            } else {
                let text = builder.literal(id);
                Number::Fixed(leading_number(builder.strings.get(text)))
            })
        };
        let assign = match equals.map(|at| &text[at + 1..]) {
            None if unset => Ok(Assign::Unset),
            None => self.text(b"1").map(Assign::Set),
            Some([b'+', rest @ ..]) => amount(self, rest).map(Assign::Add),
            Some([b'-', rest @ ..]) => amount(self, rest).map(Assign::Subtract),
            Some(value) => self.text(value).map(Assign::Set),
        };
        let value = match assign {
            Ok(value) => value,
            Err(problem) => return Ok(Err(problem)),
        };
        let name = match self.text(name) {
            Ok(text) if self.has_macros(text) => TxName::Dynamic(text),
            Ok(text) => {
                let text = self.literal(text);
                let name = self.strings.get(text).to_vec();
                TxName::Fixed(self.key(&name), text)
            }
            Err(problem) => return Ok(Err(problem)),
        };
        Ok(Ok(Effect::SetVar { name, value }))
    }

    fn ctl(&mut self, raw: &RawAction<'f>) -> Checked<'f, ()> {
        let text = value(raw);
        let Some(equals) = memchr(b'=', text) else {
            return syntax(raw.at, "ctl needs an option like name=value");
        };
        let (option, value) = (&text[..equals], &text[equals + 1..]);
        let Some(name) = CtlName::from_name(option).filter(|&n| self.support.ctls.has(n)) else {
            return Ok(problem(Unsupported::Ctl, option));
        };

        let effect = match name {
            CtlName::RuleRemoveById => {
                for which in id_list(value)? {
                    self.effects.push(DraftEffect::RemoveRules(which));
                }
                return Ok(Ok(()));
            }
            CtlName::RuleRemoveByTag => DraftEffect::RemoveRules(Which::Tag(value)),
            CtlName::RuleRemoveByMsg => DraftEffect::RemoveRules(Which::Msg(value)),
            CtlName::RuleRemoveTargetById
            | CtlName::RuleRemoveTargetByTag
            | CtlName::RuleRemoveTargetByMsg => {
                let Some(semicolon) = memchr(b';', value) else {
                    return syntax(raw.at, "a variable was expected after a semicolon");
                };
                let (rules, target) = (&value[..semicolon], &value[semicolon + 1..]);
                let which = match name {
                    CtlName::RuleRemoveTargetById => id_range(rules)?,
                    CtlName::RuleRemoveTargetByTag => Which::Tag(rules),
                    _ => Which::Msg(rules),
                };
                let Some(target) = ctl_target(target)? else {
                    return Ok(problem(Unsupported::Selector, target));
                };
                match self.target(&target) {
                    Ok(target) => DraftEffect::RemoveTarget(which, target),
                    Err(problem) => return Ok(Err(problem)),
                }
            }
            CtlName::RequestBodyProcessor => match body_processor(value) {
                Some(processor) => DraftEffect::Ready(Effect::Ctl(Ctl::BodyProcessor(processor))),
                None => return Ok(problem(Unsupported::Ctl, text)),
            },
            CtlName::RuleEngine => {
                let Some(mode) = Mode::from_name(value) else {
                    return syntax(raw.at, "ctl:ruleEngine needs On, Off or DetectionOnly");
                };
                DraftEffect::Ready(Effect::Ctl(Ctl::RuleEngine(mode)))
            }
            name => {
                // As in 3.0.19, which takes On and Off and does nothing with them:
                // REQUEST_BODY has the body for every body processor.
                if name == CtlName::ForceRequestBodyVariable
                    && !value.eq_ignore_ascii_case(b"on")
                    && !value.eq_ignore_ascii_case(b"off")
                {
                    return syntax(raw.at, "ctl:forceRequestBodyVariable needs On or Off");
                }
                let value = self.strings.intern(value);
                DraftEffect::Ready(Effect::Ctl(Ctl::Other { name, value }))
            }
        };
        self.effects.push(effect);
        Ok(Ok(()))
    }

    // SecDefaultAction

    fn default_action(&mut self, place: Place, list: &'f [u8]) -> Result<(), Syntax<'f>> {
        // Every action is looked at again below, so what this finds first is not needed.
        let settings = self.actions(Some(list), &mut None)?;
        let status = self.effects.iter().rev().find_map(|effect| match *effect {
            DraftEffect::Ready(Effect::Status(status)) => Some(status),
            _ => None,
        });
        self.effects.clear();
        if settings.own_transforms {
            return syntax(list, "SecDefaultAction cannot have t:none");
        }
        if settings.id.is_some() || settings.chain || settings.skip_after.is_some() {
            return syntax(list, "SecDefaultAction cannot have id, chain or skipAfter");
        }

        // A transformation that is not supported spoils the rules that inherit it.
        let mut unsupported = None;
        for raw in Actions::new(list) {
            let raw = raw?;
            let known = Action::from_name(raw.name);
            let supported = known.is_some_and(|action| self.support.actions.has(action));
            let (reason, item) = match known {
                Some(Action::Phase) => continue,
                Some(Action::T) => {
                    let name = Transform::from_name(value(&raw));
                    if supported && name.is_some_and(|name| self.support.transforms.has(name)) {
                        continue;
                    }
                    let item = show(value(&raw));
                    unsupported.get_or_insert_with(|| item.clone());
                    (Unsupported::Transformation, item)
                }
                // `block` could not do it.
                Some(action @ Action::Proxy) => return not_a_default(&raw, action),
                Some(Action::Redirect) if supported => {
                    if let Err(problem) = self.text(value(&raw)) {
                        let item = problem.item;
                        let what = format!("{item} in a default redirect is not supported");
                        return syntax(raw.at, what);
                    }
                    continue;
                }
                Some(action) if action.is_disruptive() && !supported => {
                    return not_a_default(&raw, action);
                }
                Some(action)
                    if supported
                        && (action.is_disruptive()
                            || matches!(
                                action,
                                Action::Status
                                    | Action::Log
                                    | Action::NoLog
                                    | Action::AuditLog
                                    | Action::NoAuditLog
                            )) =>
                {
                    continue;
                }
                _ => {
                    let item = format!("{} in SecDefaultAction", show(raw.name));
                    (Unsupported::Action, item)
                }
            };
            self.skip(place, None, 0, reason, item);
        }

        let disruptive = settings
            .disruptive
            .iter()
            .filter_map(|effect| match *effect {
                Effect::Disrupt(action) => Some(action),
                _ => None,
            });
        let disruptive: Vec<_> = disruptive.collect();
        if disruptive.is_empty() {
            return syntax(
                list,
                "SecDefaultAction needs a disruptive action, such as pass",
            );
        }
        let phase = settings.phase.unwrap_or(DEFAULT_PHASE);
        let defaults = &mut self.defaults[usize::from(phase) - 1];
        if defaults.set {
            return syntax(
                list,
                format!("there is another SecDefaultAction for phase {phase}"),
            );
        }
        *defaults = Defaults {
            set: true,
            disruptive,
            status,
            log: settings.log,
            audit_log: settings.audit_log,
            transforms: settings.transforms,
            unsupported,
        };
        Ok(())
    }
}

/// A flag has no value; every other action but `allow` needs one.
fn check_value<'f>(raw: &RawAction<'f>, action: Action) -> Result<(), Syntax<'f>> {
    let name = action.name();
    if action.is_flag() {
        if raw.value.is_some() {
            return syntax(raw.at, format!("{name} has no value"));
        }
    } else if raw.value.is_none() && action != Action::Allow {
        return syntax(raw.at, format!("{name} needs a value"));
    }
    Ok(())
}

fn not_a_default<'f, T>(raw: &RawAction<'f>, action: Action) -> Result<T, Syntax<'f>> {
    let name = action.name();
    syntax(
        raw.at,
        format!("{name} in SecDefaultAction is not supported"),
    )
}

/// The phase of a rule that does not name one.
const DEFAULT_PHASE: u8 = 1;

fn first(unsupported: &mut Option<Problem>, problem: Problem) {
    unsupported.get_or_insert(problem);
}

fn value<'f>(raw: &RawAction<'f>) -> &'f [u8] {
    raw.value.unwrap_or_default()
}

/// Digits only, and not too large.
fn number(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    text.iter().try_fold(0_u64, |number, &byte| {
        let digit = byte.is_ascii_digit().then(|| u64::from(byte - b'0'))?;
        number.checked_mul(10)?.checked_add(digit)
    })
}

/// The number at the start of a text, like `stoi` in C++. 0 when there is none or when it
/// is too large.
fn leading_number(text: &[u8]) -> i32 {
    let text = text.trim_ascii_start();
    let (negative, digits) = match text {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, text),
    };
    let end = digits.iter().position(|b| !b.is_ascii_digit());
    let digits = &digits[..end.unwrap_or(digits.len())];
    let number = number(digits).and_then(|n| i64::try_from(n).ok());
    let number = number.map_or(0, |n| if negative { -n } else { n });
    i32::try_from(number).unwrap_or(0)
}

fn phase(text: &[u8]) -> Option<u8> {
    match text {
        [digit @ b'1'..=b'5'] => Some(digit - b'0'),
        _ if text.eq_ignore_ascii_case(b"request") => Some(2),
        _ if text.eq_ignore_ascii_case(b"response") => Some(4),
        _ if text.eq_ignore_ascii_case(b"logging") => Some(5),
        _ => None,
    }
}

fn severity(text: &[u8]) -> Option<Severity> {
    const NAMES: [(&str, Severity); 8] = [
        ("EMERGENCY", Severity::Emergency),
        ("ALERT", Severity::Alert),
        ("CRITICAL", Severity::Critical),
        ("ERROR", Severity::Error),
        ("WARNING", Severity::Warning),
        ("NOTICE", Severity::Notice),
        ("INFO", Severity::Info),
        ("DEBUG", Severity::Debug),
    ];
    if let [digit @ b'0'..=b'7'] = text {
        return Some(NAMES[usize::from(digit - b'0')].1);
    }
    let named = NAMES
        .iter()
        .find(|(name, _)| text.eq_ignore_ascii_case(name.as_bytes()));
    named.map(|&(_, severity)| severity)
}

/// The processors that libmodsecurity has a `ctl` for. It has none for `MULTIPART`, which
/// only the `Content-Type` of a request chooses.
fn body_processor(name: &[u8]) -> Option<BodyProcessor> {
    [
        ("URLENCODED", BodyProcessor::UrlEncoded),
        ("XML", BodyProcessor::Xml),
        ("JSON", BodyProcessor::Json),
    ]
    .iter()
    .find(|(known, _)| name.eq_ignore_ascii_case(known.as_bytes()))
    .map(|&(_, processor)| processor)
}

/// `123` or `100-199`.
fn id_range(text: &[u8]) -> Result<Which<'_>, Syntax<'_>> {
    let (from, to) = match memchr(b'-', text) {
        Some(dash) => (&text[..dash], &text[dash + 1..]),
        None => (text, text),
    };
    match (number(from.trim_ascii()), number(to.trim_ascii())) {
        (Some(from), Some(to)) if from <= to => Ok(Which::Ids(from, to)),
        _ => syntax(text, format!("{} is not a rule id or a range", show(text))),
    }
}

/// Ids and ranges between blanks, commas and quotes. A backslash is dropped at the end of
/// a line or of the list; anywhere else it is part of an id, which is then refused.
fn id_list(text: &[u8]) -> Result<Vec<Which<'_>>, Syntax<'_>> {
    let list: Vec<_> = text
        .split(|&b| b == b'\n')
        .flat_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let line = line.strip_suffix(b"\\").unwrap_or(line);
            line.split(|b| matches!(b, b' ' | b'\t' | b',' | b'"' | b'\r'))
        })
        .filter(|id| !id.is_empty())
        .map(id_range)
        .collect::<Result<_, _>>()?;
    if list.is_empty() {
        return syntax(text, "a rule id was expected here");
    }
    Ok(list)
}
