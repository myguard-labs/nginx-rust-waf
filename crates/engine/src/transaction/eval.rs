// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The order in which rules, links, values and actions run.

use std::cell::Cell;
use std::io::Write as _;
use std::mem;

use super::cache::{Cache, Output, Span};
use super::report::{Decision, Event, Flag, Flags, Message, Report};
use super::variables::{Body, Matched, Pairs, Variables, full_name};
use super::{Choice, Limits};
use crate::operators::Captures;
use crate::program::{Final, Matcher, Program};
use crate::request::{self, ExactIndex, Request, Value, ValueId, View};
use crate::seclang::{
    Allow, Ctl, Disruptive, Id, IndexList, Key, Link, Mode, Part, RuleSet, Selector, Str, Target,
    Text, Var,
};
use crate::tx::{self, INLINE_PARTS, MeteredVariables, Resolved, Tx};

/// Values up to this length are not counted for [`Limits::work`]. It is also what a value
/// costs that is one of many in a copy, however short it is.
const FREE: usize = 64;
/// What it costs to look at a name to find the value of a macro.
const LOOK: usize = 8;

#[derive(Debug)]
struct Work {
    left: Cell<usize>,
    /// Something was left out since there was too little work.
    over: Cell<bool>,
}

impl Work {
    /// Takes the work on this many bytes from what is left. False when that was too little.
    fn charge(&self, bytes: usize) -> bool {
        if bytes <= FREE {
            return true;
        }
        let left = self.left.get().checked_sub(bytes);
        match left {
            Some(left) => self.left.set(left),
            None => self.over.set(true),
        }
        left.is_some()
    }
}

struct MacroVariables<'a> {
    vars: Variables<'a>,
    work: &'a Work,
}

impl<'a> MacroVariables<'a> {
    fn new(
        view: View<'a>,
        body: &'a Body<'a>,
        choice: Choice,
        matched: &'a Matched,
        work: &'a Work,
    ) -> Self {
        Self {
            vars: Variables {
                view,
                body,
                choice,
                matched,
            },
            work,
        }
    }

    fn find(&self, var: Var, key: Option<&[u8]>, most: usize) -> (Option<&[u8]>, usize) {
        #[cfg(test)]
        tests::MACRO_WALKS.with(|walks| walks.set(walks.get() + 1));
        self.vars.find(var, key, most)
    }
}

impl tx::Variables for MacroVariables<'_> {
    fn first(&self, var: Var, key: Option<&[u8]>) -> Option<&[u8]> {
        self.find(var, key, usize::MAX).0
    }

    fn kept(&self, place: std::ops::Range<usize>) -> &[u8] {
        self.vars.kept(place)
    }
}

impl MeteredVariables for MacroVariables<'_> {
    fn resolve<'a>(
        &'a self,
        tx: &'a Tx,
        rules: &'a RuleSet,
        text: Id<Text>,
        copies: bool,
    ) -> Option<Resolved<'a>> {
        let parts = rules.texts.get(text);
        let left = self.work.left.get();
        let most = left.max(FREE) / LOOK;
        let mut values = [&[][..]; INLINE_PARTS];
        let mut visits = [0; INLINE_PARTS];
        let inline = parts.len() <= INLINE_PARTS;
        let (mut length, mut looks) = (0, 0);
        for (i, &part) in parts.iter().enumerate() {
            let Part::Macro { var, key } = part else {
                if inline {
                    values[i] = tx.part(rules, part, self);
                }
                continue;
            };
            let previous = inline.then(|| parts[..i].iter().position(|&other| other == part));
            let (value, seen) = match previous.flatten() {
                // Both the snapshot and the search cap are the same within this text.
                Some(at) => (values[at], visits[at]),
                None if var == Var::Tx => (tx.part(rules, part, self), 0),
                None => {
                    let key = key.map(|key| rules.keys.get(key));
                    let (value, seen) = self.find(var, key, most);
                    (value.unwrap_or_default(), seen)
                }
            };
            if inline {
                values[i] = value;
                visits[i] = seen;
            }
            if copies {
                length += value.len();
            }
            looks += seen * LOOK;
        }
        let fits = self.work.charge(length + looks);
        if !fits && looks > FREE {
            self.work.left.set(left.saturating_sub(looks));
        }
        fits.then_some(if inline {
            Resolved::Inline {
                values,
                len: parts.len(),
            }
        } else {
            Resolved::Deferred(parts)
        })
    }
}

/// The answer that the disruptive actions build up. Only the status outlives a rule.
#[derive(Clone, Copy, Debug)]
struct Answer {
    status: u16,
    /// The address, and the body type when `redirect` ran, for its macros.
    redirect: Option<(Id<Text>, Choice)>,
    drop: bool,
    refuses: bool,
}

impl Answer {
    /// The status of a request that nothing refuses.
    const OK: u16 = 200;

    const NONE: Self = Self {
        status: Self::OK,
        redirect: None,
        drop: false,
        refuses: false,
    };

    /// `deny` or `drop`. As in 3.0.19 the address of an earlier `redirect` stays.
    fn deny(&mut self, drop: bool) {
        if self.status == Self::OK {
            self.status = 403;
        }
        self.drop = drop;
        self.refuses = true;
    }

    fn redirect(&mut self, address: Id<Text>, choice: Choice) {
        if !(301..=307).contains(&self.status) {
            self.status = 302;
        }
        self.redirect = Some((address, choice));
        self.drop = false;
        self.refuses = true;
    }
}

/// What a transaction keeps between its phases, and buffers that are used again.
#[derive(Debug)]
pub(super) struct State {
    pub tx: Tx,
    pub report: Report,
    pub choice: Choice,
    /// `SecRuleEngine`, or the last `ctl:ruleEngine`. As in 3.0.19 the rules of the phase
    /// that set it to `Off` run on, but refuse nothing.
    mode: Mode,
    /// The last `allow`, until a phase starts that it does not cover.
    allow: Option<Allow>,
    answer: Answer,
    pub decision: Option<Decision>,
    /// One bit per rule. Empty as long as none is removed.
    removed_rules: Vec<u64>,
    removed_targets: Vec<(Id<IndexList>, Target)>,
    work: Work,
    matched: Matched,
    captures: Captures,
    /// The values of a target that actions can change.
    copy: Pairs,
    text: Vec<u8>,
    current: Vec<u8>,
    next: Vec<u8>,
}

impl State {
    pub fn new(limits: &Limits, choice: Choice, mode: Mode) -> Self {
        let mut tx = Tx::new(limits.tx);
        // A full store takes no new name, so these are made first.
        for flag in Flag::ALL {
            tx.set(flag.name().as_bytes(), b"");
            tx.unset(flag.name().as_bytes());
        }
        Self {
            tx,
            report: Report::default(),
            choice,
            mode,
            allow: None,
            answer: Answer::NONE,
            decision: None,
            removed_rules: Vec::new(),
            removed_targets: Vec::new(),
            work: Work {
                left: Cell::new(limits.work),
                over: Cell::new(false),
            },
            matched: Matched::default(),
            captures: Captures::new(),
            copy: Pairs::default(),
            text: Vec::new(),
            current: Vec::new(),
            next: Vec::new(),
        }
    }

    /// Whether nothing of a next phase runs.
    pub fn is_done(&self) -> bool {
        self.mode == Mode::Off
            || self.decision.is_some()
            || matches!(self.allow, Some(Allow::All | Allow::Request))
    }

    /// Whether the rest of the phase is left out.
    fn ends_phase(&self) -> bool {
        self.decision.is_some() || self.allow.is_some()
    }

    /// Whether the checks of the phase that has just run are left out.
    pub fn skips_checks(&self) -> bool {
        self.mode == Mode::Off || self.ends_phase()
    }

    /// Takes over what was seen when the head or the body was read.
    pub fn read_flags(&mut self, request: &Request, body: Flags) {
        let mut flags = body;
        for flag in request::Flag::ALL {
            if request.has(flag) {
                flags.insert(flag.into());
            }
        }
        for flag in flags.iter() {
            self.flag(flag, None);
        }
        self.see_limits(None);
    }

    /// Sets a flag, with an event when something was left out. Only the first one of each
    /// kind counts, so there is always room for it.
    fn flag(&mut self, flag: Flag, link: Option<usize>) {
        if self.report.has(flag) {
            return;
        }
        self.report.set(flag);
        self.tx.set(flag.name().as_bytes(), b"1");
        if flag.left_out() {
            self.report.push(Event::Flag { flag, link });
        }
    }

    /// Sets the flags of the limits that are noted where they are reached.
    fn see_limits(&mut self, link: Option<usize>) {
        if self.tx.limit_hit() {
            self.flag(Flag::TxLimit, link);
        }
        if self.work.over.get() {
            self.flag(Flag::WorkLimit, link);
        }
    }
}

/// A value and what can select it.
#[derive(Clone, Copy)]
struct Item<'a> {
    var: Var,
    name: &'a [u8],
    key: NameKey,
    value: &'a [u8],
}

impl<'a> Item<'a> {
    fn text(var: Var, name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            var,
            name,
            key: NameKey::Text,
            value,
        }
    }
}

/// How the name of a value compares with a key of a rule.
#[derive(Clone, Copy)]
enum NameKey {
    /// The request keeps this value and has looked up its key.
    Request {
        key: Option<Id<Key>>,
        id: ValueId,
    },
    Text,
    /// It is the count of a whole variable and has no name.
    All,
}

/// Where the current transform result lives.
#[derive(Clone, Copy)]
enum Input {
    Original,
    Scratch,
    Cached(Span),
}

impl Input {
    fn bytes<'a>(self, original: &'a [u8], scratch: &'a [u8], cache: &'a Cache) -> &'a [u8] {
        match self {
            Self::Original => original,
            Self::Scratch => scratch,
            Self::Cached(span) => cache.bytes(span),
        }
    }
}

/// One phase on one request.
pub(super) struct Run<'r> {
    program: &'r Program,
    rules: &'r RuleSet,
    limits: &'r Limits,
    view: View<'r>,
    body: &'r Body<'r>,
    state: &'r mut State,
    phase_bit: u8,
    /// The link that is running.
    at: usize,
    /// Its values that matched.
    matches: usize,
    incomplete: bool,
    /// What `ctl` removed from it.
    removed: Vec<Target>,
    // Drop with the phase. Body parsing between phases can extend ARGS.
    exact_indexes: [ExactIndex; 5],
}

impl<'r> Run<'r> {
    pub fn new(
        program: &'r Program,
        limits: &'r Limits,
        request: &'r Request,
        body: &'r Body<'r>,
        state: &'r mut State,
    ) -> Self {
        Self {
            program,
            rules: program.rules(),
            limits,
            view: request.view(body.bytes),
            body,
            state,
            phase_bit: 0,
            at: 0,
            matches: 0,
            incomplete: false,
            removed: Vec::new(),
            exact_indexes: Default::default(),
        }
    }

    /// Call it only when the state is not done.
    pub fn phase(mut self, phase: usize, cache: &mut Cache) {
        self.phase_bit = 1 << (phase - 1);
        // What is left here is `allow:phase` of an earlier one.
        self.state.allow = None;
        let rules = self.rules.phase(phase);
        let mut rule = rules.start;
        while rule < rules.end {
            let mut next = rule + 1;
            if self.program.runs(rule) && !self.is_removed(rule) {
                // Never back, so that the loop ends.
                next = next.max(self.rule(rule, cache));
                if self.state.ends_phase() {
                    break;
                }
            }
            rule = next;
        }
        self.state.matched.clear();
    }

    fn is_removed(&self, rule: usize) -> bool {
        let word = self.state.removed_rules.get(rule / 64);
        word.is_some_and(|word| word >> (rule % 64) & 1 != 0)
    }

    /// Gives the rule to go on with, 0 for the next one.
    fn rule(&mut self, rule: usize, cache: &mut Cache) -> usize {
        let links = self.rules.rule(rule);
        self.state.matched.clear();
        for link in links.clone() {
            self.at = link;
            let matched = self.link(&self.rules.links[link], cache);
            self.state.see_limits(Some(link));
            if !matched {
                return 0;
            }
        }
        let first = links.start;
        // As in 3.0.19, multiMatch in any link reports the rule in spite of "nolog".
        let mut reports = self.rules.meta[first].log;
        let (mut next, mut msg, mut logdata) = (0, None, None);
        for link in links.clone().rev() {
            for &effect in &self.program.effects(link).finals {
                match effect {
                    Final::Ctl(ctl) => self.ctl(ctl),
                    Final::Status(status) => self.state.answer.status = status,
                    // An earlier `ctl` of this rule counts.
                    Final::Disrupt(action) if self.state.mode == Mode::On => self.disrupt(action),
                    Final::Disrupt(_) => {}
                }
            }
            let meta = &self.rules.meta[link];
            reports |= self.rules.links[link].multi_match;
            next = self.rules.links[link].skip_to.unwrap_or(next);
            msg = meta.msg.or(msg);
            logdata = meta.logdata.or(logdata);
        }
        self.at = first;
        if self.state.answer.refuses {
            self.decide();
        }
        // As in 3.0.19, a SecAction needs a message, or "block", which goes before "nolog".
        let meta = &self.rules.meta[first];
        let is_action = self.program.matcher(first).is_none();
        if (is_action && meta.block) || (reports && (!is_action || msg.is_some())) {
            self.report(msg, logdata);
        }
        // The address of a redirect can be cut, also when nothing is reported.
        self.state.see_limits(Some(first));
        next as usize
    }

    /// Whether any value matched. All of them are inspected.
    fn link(&mut self, link: &Link, cache: &mut Cache) -> bool {
        let Some(matcher) = self.program.matcher(self.at) else {
            self.set_vars();
            return true;
        };
        self.matches = 0;
        self.incomplete = false;
        self.find_removed();
        for target in self.rules.targets.get(link.targets) {
            if target.count {
                self.count(link, matcher, target, cache);
            } else {
                self.values(link, matcher, target, cache);
            }
        }
        self.matches > 0
    }

    fn find_removed(&mut self) {
        self.removed.clear();
        for &(links, target) in &self.state.removed_targets {
            let links = self.rules.indexes.get(links);
            if links.binary_search(&(self.at as u32)).is_ok() {
                self.removed.push(target);
            }
        }
    }

    fn count(&mut self, link: &Link, matcher: &Matcher, target: &Target, cache: &mut Cache) {
        let same = |other: &Target| other.var == target.var && other.selector == target.selector;
        if self.removed.iter().any(same) {
            return;
        }
        let mut number = 0_usize;
        let over = self.state.work.over.replace(false);
        self.each(target, |_, _| {
            number += 1;
            true
        });
        // A count without the names or values that were too much work would be wrong.
        if self.state.work.over.get() {
            return;
        }
        self.state.work.over.set(over);
        let mut digits = [0; 20];
        let mut rest = &mut digits[..];
        // 20 digits hold every number.
        let _ = write!(rest, "{number}");
        let length = 20 - rest.len();
        let (name, key) = match target.selector {
            Selector::All => (&b""[..], NameKey::All),
            Selector::Key(_) => (self.rules.strings.get(target.written), NameKey::Text),
            Selector::Regex(text) => (self.rules.strings.get(text), NameKey::Text),
        };
        let item = Item {
            var: target.var,
            name,
            key,
            value: &digits[..length],
        };
        self.inspect(link, matcher, item, cache);
    }

    fn values(&mut self, link: &Link, matcher: &Matcher, target: &Target, cache: &mut Cache) {
        self.each(target, |run, item| {
            run.is_excluded(link, item) || run.inspect(link, matcher, item, cache)
        });
    }

    /// Calls `take` for each value that the target selects, until it returns false.
    fn each(&mut self, target: &Target, mut take: impl FnMut(&mut Self, Item<'_>) -> bool) {
        let (var, selector) = (target.var, target.selector);
        if let Some(mut values) = self.body.request_values(self.view, var) {
            if let Selector::Key(key) = selector {
                values = values.with_key(key);
                let slot = match var {
                    Var::RequestHeaders | Var::RequestHeadersNames => Some(0),
                    Var::RequestCookies | Var::RequestCookiesNames => Some(1),
                    Var::Args | Var::ArgsNames => Some(2),
                    Var::ArgsGet | Var::ArgsGetNames => Some(3),
                    Var::ArgsPost | Var::ArgsPostNames => Some(4),
                    _ => None,
                };
                if let Some(slot) = slot.filter(|_| values.indexable()) {
                    // The callback needs the run, including when it stops early.
                    let mut index = mem::take(&mut self.exact_indexes[slot]);
                    let length = values.remaining();
                    if let Some(matching) = index.matching(&values, key) {
                        self.each_request(target, matching, take);
                    } else {
                        let selected = self.each_request(target, &mut values, take);
                        index.record_scan(length - values.remaining() - selected);
                    }
                    self.exact_indexes[slot] = index;
                    return;
                }
            }
            self.each_request(target, values, take);
            return;
        }
        let changes = matches!(
            var,
            Var::Tx
                | Var::MatchedVar
                | Var::MatchedVarName
                | Var::MatchedVars
                | Var::MatchedVarsNames
        );
        if !changes {
            let body = self.body;
            body.each(var, self.state.choice, |name, value| {
                let item = Item::text(var, name, value);
                !self.selects(selector, item) || take(self, item)
            });
            return;
        }
        // The actions of one value can change the others, but only for the next target.
        let mut copy = mem::take(&mut self.state.copy);
        copy.clear();
        self.copy(target, &mut copy);
        for index in 0..copy.len() {
            let Some((name, value)) = copy.get(index) else {
                break;
            };
            if !take(self, Item::text(var, name, value)) {
                break;
            }
        }
        self.state.copy = copy;
    }

    fn each_request(
        &mut self,
        target: &Target,
        values: impl IntoIterator<Item = Value<'r>>,
        mut take: impl FnMut(&mut Self, Item<'_>) -> bool,
    ) -> usize {
        let mut selected = 0;
        for value in values {
            selected += 1;
            let item = Item {
                var: target.var,
                name: value.name,
                key: NameKey::Request {
                    key: value.key,
                    id: value.id,
                },
                value: value.value,
            };
            if self.selects(target.selector, item) && !take(self, item) {
                break;
            }
        }
        selected
    }

    /// Copies the values that are selected, as far as the work limit allows.
    fn copy(&self, target: &Target, copy: &mut Pairs) {
        let (var, selector) = (target.var, target.selector);
        let state = &*self.state;
        let mut first = true;
        let mut push = |name: &[u8], value: &[u8]| {
            // Very many short ones have to count too.
            let look = name.len() + if first { 0 } else { FREE };
            first = false;
            if !state.work.charge(look) {
                return false;
            }
            if self.selects(selector, Item::text(var, name, value))
                && state.work.charge(value.len())
            {
                copy.push(&[name], value);
            }
            true
        };
        if var == Var::Tx {
            let vars = self.variables();
            if let Selector::Key(_) = selector {
                let name = self.rules.strings.get(target.written);
                if let Some(value) = state.tx.get(name, &vars) {
                    push(name, value);
                }
            } else {
                let _ = state.tx.iter(&vars).all(|(name, value)| push(name, value));
            }
        } else {
            state.matched.each(var, push);
        }
    }

    fn selects(&self, selector: Selector, item: Item<'_>) -> bool {
        match (selector, item.key) {
            (Selector::All, _) => true,
            (Selector::Key(key), NameKey::Request { key: number, .. }) => number == Some(key),
            (Selector::Key(key), NameKey::Text | NameKey::All) => {
                self.rules.keys.get(key).eq_ignore_ascii_case(item.name)
            }
            (Selector::Regex(text), _) => self.name_matches(text, item),
        }
    }

    fn name_matches(&self, expression: Id<Str>, item: Item<'_>) -> bool {
        let Some(regex) = self.program.key_regex(expression) else {
            return false;
        };
        if item.var == Var::Tx
            && let Some(known) = &regex.known
            && let Some(number) = self.program.key_number(item.name)
        {
            return known.binary_search(&number).is_ok();
        }
        self.state.work.charge(item.name.len()) && regex.pattern.is_match(item.name)
    }

    /// Whether the rule or `ctl` takes the value out. Also when that is not known, since
    /// there was too little work left to read the name.
    fn is_excluded(&self, link: &Link, item: Item<'_>) -> bool {
        let over = self.state.work.over.replace(false);
        let targets = self.rules.targets.get(link.exclusions).iter();
        let mut targets = targets.chain(&self.removed);
        let excluded =
            targets.any(|target| target.var == item.var && self.selects(target.selector, item));
        let unread = self.state.work.over.get();
        self.state.work.over.set(over || unread);
        excluded || unread
    }

    /// Transforms a value and gives it to the operator: the result, or with multiMatch
    /// the value itself and then every result that is different from the one before it.
    /// False when the link had enough matches before it: this value is not inspected.
    fn inspect(
        &mut self,
        link: &Link,
        matcher: &Matcher,
        item: Item<'_>,
        cache: &mut Cache,
    ) -> bool {
        if self.matches >= self.limits.matches {
            self.flag(Flag::MatchesLimit);
            return false;
        }
        let mut current = mem::take(&mut self.state.current);
        let mut next = mem::take(&mut self.state.next);
        let mut input = Input::Original;
        let mut whole = true;
        if link.multi_match {
            self.check(link, matcher, item);
        }
        let mut id = match item.key {
            NameKey::Request { id, .. } => Some(id),
            NameKey::Text | NameKey::All => None,
        };
        for &node in self.program.path(self.at) {
            let value = input.bytes(item.value, &current, cache);
            if !self.state.work.charge(value.len()) {
                whole = false;
                break;
            }
            // After the shared prefix, no descendant can be reused either.
            id = id.filter(|_| self.program.reuses_step(node, self.phase_bit));
            let key = id.map(|id| (id, node));
            let changed = match key.and_then(|key| cache.get(key)) {
                Some(Output::Same) => false,
                Some(Output::Changed(span)) => {
                    input = Input::Cached(span);
                    true
                }
                None => {
                    let step = self.program.steps()[node as usize - 1].transformation;
                    let changed =
                        step.apply_mapped(value, &mut next, self.rules.unicode_map.as_deref());
                    #[cfg(test)]
                    {
                        cache.applications += 1;
                    }
                    if let Some(key) = key {
                        cache.record(key, changed.then_some(&next));
                    }
                    if changed {
                        mem::swap(&mut current, &mut next);
                        input = Input::Scratch;
                    }
                    changed
                }
            };
            if changed && link.multi_match {
                if self.matches >= self.limits.matches {
                    self.flag(Flag::MatchesLimit);
                    break;
                }
                let value = input.bytes(item.value, &current, cache);
                self.check(link, matcher, Item { value, ..item });
            }
        }
        if whole && !link.multi_match {
            let value = input.bytes(item.value, &current, cache);
            self.check(link, matcher, Item { value, ..item });
        }
        self.state.current = current;
        self.state.next = next;
        true
    }

    /// Runs the operator on one value, and the actions that belong to a match.
    fn check(&mut self, link: &Link, matcher: &Matcher, item: Item<'_>) {
        if !self.state.work.charge(item.value.len()) {
            return;
        }
        let mut captured = false;
        let matched = match matcher {
            Matcher::Compiled(operator) => {
                let state = &mut *self.state;
                let captures = link.capture.then_some(&mut state.captures);
                let outcome = operator.call(item.value, captures);
                if outcome.incomplete && !outcome.matched {
                    self.set_incomplete();
                    return;
                }
                captured = outcome.matched && link.capture;
                outcome.matched
            }
            Matcher::Late {
                comparison,
                argument,
            } => {
                let State {
                    tx,
                    text,
                    choice,
                    matched,
                    work,
                    ..
                } = &mut *self.state;
                let vars = MacroVariables::new(self.view, self.body, *choice, matched, work);
                let copies = self.rules.texts.get(*argument).len() > 1;
                let Some(resolved) = vars.resolve(tx, self.rules, *argument, copies) else {
                    return;
                };
                let argument = tx.render(self.rules, resolved, &vars, text);
                let fits = work.charge(argument.len());
                let matched = fits && comparison.matches(argument, item.value);
                if !fits {
                    return;
                }
                matched
            }
        };
        let counts = matched != link.negated;
        // MATCHED_VARS gets a copy of both. Without it the match changes nothing.
        if counts
            && !(self.state.work.charge(item.name.len())
                && self.state.work.charge(item.value.len()))
        {
            return;
        }
        // With "!" the captures of a match stay too.
        if captured {
            let state = &mut *self.state;
            state.tx.capture(&state.captures, item.value, None);
        }
        if !counts {
            return;
        }
        self.matches += 1;
        let all = matches!(item.key, NameKey::All);
        let name = full_name(item.var, (!all).then_some(item.name));
        let limit = self.limits.matched;
        if !self.state.matched.push(&name, item.value, limit) {
            self.flag(Flag::MatchedVarsLimit);
        }
        self.set_vars();
    }

    /// Without enough work left, a variable keeps the value that it had.
    fn set_vars(&mut self) {
        let State {
            tx,
            choice,
            matched,
            work,
            ..
        } = &mut *self.state;
        let vars = MacroVariables::new(self.view, self.body, *choice, matched, work);
        for &(name, value) in &self.program.effects(self.at).setvars {
            tx.set_var_metered(self.rules, name, value, &vars);
        }
    }

    fn ctl(&mut self, ctl: Ctl) {
        let state = &mut *self.state;
        match ctl {
            Ctl::RemoveRules(rules) => {
                state.removed_rules.resize(self.rules.len().div_ceil(64), 0);
                for &rule in self.rules.indexes.get(rules) {
                    state.removed_rules[rule as usize / 64] |= 1 << (rule % 64);
                }
            }
            Ctl::RemoveTarget { links, target } => {
                if !state.removed_targets.contains(&(links, target)) {
                    state.removed_targets.push((links, target));
                }
            }
            Ctl::BodyProcessor(processor) => state.choice.set(processor),
            Ctl::RuleEngine(mode) => state.mode = mode,
            Ctl::Other { .. } => {}
        }
    }

    fn disrupt(&mut self, action: Disruptive) {
        let state = &mut *self.state;
        match action {
            Disruptive::Pass => state.answer = Answer::NONE,
            Disruptive::Deny => state.answer.deny(false),
            Disruptive::Drop => state.answer.deny(true),
            Disruptive::Allow(allow) => state.allow = Some(allow),
            Disruptive::Redirect(address) => state.answer.redirect(address, state.choice),
        }
    }

    /// Makes the answer the decision, for the rule that starts at this link. That happens
    /// once in a request, so the address is not counted as work.
    fn decide(&mut self) {
        let answer = self.state.answer;
        let redirect = answer.redirect.map(|(address, choice)| {
            let mut buffer = mem::take(&mut self.state.text);
            let vars = Variables {
                choice,
                ..self.variables()
            };
            let whole = self
                .state
                .tx
                .expand(self.rules, address, &vars, &mut buffer);
            // 3.0.19 ends it at the first NUL.
            let end = memchr::memchr(0, whole).unwrap_or(whole.len());
            let address = whole[..end].into();
            self.state.text = buffer;
            address
        });
        self.state.decision = Some(Decision {
            status: answer.status,
            redirect,
            drop: answer.drop,
            link: self.at,
            id: self.rules.meta[self.at].id,
        });
    }

    fn report(&mut self, msg: Option<Id<Text>>, logdata: Option<Id<Text>>) {
        if !self.has_room() {
            return;
        }
        let meta = &self.rules.meta[self.at];
        let message = Message {
            link: self.at,
            id: meta.id,
            log: meta.log,
            msg: self.text(msg),
            logdata: self.text(logdata),
        };
        self.state.report.push(Event::Rule(message));
    }

    /// Whether one more event can be kept, apart from the first of each flag.
    fn has_room(&mut self) -> bool {
        let room = self.state.report.events().len() < self.limits.events;
        if !room {
            self.flag(Flag::EventsLimit);
        }
        room
    }

    /// Not counted as work: the limit of the events keeps the number of texts small.
    fn text(&mut self, text: Option<Id<Text>>) -> Box<[u8]> {
        let Some(text) = text else {
            return Box::default();
        };
        let mut buffer = mem::take(&mut self.state.text);
        let vars = self.variables();
        let whole = self.state.tx.expand(self.rules, text, &vars, &mut buffer);
        let kept = whole.get(..self.limits.text);
        let cut = kept.is_some_and(|kept| kept.len() < whole.len());
        let kept = kept.unwrap_or(whole).into();
        self.state.text = buffer;
        if cut {
            self.flag(Flag::TextLimit);
        }
        kept
    }

    fn variables(&self) -> Variables<'_> {
        Variables {
            view: self.view,
            body: self.body,
            choice: self.state.choice,
            matched: &self.state.matched,
        }
    }

    /// Every link says it once.
    fn set_incomplete(&mut self) {
        if mem::replace(&mut self.incomplete, true) {
            return;
        }
        let flag = Flag::Incomplete;
        if self.state.report.has(flag) && self.has_room() {
            let link = Some(self.at);
            self.state.report.push(Event::Flag { flag, link });
        }
        self.flag(flag);
    }

    fn flag(&mut self, flag: Flag) {
        self.state.flag(flag, Some(self.at));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{Head, Names};
    use crate::seclang::{MemoryLoader, Source, Support, load};
    use crate::transaction::variables::NoVariables;
    use std::collections::BTreeMap;

    thread_local! {
        pub(super) static MACRO_WALKS: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn deferred_comparison_renders_captured_and_request_values() {
        let program = program(
            r#"SecRule ARGS:source "@rx ^(first)$" "id:1,phase:1,pass,nolog,capture"
SecRule ARGS:value "@streq %{TX.1}:%{ARGS.second}:%{ARGS.third}" "id:2,phase:1,pass,nolog,setvar:tx.found=1""#,
        );
        let state = evaluate(
            &program,
            b"/?source=first&second=middle&third=last&value=first:middle:last",
            &Limits::default(),
            &mut Cache::new(0),
        );
        assert_eq!(state.tx.get(b"1", &NoVariables), Some(&b"first"[..]));
        assert_eq!(state.tx.get(b"found", &NoVariables), Some(&b"1"[..]));
    }

    #[test]
    fn synthetic_kept_capture_expands_via_transaction_variables() {
        let program = program(
            r#"SecRule ARGS:source "@rx ^(.*)$" "id:1,phase:1,pass,nolog,capture"
SecRule ARGS:value "@streq [%{TX.1}]" "id:2,phase:1,pass,nolog""#,
        );
        let limits = Limits::default();
        let request = request(&program, b"/?source=abcdefghijklmnopqrstuvwxyz", &limits);
        let body = Body::default();
        let matched = Matched::default();
        let work = Work {
            left: Cell::new(limits.work),
            over: Cell::new(false),
        };
        let vars =
            MacroVariables::new(request.view(b""), &body, Choice::new(None), &matched, &work);
        let value = b"abcdefghijklmnopqrstuvwxyz";
        let mut captures = Captures::new();
        let Some(Matcher::Compiled(operator)) = program.matcher(0) else {
            panic!("compiled capture")
        };
        assert!(operator.call(value, Some(&mut captures)).matched);
        let mut tx = Tx::new(limits.tx);
        tx.capture(&captures, value, Some(0));
        let Some(Matcher::Late { argument, .. }) = program.matcher(1) else {
            panic!("late comparison")
        };
        let resolved = vars.resolve(&tx, program.rules(), *argument, true).unwrap();
        let mut buffer = Vec::new();
        // Transaction variables currently keep no capture backing store.
        assert_eq!(
            tx.render(program.rules(), resolved, &vars, &mut buffer),
            b"[]"
        );
    }

    #[test]
    fn macro_expansion_reuses_one_collection_walk() {
        let limits = Limits::default();
        for (argument, target) in [
            (
                "%{ARGS.want}",
                &b"/?v=first&padding=other&want=first&want=last"[..],
            ),
            (
                "%{ARGS.want}:%{ARGS.want}",
                &b"/?v=first:first&padding=other&want=first&want=last"[..],
            ),
            ("%{ARGS.want}:%{ARGS.want}", &b"/?v=:&padding=other"[..]),
        ] {
            let program = program(&format!(
                r#"SecRule ARGS:v "@streq {argument}" "id:1,phase:1,pass,nolog,setvar:tx.found=1""#
            ));
            MACRO_WALKS.set(0);
            let state = evaluate(&program, target, &limits, &mut Cache::new(0));
            assert_eq!(state.tx.get(b"found", &NoVariables), Some(&b"1"[..]));
            assert_eq!(MACRO_WALKS.get(), 1, "collection walks for {argument}");
        }
    }

    #[test]
    fn macro_expansion_walks_each_setvar_text_once() {
        let program = program(
            r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.%{ARGS.key}=%{ARGS.want}:%{ARGS.want}""#,
        );
        let target = b"/?key=result&want=first&want=second";
        MACRO_WALKS.set(0);
        let state = evaluate(&program, target, &Limits::default(), &mut Cache::new(0));
        assert_eq!(
            state.tx.get(b"result", &NoVariables),
            Some(&b"first:first"[..])
        );
        assert_eq!(MACRO_WALKS.get(), 2, "collection walks for dynamic setvar");
    }

    fn program(rules: &str) -> Program {
        let loaded = load(
            Source {
                name: "cache.conf".into(),
                bytes: rules.as_bytes().into(),
            },
            &MemoryLoader::default(),
            &Support::crs(),
            &crate::seclang::Limits::default(),
        )
        .unwrap();
        assert_eq!(
            loaded.report.skipped_rules(),
            0,
            "{:?}",
            loaded.report.skips
        );
        let program = Program::new(loaded.rules);
        assert!(program.refused().is_empty(), "{:?}", program.refused());
        program
    }

    fn request(program: &Program, target: &[u8], limits: &Limits) -> Request {
        let head = Head {
            method: b"GET",
            target,
            protocol: b"HTTP/1.1",
            remote_addr: b"192.0.2.1",
            unique_id: b"id",
        };
        Request::new(&head, [], &Names::new(program.rules()), &limits.request)
    }

    fn evaluate(program: &Program, target: &[u8], limits: &Limits, cache: &mut Cache) -> State {
        let request = request(program, target, limits);
        let mut state = State::new(limits, Choice::new(None), program.rules().mode);
        Run::new(program, limits, &request, &Body::default(), &mut state).phase(1, cache);
        state
    }

    fn same_results(a: &State, b: &State) {
        let tx = |state: &State| {
            state
                .tx
                .iter(&NoVariables)
                .map(|(name, value)| (name.to_vec(), value.to_vec()))
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(a.report.events(), b.report.events());
        assert_eq!(a.decision, b.decision);
        assert_eq!(tx(a), tx(b));
        assert_eq!(a.work.left.get(), b.work.left.get());
        assert_eq!(a.work.over.get(), b.work.over.get());
    }

    #[test]
    fn transform_cache_replays_checkpoints_and_uses_fewer_applications() {
        let program = program(
            r#"SecRule ARGS:v "@rx (?s)^(.*)$" "id:1,phase:1,pass,log,t:lowercase,t:removeNulls,multiMatch,capture,logdata:%{tx.1},setvar:tx.order=%{tx.order}[%{MATCHED_VAR}]"
SecRule ARGS_GET:v "@rx (?s)^(.*)$" "id:2,phase:1,pass,log,t:lowercase,t:removeNulls,multiMatch,capture,logdata:%{tx.1},setvar:tx.order=%{tx.order}[%{MATCHED_VAR}]"
SecRule ARGS:v "@streq ab" "id:3,phase:1,pass,log,t:lowercase,t:removeWhitespace"
SecRule ARGS_NAMES:v "@streq v" "id:4,phase:1,pass,log,t:lowercase,setvar:tx.names=+1"
SecAction "id:5,phase:1,pass,nolog,setvar:tx.x=FIRST"
SecRule TX:x "@streq first" "id:6,phase:1,pass,log,t:lowercase,setvar:tx.x=SECOND,chain"
    SecRule MATCHED_VAR "@streq first" "t:lowercase"
SecRule TX:x "@streq second" "id:7,phase:1,pass,log,t:lowercase"
SecRule &ARGS:v "@eq 4" "id:8,phase:1,pass,log,t:lowercase"
"#,
        );
        let target = b"/?v=A+B&v=a&v=%00&v=B";
        for matches in [1000, 2] {
            let limits = Limits {
                matches,
                ..Limits::default()
            };
            let mut off = Cache::new(0);
            let mut full = Cache::new(512);
            let mut on = Cache::default();
            let expected = evaluate(&program, target, &limits, &mut off);
            let hit = evaluate(&program, target, &limits, &mut on);
            let saturated = evaluate(&program, target, &limits, &mut full);
            same_results(&expected, &hit);
            same_results(&expected, &saturated);
            assert_eq!(off.heap_bytes(), 0);
            assert!(full.heap_bytes() <= 512);
            assert!(
                on.applications < off.applications,
                "shared prefixes must reduce transform applications: {} vs {}",
                on.applications,
                off.applications
            );
            if matches == 1000 {
                assert_eq!((off.applications, on.applications), (32, 20));
                assert!(
                    on.applications < full.applications && full.applications < off.applications
                );
                eprintln!(
                    "transform applications off/full/hit: {}/{}/{}",
                    off.applications, full.applications, on.applications
                );
                assert_eq!(
                    hit.tx.get(b"order", &NoVariables),
                    Some(&b"[A B][a b][a][\0][][B][b][A B][a b][a][\0][][B][b]"[..])
                );
                assert_eq!(hit.tx.get(b"names", &NoVariables), Some(&b"4"[..]));
                assert_eq!(hit.tx.get(b"x", &NoVariables), Some(&b"SECOND"[..]));
                let ids: Vec<_> = hit
                    .report
                    .events()
                    .iter()
                    .filter_map(|event| match event {
                        Event::Rule(message) => Some(message.id),
                        Event::Flag { .. } => None,
                    })
                    .collect();
                assert_eq!(ids, [1, 2, 3, 4, 6, 7, 8]);
            } else {
                assert!(hit.report.has(Flag::MatchesLimit));
            }
        }
    }

    #[test]
    fn transform_cache_charges_each_step_at_work_boundaries() {
        let program = program(
            r#"SecRule ARGS:v "@rx ^a+$" "id:1,phase:1,pass,log,t:lowercase"
SecRule ARGS:v "@rx ^a+$" "id:2,phase:1,pass,log,t:lowercase"
"#,
        );
        let mut target = b"/?v=".to_vec();
        target.extend_from_slice(&[b'A'; 65]);
        // Each matching rule needs 65 each for its transform, operator and matched value.
        for work in [194, 195, 259, 260, 324, 325, 389, 390] {
            let limits = Limits {
                work,
                ..Limits::default()
            };
            let mut off = Cache::new(0);
            let mut on = Cache::default();
            let expected = evaluate(&program, &target, &limits, &mut off);
            let hit = evaluate(&program, &target, &limits, &mut on);
            same_results(&expected, &hit);
            assert_eq!(hit.report.has(Flag::WorkLimit), work < 390, "{work}");
            let matched = hit
                .report
                .events()
                .iter()
                .filter(|event| matches!(event, Event::Rule(_)))
                .count();
            assert_eq!(
                matched,
                usize::from(work >= 195) + usize::from(work >= 390),
                "{work}"
            );
            assert_eq!(on.applications, 1, "{work}");
            assert_eq!(off.applications, 1 + usize::from(work >= 260), "{work}");
        }
    }

    #[test]
    fn transform_cache_caps_allocated_bytes_and_keeps_prior_results() {
        let program = program("");
        let request = request(&program, b"/?v=a", &Limits::default());
        let id = request
            .view(&[])
            .values(Var::Args)
            .unwrap()
            .next()
            .unwrap()
            .id;
        let mut cache = Cache::default();
        let mib = 1 << 20;
        let bytes = vec![b'a'; mib];
        cache.record((id, 1), Some(&bytes));
        cache.record((id, 2), Some(&bytes));
        assert!(cache.heap_bytes() > 2 * mib);
        cache.record((id, 3), Some(&bytes));
        assert!(cache.get((id, 3)).is_none());
        let Some(Output::Changed(span)) = cache.get((id, 1)) else {
            panic!("the first cache entry must survive a full cache");
        };
        assert_eq!(cache.bytes(span), &bytes);
        // Keep adding zero-output entries until the table also reaches its limit.
        let mut node = 4;
        loop {
            assert!(node < 1 << 20);
            cache.record((id, node), None);
            if cache.get((id, node)).is_none() {
                break;
            }
            node += 1;
        }
        assert!(cache.heap_bytes() < cache.peak_bytes);
        assert!(cache.peak_bytes <= 4 * mib);
        eprintln!(
            "cache retained/peak bytes: {}/{}",
            cache.heap_bytes(),
            cache.peak_bytes
        );
        assert!(matches!(cache.get((id, node - 1)), Some(Output::Same)));
        assert_eq!(cache.bytes(span), &bytes);
    }

    #[test]
    fn transform_cache_single_use_keeps_the_two_scratch_buffers() {
        let program = program(
            r#"SecRule ARGS:v "@streq ab" "id:1,phase:1,pass,log,t:lowercase,t:removeWhitespace"
SecRule ARGS:v "@streq ab" "id:2,phase:2,pass,log,t:lowercase,t:removeWhitespace"
"#,
        );
        let mut off = Cache::new(0);
        let mut on = Cache::default();
        let limits = Limits::default();
        let expected = evaluate(&program, b"/?v=A+B", &limits, &mut off);
        let actual = evaluate(&program, b"/?v=A+B", &limits, &mut on);
        same_results(&expected, &actual);
        assert_eq!(on.applications, 2);
        assert_eq!(on.applications, off.applications);
        assert_eq!(on.heap_bytes(), 0);
        assert_eq!(actual.current.capacity(), expected.current.capacity());
        assert_eq!(actual.next.capacity(), expected.next.capacity());
    }

    #[cfg(coverage)]
    mod cache_alloc {
        use super::*;
        use cache_test_allocator::observe;
        use std::alloc::Layout;

        #[derive(Clone, Copy, Debug)]
        enum Reserve {
            Table,
            Bytes,
        }

        fn check_reserve(reserve: Reserve, fail_once: bool) {
            let program = super::program(
                r#"SecRule ARGS:v "@streq alpha" "id:1,phase:1,pass,log,t:lowercase,setvar:tx.seen=%{MATCHED_VAR}"
    SecRule ARGS:v "@streq alpha" "id:2,phase:1,pass,log,t:lowercase""#,
            );
            let limits = Limits::default();
            let request = super::request(&program, b"/?v=ALPHA", &limits);
            let id = request
                .view(&[])
                .values(Var::Args)
                .unwrap()
                .next()
                .unwrap()
                .id;
            let &[node] = program.path(0) else {
                panic!("the first rule must have one transform");
            };
            assert!(program.reuses_step(node, 1));
            let key = (id, node);
            let sentinel = (id, 0);
            let mut cache = Cache::default();
            let expected_layout = match reserve {
                Reserve::Table => {
                    // An unchanged value with an empty cache reserves only the initial table.
                    let mut calibration = Cache::default();
                    let observed = observe(None, false, || calibration.record(sentinel, None));
                    assert_eq!(observed.attempts, 1, "initial table allocation");
                    assert!(matches!(calibration.get(sentinel), Some(Output::Same)));
                    let layout = observed.last.unwrap();
                    assert_eq!(layout.size(), calibration.heap_bytes());
                    assert_eq!(cache.heap_bytes(), 0);
                    layout
                }
                Reserve::Bytes => {
                    // Keep one entry in the existing table while the byte arena is still empty.
                    cache.record(sentinel, None);
                    assert!(matches!(cache.get(sentinel), Some(Output::Same)));
                    Layout::from_size_align(256, align_of::<u8>()).unwrap()
                }
            };
            let initial_heap = cache.heap_bytes();
            let mut state = State::new(&limits, Choice::new(None), program.rules().mode);
            // Allocate scratch before arming the allocator for cache growth.
            state.next.reserve_exact(5);
            let body = Body::default();
            let mut run = Run::new(&program, &limits, &request, &body, &mut state);
            run.phase_bit = 1;
            let observed = observe(Some(expected_layout), fail_once, || {
                run.rule(0, &mut cache);
            });

            assert_eq!(
                state.tx.get(b"seen", &NoVariables),
                Some(&b"alpha"[..]),
                "the rule must match the transformed scratch value and store it in TX.seen"
            );
            assert!(matches!(state.report.events(), [Event::Rule(message)] if message.id == 1));
            assert_eq!(state.current, b"alpha");
            assert_eq!(cache.applications, 1);
            if fail_once {
                assert!(
                    cache.get(key).is_none(),
                    "failed reserve must not create a cache entry"
                );
                assert_eq!(
                    cache.heap_bytes(),
                    initial_heap,
                    "failed reserve must not grow the cache"
                );
            } else {
                let Some(Output::Changed(span)) = cache.get(key) else {
                    panic!("successful reserve must cache the transformed bytes");
                };
                assert_eq!(cache.bytes(span), b"alpha");
                let use_bytes = if matches!(reserve, Reserve::Table) {
                    256
                } else {
                    0
                };
                assert_eq!(
                    cache.heap_bytes() - initial_heap,
                    expected_layout.size() + use_bytes
                );
            }
            if matches!(reserve, Reserve::Bytes) {
                assert!(matches!(cache.get(sentinel), Some(Output::Same)));
            }
            assert_eq!(
                observed.last,
                Some(expected_layout),
                "selected reserve layout"
            );
            assert_eq!(observed.attempts, 1, "selected reserve attempts");
            assert_eq!(
                observed.failures,
                usize::from(fail_once),
                "selected reserve failures"
            );
            eprintln!(
                "{reserve:?}: {expected_layout:?}, attempts={}, failures={}",
                observed.attempts, observed.failures
            );
        }

        #[test]
        #[ignore = "run in an isolated process by CI coverage"]
        fn table_reserve_succeeds() {
            check_reserve(Reserve::Table, false);
        }

        #[test]
        #[ignore = "run in an isolated process by CI coverage"]
        fn table_reserve_fails() {
            check_reserve(Reserve::Table, true);
        }

        #[test]
        #[ignore = "run in an isolated process by CI coverage"]
        fn byte_reserve_succeeds() {
            check_reserve(Reserve::Bytes, false);
        }

        #[test]
        #[ignore = "run in an isolated process by CI coverage"]
        fn byte_reserve_fails() {
            check_reserve(Reserve::Bytes, true);
        }
    }
}
