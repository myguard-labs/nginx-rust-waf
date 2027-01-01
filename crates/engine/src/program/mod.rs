// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What is prepared once for a rule set, before the first request: compiled operators and
//! key expressions, the transformations as a tree and the names of the keys. A [`Program`]
//! is only read afterwards, so all requests share it. No pattern is compiled later: a
//! `@rx` with a macro in it is refused here.

mod names;
mod tree;

use std::fmt;
use std::sync::Arc;

use ahash::AHashMap as HashMap;

use crate::operators::{Comparison, KeyPattern, Operator, Options};
use crate::seclang::{
    Assign, Ctl, Disruptive, Effect, Id, Link, Name, Op, RuleSet, Selector, Str, Text, TxName, Var,
    printable,
};

pub use tree::Step;

use names::Names;
use tree::Tree;

/// The operator of a link.
// Not boxed: there are few of them, and most are `Compiled`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Matcher {
    /// Compiled when the rules loaded.
    Compiled(Operator),
    /// The argument has macros: expand it, then compare. This needs no compiling.
    Late {
        comparison: Comparison,
        argument: Id<Text>,
    },
}

/// A regular expression that selects keys, as in `TX:/^score_/`.
#[derive(Debug)]
pub struct KeyRegex {
    pub pattern: KeyPattern,
    /// The numbers of the known key names that it selects, rising. A name that a macro
    /// builds during a request has no number unless it is a known one: ask
    /// [`KeyRegex::pattern`] about those. `None` when that has to be asked for every
    /// name: no `TX` variable of a rule that runs uses the expression, or [`MAX_KNOWN`]
    /// was reached.
    pub known: Option<Box<[u32]>>,
}

/// The bytes of key names that are matched for [`KeyRegex::known`], over all expressions
/// and with 4 more for each name. That bounds the time and the memory: both grow with the
/// expressions times the names. The CRS needs less than a hundredth.
const MAX_KNOWN: usize = 16 << 20;

/// What a link does when it matches, in the order in which it runs. Both lists are also in
/// `RuleSet::effects`, with what only a table of the caller allows.
#[derive(Debug, Default)]
pub struct Effects {
    /// Run for every value that matches.
    pub setvars: Box<[(TxName, Assign)]>,
    /// Run once, when the whole chain has matched, the last link first. See
    /// [`Effect`] for the order.
    pub finals: Box<[Final]>,
}

/// One of [`Effects::finals`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Final {
    Ctl(Ctl),
    /// `status`, in every mode.
    Status(u16),
    /// Only when the mode is `On` at this moment: an earlier `Ctl` in the list counts.
    Disrupt(Disruptive),
}

/// A rule that was switched off with its whole chain, because a part of it cannot run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The file and line of the link with the problem.
    pub file: Box<str>,
    pub line: u32,
    /// The id of the rule, 0 without one.
    pub id: u64,
    /// The number of links of the chain.
    pub links: usize,
    /// Shared by all rules with the same operator or key expression.
    pub reason: Arc<str>,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Names and patterns come from the rule files: keep it one printable line.
        let file = printable(&self.file);
        write!(f, "{file}:{}: ", self.line)?;
        match self.id {
            0 => f.write_str("rule without id")?,
            id => write!(f, "rule {id}")?,
        }
        write!(f, " skipped: {}", printable(&self.reason))
    }
}

/// A rule set that is ready to run.
#[derive(Debug)]
pub struct Program {
    rules: RuleSet,
    /// Per rule.
    runs: Box<[bool]>,
    refused: Box<[Refused]>,
    matchers: Box<[Matcher]>,
    /// Per link, an index in `matchers`.
    matcher_of: Box<[Option<u32>]>,
    tree: Tree,
    names: Names,
    regexes: Box<[KeyRegex]>,
    /// Per text in `RuleSet::strings`, an index in `regexes`.
    regex_of: HashMap<usize, u32>,
    /// Per list in `RuleSet::effects`.
    effects: Box<[Effects]>,
}

impl Program {
    /// Prepares a rule set. A rule that cannot run is switched off and listed in
    /// [`Program::refused`]; log each of them.
    #[must_use]
    pub fn new(rules: RuleSet) -> Self {
        let mut build = Build::default();
        let mut runs = vec![true; rules.len()];
        let mut matcher_of = vec![None; rules.links.len()];
        let mut refused = Vec::new();
        for (rule, runs) in runs.iter_mut().enumerate() {
            let links = rules.rule(rule);
            for link in links.clone() {
                match build.link(&rules, &rules.links[link]) {
                    Ok(matcher) => matcher_of[link] = matcher,
                    Err(reason) => {
                        let meta = &rules.meta[link];
                        refused.push(Refused {
                            file: rules.files[meta.file as usize].clone(),
                            line: meta.line,
                            id: rules.meta[links.start].id,
                            links: links.len(),
                            reason,
                        });
                        *runs = false;
                        break;
                    }
                }
            }
        }

        let mut tree = Tree::new(rules.transforms.len());
        let first = rules.phase(1);
        let second = rules.phase(2);
        for (rule, _) in runs.iter().enumerate().filter(|&(_, &runs)| runs) {
            let phase = u8::from(first.contains(&rule)) | (u8::from(second.contains(&rule)) << 1);
            for link in &rules.links[rules.rule(rule)] {
                let chain = link.transforms;
                // Checked by `Build::link`.
                tree.add(chain.index(), rules.transforms.get(chain), phase);
                build.mark_tx(&rules, link);
            }
        }

        let names = Names::new(&rules.keys);
        let all_names = rules.keys.heap_size();
        let mut left = MAX_KNOWN;
        for regex in build.regexes.iter_mut().filter(|r| r.known.is_some()) {
            regex.known = left.checked_sub(all_names).map(|rest| {
                left = rest;
                (0_u32..)
                    .zip(rules.keys.iter())
                    .filter(|(_, name)| regex.pattern.is_match(name))
                    .map(|(number, _)| number)
                    .collect()
            });
        }

        let regex_of = build.regex_of.into_iter();
        let regex_of = regex_of.filter_map(|(text, index)| Some((text, index.ok()?)));
        let effects = rules.effects.iter().map(split).collect();
        Self {
            runs: runs.into(),
            refused: refused.into(),
            matchers: build.matchers.into(),
            matcher_of: matcher_of.into(),
            tree: tree.finish(),
            names,
            regexes: build.regexes.into(),
            regex_of: regex_of.collect(),
            effects,
            rules,
        }
    }

    #[must_use]
    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Whether a rule, by index in `RuleSet`, is to be run. Ask this first: the other
    /// answers about a rule that was switched off mean nothing.
    ///
    /// # Panics
    ///
    /// When there is no such rule.
    #[must_use]
    pub fn runs(&self, rule: usize) -> bool {
        self.runs[rule]
    }

    #[must_use]
    pub fn refused(&self) -> &[Refused] {
        &self.refused
    }

    /// The operator of a link, by index in `RuleSet::links`. `None` for a `SecAction`,
    /// which always matches. Negation is the caller's business.
    ///
    /// # Panics
    ///
    /// When there is no such link.
    #[must_use]
    pub fn matcher(&self, link: usize) -> Option<&Matcher> {
        self.matcher_of[link].map(|index| &self.matchers[index as usize])
    }

    /// The compiled operators: one for equal ones.
    #[must_use]
    pub fn matchers(&self) -> &[Matcher] {
        &self.matchers
    }

    /// The nodes of the transformation tree that a link's value goes through, in order.
    /// Empty for a link without transformations. Node 0 is the value itself.
    ///
    /// # Panics
    ///
    /// When there is no such link.
    #[must_use]
    pub fn path(&self, link: usize) -> &[u32] {
        self.tree.path(self.rules.links[link].transforms.index())
    }

    /// Whether multiple links in this request phase use the node.
    pub(crate) fn reuses_step(&self, node: u32, phase: u8) -> bool {
        self.tree.reused(node, phase)
    }

    /// The steps of the tree. Node `n` is `steps()[n - 1]`, and its parent has a lower
    /// number.
    #[must_use]
    pub fn steps(&self) -> &[Step] {
        self.tree.steps()
    }

    /// The number of a key name, in any case: the number that `Selector::Key` and
    /// `TxName::Fixed` have as [`Id::index`]. `None` for a name that no rule uses.
    #[must_use]
    pub fn key_number(&self, name: &[u8]) -> Option<u32> {
        self.names.get(name)
    }

    /// The expression of a `Selector::Regex`. `None` only for one that no rule which runs
    /// uses.
    #[must_use]
    pub fn key_regex(&self, expression: Id<Str>) -> Option<&KeyRegex> {
        let index = *self.regex_of.get(&expression.index())?;
        Some(&self.regexes[index as usize])
    }

    /// What a link does when it matches.
    ///
    /// # Panics
    ///
    /// When there is no such link.
    #[must_use]
    pub fn effects(&self, link: usize) -> &Effects {
        &self.effects[self.rules.links[link].effects.index()]
    }
}

fn split(list: &[Effect]) -> Effects {
    let setvars = list.iter().filter_map(|effect| match *effect {
        Effect::SetVar { name, value } => Some((name, value)),
        _ => None,
    });
    let finals = list.iter().filter_map(|effect| match *effect {
        Effect::Ctl(ctl) => Some(Final::Ctl(ctl)),
        Effect::Status(status) => Some(Final::Status(status)),
        Effect::Disrupt(action) => Some(Final::Disrupt(action)),
        Effect::SetVar { .. } | Effect::Other { .. } => None,
    });
    Effects {
        setvars: setvars.collect(),
        finals: finals.collect(),
    }
}

/// What is shared between the links while they are prepared.
#[derive(Default)]
struct Build {
    matchers: Vec<Matcher>,
    /// By operator, and whether it is negated where that changes what is compiled. A
    /// refusal is kept too.
    known: HashMap<(u32, bool), Result<u32, Arc<str>>>,
    regexes: Vec<KeyRegex>,
    /// By text in `RuleSet::strings`. A refusal is kept too: an update can give the same
    /// expression to every rule, and one that is too large takes milliseconds to refuse.
    regex_of: HashMap<usize, Result<u32, Arc<str>>>,
}

impl Build {
    /// Everything that one link needs, and its matcher.
    fn link(&mut self, rules: &RuleSet, link: &Link) -> Result<Option<u32>, Arc<str>> {
        for list in [link.targets, link.exclusions] {
            for target in rules.targets.get(list) {
                if let Selector::Regex(expression) = target.selector {
                    self.regex(rules, expression)?;
                }
            }
        }
        let mut steps = rules.transforms.get(link.transforms).iter();
        if let Some(step) = steps.find(|&&step| tree::transformation(step).is_none()) {
            let name = step.name();
            return Err(format!("transformation {name} is not available").into());
        }
        let Some(number) = link.operator else {
            return Ok(None);
        };
        let negated = link.negated && rules.operators[number as usize].op == Op::IpMatch;
        if let Some(found) = self.known.get(&(number, negated)) {
            return found.clone().map(Some);
        }
        let found = compile(rules, number, negated).map(|matcher| {
            let index = self.matchers.len();
            self.matchers.push(matcher);
            index32(index)
        });
        self.known.insert((number, negated), found.clone());
        found.map(Some)
    }

    /// Notes which expressions need [`KeyRegex::known`]: only those of rules that run,
    /// so that the others do not use up its limit. The names are filled in later.
    fn mark_tx(&mut self, rules: &RuleSet, link: &Link) {
        for list in [link.targets, link.exclusions] {
            for target in rules.targets.get(list) {
                if let (Var::Tx, Selector::Regex(expression)) = (target.var, target.selector)
                    && let Some(&Ok(index)) = self.regex_of.get(&expression.index())
                {
                    self.regexes[index as usize].known = Some(Box::default());
                }
            }
        }
    }

    fn regex(&mut self, rules: &RuleSet, expression: Id<Str>) -> Result<u32, Arc<str>> {
        if let Some(found) = self.regex_of.get(&expression.index()) {
            return found.clone();
        }
        let text = rules.strings.get(expression);
        let found = match KeyPattern::compile(text) {
            Ok(pattern) => {
                self.regexes.push(KeyRegex {
                    pattern,
                    known: None,
                });
                Ok(index32(self.regexes.len() - 1))
            }
            Err(error) => Err(format!("key /{}/: {error}", start(text)).into()),
        };
        self.regex_of.insert(expression.index(), found.clone());
        found
    }
}

/// The start of a text for a message, which can be repeated for every rule.
fn start(text: &[u8]) -> String {
    const MAX: usize = 80;
    match text.get(..MAX) {
        Some(start) if text.len() > MAX => format!("{}...", start.escape_ascii()),
        _ => text.escape_ascii().to_string(),
    }
}

/// The loader's limits keep every count far below this.
fn index32(index: usize) -> u32 {
    u32::try_from(index).unwrap_or(u32::MAX)
}

fn compile(rules: &RuleSet, number: u32, negated: bool) -> Result<Matcher, Arc<str>> {
    let operator = &rules.operators[number as usize];
    let name = operator.op.name();
    let refused = |error: &dyn fmt::Display| format!("@{name}: {error}").into();
    if let Some(argument) = operator.macros {
        // A pattern would have to be compiled for every request.
        let comparison = Comparison::from_name(name)
            .ok_or_else(|| refused(&"a macro in the argument is not supported"))?;
        return Ok(Matcher::Late {
            comparison,
            argument,
        });
    }
    let mut argument = rules.strings.get(operator.argument);
    let mut data: Vec<(&str, &[u8])> = Vec::new();
    // The loader read one file per name of `@pmFromFile`, and otherwise the one file that
    // the whole argument names.
    if let Some(list) = operator.data
        && let Ok(names) = std::str::from_utf8(argument)
    {
        let names = names.trim();
        argument = names.as_bytes();
        let files = rules.indexes.get(list);
        let bytes = files.iter().map(|&file| &*rules.data[file as usize].bytes);
        if operator.op == Op::PmFromFile {
            let names = names.split(' ').filter(|name| !name.is_empty());
            data.extend(names.zip(bytes));
        } else {
            data.extend(std::iter::once(names).zip(bytes));
        }
    }
    let options = Options {
        negated,
        ..Options::default()
    };
    Operator::compile(name, argument, &data, options)
        .map(Matcher::Compiled)
        .map_err(|error| refused(&error))
}

// All requests share it.
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Program>();
};
