// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Puts the rules in the order in which they run, applies removals and updates, and turns
//! names into positions.

use ahash::{AHashMap as HashMap, AHashSet as HashSet};

use super::build::{Budget, Builder, Change, Draft, DraftEffect, Entry, Which};
use super::error::{Error, Unsupported, show};
use super::pool::{Id, Interner, index32};
use super::read::Place;
use super::rules::{
    Ctl, Data, Effect, EffectList, Link, Meta, RuleSet, Selector, Target, TargetList, Text,
};
use super::support::{Name, Var};
use super::target::{Pieces, literal_text};
use super::{Loaded, target};
use crate::transform::UnicodeMap;

/// Finds links by id, tag or message. Every list is sorted, and so is every answer.
struct Lookup {
    ids: Vec<(u64, u32)>,
    tags: Vec<(Id<Text>, u32)>,
    msgs: Vec<(Id<Text>, u32)>,
}

impl Lookup {
    fn new<'a>(metas: impl Iterator<Item = (u32, &'a Meta)>, builder: &Builder<'_, '_>) -> Self {
        let mut found = Self {
            ids: Vec::new(),
            tags: Vec::new(),
            msgs: Vec::new(),
        };
        for (index, meta) in metas {
            if meta.id != 0 {
                found.ids.push((meta.id, index));
            }
            let tags = builder.tags.get(meta.tags);
            found.tags.extend(tags.iter().map(|&tag| (tag, index)));
            found.msgs.extend(meta.msg.map(|msg| (msg, index)));
        }
        found.ids.sort_unstable();
        found
            .tags
            .sort_unstable_by_key(|(tag, index)| (tag.index(), *index));
        // A rule can have a tag twice.
        found.tags.dedup();
        found
            .msgs
            .sort_unstable_by_key(|(msg, index)| (msg.index(), *index));
        found
    }

    fn find(&self, which: Which<'_>, builder: &Builder<'_, '_>) -> Vec<u32> {
        let named = |list: &[(Id<Text>, u32)], name: &[u8]| {
            let Some(id) = find_text(builder, name) else {
                return Vec::new();
            };
            let from = list.partition_point(|(other, _)| other.index() < id.index());
            let same = list[from..].iter().take_while(|(other, _)| *other == id);
            same.map(|&(_, index)| index).collect()
        };
        match which {
            Which::Ids(from, to) => {
                let start = self.ids.partition_point(|&(id, _)| id < from);
                let range = self.ids[start..].iter().take_while(|&&(id, _)| id <= to);
                let mut found: Vec<_> = range.map(|&(_, index)| index).collect();
                found.sort_unstable();
                found
            }
            Which::Tag(name) => named(&self.tags, name),
            Which::Msg(name) => named(&self.msgs, name),
        }
    }
}

/// The number of a text, if any rule has it.
fn find_text(builder: &Builder<'_, '_>, text: &[u8]) -> Option<Id<Text>> {
    use super::rules::Part;
    let mut parts = Vec::new();
    // As `Builder::text` stores it.
    if let Some(text) = literal_text(text) {
        if !text.is_empty() {
            parts.push(Part::Literal(builder.strings.find(&text)?));
        }
        return builder.texts.find(&parts);
    }
    for piece in Pieces::new(text) {
        parts.push(match piece {
            target::Piece::Literal(text) => Part::Literal(builder.strings.find(text)?),
            target::Piece::Macro { var, key, .. } => Part::Macro {
                var: var?,
                key: match key {
                    Some(key) => Some(builder.keys.find(&key.to_ascii_lowercase())?),
                    None => None,
                },
            },
        });
    }
    builder.texts.find(&parts)
}

/// Added variables and exclusions, for links by index in the builder.
#[derive(Default)]
struct Updates {
    targets: Vec<(u32, Target)>,
    exclusions: Vec<(u32, Target)>,
}

pub(crate) fn finish(mut builder: Builder<'_, '_>) -> Result<Loaded, Error> {
    let mut budget = builder.budget;
    let (removed, updates) = apply_changes(&mut builder, &mut budget)?;
    let order = Order::new(&builder, &removed);

    let old: Vec<u32> = order.links(&builder).collect();
    let drafts = || old.iter().map(|&link| &builder.links[link as usize]);
    let links_by = Lookup::new(numbered(drafts().map(|draft| &draft.meta)), &builder);
    let rules_by = Lookup::new(
        numbered(order.rules.iter().map(|&rule| {
            let first = builder.rules[rule as usize].links.start;
            &builder.links[first].meta
        })),
        &builder,
    );

    let mut target_lists = Interner::<TargetList, Target>::new();
    let mut effect_lists = Interner::<EffectList, Effect>::new();
    let mut indexes = std::mem::replace(&mut builder.indexes, Interner::new());
    let mut links = Vec::with_capacity(old.len());
    let mut effects = Vec::new();
    let mut unused = Vec::new();
    let mut ranges = Vec::new();
    for (&index, draft) in old.iter().zip(drafts()) {
        let place = place(&draft.meta);
        let (targets, exclusions) = final_targets(&builder, draft, index, &updates);

        effects.clear();
        for effect in &builder.effects[draft.effects.clone()] {
            let ctl = match *effect {
                DraftEffect::Ready(effect) => {
                    effects.push(effect);
                    continue;
                }
                DraftEffect::RemoveRules(which) => {
                    let mut found = rules_by.find(which, &builder);
                    let spent = budget.spend(found.len());
                    spent.map_err(|reason| builder.files.error(place, reason))?;
                    // As libmodsecurity: by id, a rule without an operator still runs.
                    if matches!(which, Which::Ids(..)) && !found.is_empty() {
                        found.retain(|&rule| {
                            let first = builder.rules[order.rules[rule as usize] as usize]
                                .links
                                .start;
                            builder.links[first].operator_index.is_some()
                        });
                        if found.is_empty() && !is_skipped(&builder, which) {
                            unused.push((place, which));
                        }
                    }
                    Ctl::RemoveRules(indexes.intern(&found))
                }
                DraftEffect::RemoveTarget(which, target) => {
                    let which = first_id(place, which, &mut ranges);
                    let found = links_by.find(which, &builder);
                    let spent = budget.spend(found.len());
                    spent.map_err(|reason| builder.files.error(place, reason))?;
                    let links = indexes.intern(&found);
                    Ctl::RemoveTarget { links, target }
                }
            };
            effects.push(Effect::Ctl(ctl));
        }

        links.push(Link {
            targets: target_lists.intern(&targets),
            exclusions: target_lists.intern(&exclusions),
            operator: draft.operator_index,
            transforms: draft.transforms,
            effects: effect_lists.intern(&effects),
            skip_to: None,
            negated: draft.negated,
            capture: draft.capture,
            multi_match: draft.multi_match,
        });
    }
    order.resolve_skips(&builder, &mut links);

    let meta = drafts().map(|draft| draft.meta).collect();
    report_ranges(&mut builder, ranges);
    report_unused(&mut builder, unused);
    let files = builder.files.iter();
    let rules = RuleSet {
        mode: builder.mode,
        starts: order.starts,
        phase_ends: order.phase_ends,
        links: links.into(),
        meta,
        operators: builder.operators.into(),
        data: Box::<[Data]>::from(builder.data),
        files: files.map(|file| (*file.name).into()).collect(),
        strings: builder.strings.finish(),
        keys: builder.keys.finish(),
        texts: builder.texts.finish(),
        transforms: builder.transforms.finish(),
        targets: target_lists.finish(),
        effects: effect_lists.finish(),
        tags: builder.tags.finish(),
        indexes: indexes.finish(),
        signatures: builder.signatures.into(),
        unicode_map: builder
            .unicode
            .map(|entries| Box::new(UnicodeMap::new(&entries))),
    };
    Ok(Loaded {
        rules,
        report: builder.report,
    })
}

fn numbered<'a>(metas: impl Iterator<Item = &'a Meta>) -> impl Iterator<Item = (u32, &'a Meta)> {
    (0..).zip(metas)
}

fn place(meta: &Meta) -> Place {
    Place {
        file: meta.file,
        line: meta.line,
    }
}

/// Finds out which rules are removed and what is added to the variables of the others.
fn apply_changes(
    builder: &mut Builder<'_, '_>,
    budget: &mut Budget,
) -> Result<(HashSet<usize>, Updates), Error> {
    let mut removed = HashSet::new();
    let mut updates = Updates::default();
    builder.skipped_ids.sort_unstable();
    if builder.changes.is_empty() {
        return Ok((removed, updates));
    }
    let links_by = Lookup::new(numbered(builder.links.iter().map(|l| &l.meta)), builder);
    let heads = builder.rules.iter().map(|rule| rule.links.start);
    let rules_by = Lookup::new(numbered(heads.map(|l| &builder.links[l].meta)), builder);

    let mut unused = Vec::new();
    let mut ranges = Vec::new();
    for &(place, change) in &builder.changes {
        let (which, found) = match change {
            Change::Remove(which) => (which, rules_by.find(which, builder)),
            Change::AddTarget(which, _) | Change::Exclude(which, _) => {
                let which = first_id(place, which, &mut ranges);
                (which, links_by.find(which, builder))
            }
        };
        let spent = budget.spend(found.len());
        spent.map_err(|reason| builder.files.error(place, reason))?;
        if found.is_empty() && !is_skipped(builder, which) {
            unused.push((place, which));
        }
        match change {
            Change::Remove(_) => removed.extend(found.iter().map(|&rule| rule as usize)),
            Change::AddTarget(_, target) => {
                updates.targets.extend(found.iter().map(|&l| (l, target)));
            }
            Change::Exclude(_, target) => {
                updates
                    .exclusions
                    .extend(found.iter().map(|&l| (l, target)));
            }
        }
    }
    // Stable, so that the variables of a link keep the order of the directives.
    updates.targets.sort_by_key(|&(link, _)| link);
    updates.exclusions.sort_by_key(|&(link, _)| link);

    report_ranges(builder, ranges);
    report_unused(builder, unused);
    Ok((removed, updates))
}

/// A target update or `ctl` target removal for an id range acts on the first id only:
/// 3.0.19 reads no further than the number in front. The range is noted for the report.
fn first_id<'f>(place: Place, which: Which<'f>, ranges: &mut Vec<(Place, u64, u64)>) -> Which<'f> {
    match which {
        Which::Ids(from, to) if from != to => {
            ranges.push((place, from, to));
            Which::Ids(from, from)
        }
        other => other,
    }
}

fn report_ranges(builder: &mut Builder<'_, '_>, mut ranges: Vec<(Place, u64, u64)>) {
    // An update of two variables gives two changes for the same range.
    ranges.dedup();
    for (place, from, to) in ranges {
        let item = format!("{from}-{to}");
        builder.skip(place, None, 0, Unsupported::IdRange, item);
    }
}

/// Reports the removals and updates that took nothing.
fn report_unused(builder: &mut Builder<'_, '_>, mut unused: Vec<(Place, Which<'_>)>) {
    // An update of two variables gives two changes for the same rules.
    unused.dedup();
    for (place, which) in unused {
        let item = match which {
            Which::Ids(from, to) if from == to => format!("id {from}"),
            Which::Ids(from, to) => format!("id {from}-{to}"),
            Which::Tag(name) => format!("tag {}", show(name)),
            Which::Msg(name) => format!("msg {}", show(name)),
        };
        builder.skip(place, None, 0, Unsupported::NoSuchRule, item);
    }
}

fn is_skipped(builder: &Builder<'_, '_>, which: Which<'_>) -> bool {
    let Which::Ids(from, to) = which else {
        return false;
    };
    let ids = &builder.skipped_ids;
    let next = ids.get(ids.partition_point(|&id| id < from));
    next.is_some_and(|&id| id <= to)
}

/// The part of a sorted list that belongs to `link`.
fn of_link(list: &[(u32, Target)], link: u32) -> impl Iterator<Item = Target> {
    let from = list.partition_point(|&(other, _)| other < link);
    let own = list[from..]
        .iter()
        .take_while(move |&&(other, _)| other == link);
    own.map(|&(_, target)| target)
}

/// The variables of a link without those that are excluded as a whole, and the exclusions
/// that must be checked for every value.
fn final_targets(
    builder: &Builder<'_, '_>,
    draft: &Draft<'_>,
    index: u32,
    updates: &Updates,
) -> (Vec<Target>, Vec<Target>) {
    let mut targets = builder.targets[draft.targets.clone()].to_vec();
    targets.extend(of_link(&updates.targets, index));
    let mut exclusions = builder.exclusions[draft.exclusions.clone()].to_vec();
    exclusions.extend(of_link(&updates.exclusions, index));
    if exclusions.is_empty() {
        return (targets, exclusions);
    }

    // The spelling of a key is not part of what a target selects.
    let selects = |target: Target| (target.var, target.selector, target.count);
    let mut known = HashSet::with_capacity(exclusions.len());
    exclusions.retain(|&target| known.insert(selects(target)));
    // An exclusion takes away the variable and also its count.
    targets.retain(|&target| {
        !known.contains(&selects(Target {
            count: false,
            ..target
        }))
    });

    // One bit for every variable that is still inspected, and for every one of which the
    // keys are not known yet. Exclusions do not change what a count is.
    let bit = |target: &Target| Var::bit(target.var);
    let values = || targets.iter().filter(|target| !target.count);
    let used = values().fold(0, |set, target| set | bit(target));
    let is_open = |target: &&Target| !matches!(target.selector, Selector::Key(_));
    let open = values().filter(is_open);
    let open = open.fold(0, |set, target| set | bit(target));
    exclusions.retain(|target| match target.selector {
        Selector::All => false,
        Selector::Key(_) => open & bit(target) != 0,
        Selector::Regex(_) => used & bit(target) != 0,
    });
    (targets, exclusions)
}

/// The order in which rules run: by phase, and in a phase as in the files.
struct Order {
    /// Old index of every rule.
    rules: Vec<u32>,
    starts: Box<[u32]>,
    phase_ends: [u32; 5],
}

impl Order {
    fn new(builder: &Builder<'_, '_>, removed: &HashSet<usize>) -> Self {
        let mut rules = Vec::with_capacity(builder.rules.len());
        let mut starts = Vec::with_capacity(builder.rules.len() + 1);
        let mut phase_ends = [0; 5];
        let mut links = 0;
        for (phase, end) in (1..).zip(&mut phase_ends) {
            for entry in &builder.entries {
                if let Entry::Rule(Some(index)) = *entry
                    && builder.rules[index].phase == phase
                    && !removed.contains(&index)
                {
                    rules.push(index32(index));
                    starts.push(index32(links));
                    links += builder.rules[index].links.len();
                }
            }
            *end = index32(rules.len());
        }
        starts.push(index32(links));
        Self {
            rules,
            starts: starts.into(),
            phase_ends,
        }
    }

    /// Old index of every link, in the new order.
    fn links(&self, builder: &Builder<'_, '_>) -> impl Iterator<Item = u32> {
        self.rules.iter().flat_map(|&rule| {
            let links = &builder.rules[rule as usize].links;
            index32(links.start)..index32(links.end)
        })
    }

    /// Gives every `skipAfter` the first rule after the next marker with that name, or the
    /// end of the phase. Goes backwards, so that the last marker seen is the next one.
    fn resolve_skips(&self, builder: &Builder<'_, '_>, links: &mut [Link]) {
        let mut rule = self.rules.len();
        for (phase, &end) in (1_u8..=5).zip(&self.phase_ends).rev() {
            let mut markers = HashMap::new();
            for entry in builder.entries.iter().rev() {
                match *entry {
                    Entry::Marker(name) => {
                        markers.insert(name, index32(rule));
                    }
                    Entry::Rule(Some(index)) if builder.rules[index].phase == phase => {
                        // A removed rule is not in the order.
                        if rule == 0 || self.rules[rule - 1] as usize != index {
                            continue;
                        }
                        rule -= 1;
                        let new = self.starts[rule] as usize..self.starts[rule + 1] as usize;
                        let old = &builder.links[builder.rules[index].links.clone()];
                        for (link, draft) in links[new].iter_mut().zip(old) {
                            let name = draft.skip_after;
                            link.skip_to =
                                name.map(|name| markers.get(name).copied().unwrap_or(end));
                        }
                    }
                    Entry::Rule(_) => {}
                }
            }
        }
    }
}
