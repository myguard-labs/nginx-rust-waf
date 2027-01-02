// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What is prepared once per rule set. The tests with the pinned OWASP CRS read it from
//! `WAF_CRS_DIR` and say so when that is not set. Their numbers were counted in the rule
//! files with another program; a new CRS version needs a new count.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use waf_engine::operators::Comparison;
use waf_engine::program::{Final, KeyRegex, Matcher, Program, Refused};
use waf_engine::seclang::{
    Assign, Ctl, Disruptive, Limits, Loaded, Loader, MemoryLoader, Name, Number, Op, Part,
    Selector, Set, Source, Support, TxName, Var, load, wildcard_match,
};
use waf_engine::transform::Transformation;

fn program(rules: &str) -> Program {
    program_with(rules, &MemoryLoader::default())
}

fn program_with(rules: &str, loader: &dyn Loader) -> Program {
    program_for(rules, loader, &Support::crs())
}

fn program_for(rules: &str, loader: &dyn Loader, support: &Support) -> Program {
    let first = Source {
        name: "main.conf".into(),
        bytes: rules.as_bytes().into(),
    };
    let Loaded { rules, report } =
        load(first, loader, support, &Limits::default()).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(report.skips, [], "the loader takes these rules");
    Program::new(rules)
}

/// Whether each rule runs, by id.
fn running(program: &Program) -> Vec<(u64, bool)> {
    let rules = program.rules();
    (0..rules.len())
        .map(|rule| (rules.meta[rules.rule(rule).start].id, program.runs(rule)))
        .collect()
}

#[test]
fn a_refused_pattern_switches_off_its_whole_chain() {
    let program = program(
        r#"SecRule ARGS "@rx a" "id:1,phase:2,pass"
SecRule ARGS "@rx b" "id:2,phase:2,pass,chain"
    SecRule ARGS "@rx (c)\1" "chain"
        SecRule ARGS "@rx (d)\1"
SecRule ARGS "@rx e" "id:3,phase:2,pass""#,
    );
    assert_eq!(running(&program), [(1, true), (2, false), (3, true)]);
    // One report for the chain, about its first problem.
    let [refused] = program.refused() else {
        panic!("{:?}", program.refused());
    };
    assert_eq!(
        (&*refused.file, refused.line, refused.id, refused.links),
        ("main.conf", 3, 2, 3)
    );
    let text = refused.to_string();
    assert!(
        text.starts_with("main.conf:3: rule 2 skipped: @rx: "),
        "{text}"
    );
    assert!(!text.contains('\n'), "{text}");
}

#[test]
fn a_report_is_one_printable_line() {
    let mut refused = Refused {
        file: "a\nb.conf".into(),
        line: 7,
        id: 0,
        links: 1,
        reason: "bad\u{1b}[31m\r\nna\u{2028}m\u{2029}e\u{e9}".into(),
    };
    let text = refused.to_string();
    assert_eq!(
        text,
        "a b.conf:7: rule without id skipped: bad [31m  na m e\u{e9}"
    );
    refused.id = 12;
    let text = refused.to_string();
    assert_eq!(text, "a b.conf:7: rule 12 skipped: bad [31m  na m e\u{e9}");
}

#[test]
fn a_transformation_that_the_engine_does_not_have_is_refused() {
    let mut support = Support::crs();
    support.transforms = Set::all();
    let program = program_for(
        r#"SecRule ARGS "@rx a" "id:1,phase:2,pass,t:lowercase,t:md5"
SecRule ARGS "@rx a" "id:2,phase:2,pass,t:lowercase""#,
        &MemoryLoader::default(),
        &support,
    );
    assert_eq!(running(&program), [(1, false), (2, true)]);
    let reason = &program.refused()[0].reason;
    assert_eq!(&**reason, "transformation md5 is not available");
}

#[test]
fn a_pattern_with_a_macro_is_refused_and_a_comparison_is_not() {
    let program = program(
        r#"SecRule ARGS "@rx %{tx.pattern}" "id:1,phase:2,pass"
SecRule ARGS "@streq %{tx.expected}" "id:2,phase:2,pass""#,
    );
    assert_eq!(running(&program), [(1, false), (2, true)]);
    assert!(program.refused()[0].reason.contains("macro"));
    // Nothing was compiled for the refused one.
    assert!(matches!(
        program.matchers(),
        [Matcher::Late {
            comparison: Comparison::StrEq,
            ..
        }]
    ));
}

#[test]
fn a_refused_key_expression_switches_off_its_chain() {
    let program = program(
        r#"SecRule REQUEST_HEADERS:/(a)\1/ "@rx a" "id:1,phase:1,pass"
SecRule REQUEST_HEADERS|!REQUEST_HEADERS:/(b)\1/ "@rx a" "id:2,phase:1,pass"
SecRule REQUEST_HEADERS:/^x-/ "@rx a" "id:3,phase:1,pass""#,
    );
    assert_eq!(running(&program), [(1, false), (2, false), (3, true)]);
    let lines: Vec<_> = program.refused().iter().map(|r| r.line).collect();
    assert_eq!(lines, [1, 2]);
    assert!(program.refused()[0].reason.starts_with("key /(a)"));
}

/// An update by tag can give one expression to every rule.
#[test]
fn a_refused_key_expression_of_an_update_is_compiled_once() {
    const RULES: usize = 100;
    // Too large when compiled.
    let key = format!("(?:[ab]{{1000}}){{200}}{}", "c".repeat(1000));
    let mut text = String::new();
    for id in 1..=RULES {
        writeln!(text, r#"SecRule ARGS "@rx a" "id:{id},phase:2,pass,tag:t""#).unwrap();
    }
    writeln!(text, r#"SecRule TX:a "@rx a" "id:9000,phase:2,pass,tag:t""#).unwrap();
    writeln!(text, r#"SecRuleUpdateTargetByTag t "!ARGS:/{key}/""#).unwrap();
    let program = program(&text);

    // Each rule is reported at its own line. The one without ARGS has no use for the key.
    let refused = program.refused();
    assert_eq!(refused.len(), RULES);
    for (number, refused) in (1..).zip(refused) {
        assert_eq!((refused.id, refused.line), (u64::from(number), number));
        // The same text in memory, so there was no second attempt.
        assert!(Arc::ptr_eq(&refused.reason, &program.refused()[0].reason));
    }
    let reason = &refused[0].reason;
    assert!(reason.contains("size limit"), "{reason}");
    assert!(reason.len() < 300, "{reason}");
    assert_eq!(running(&program).last(), Some(&(9000, true)));
}

#[test]
fn removals_and_skips_do_not_depend_on_a_refused_rule() {
    let program = program(
        r#"SecRule ARGS "@rx (a)\1" "id:1,phase:2,pass"
SecRule ARGS "@rx (b)\1" "id:2,phase:2,pass,tag:'gone'"
SecRule ARGS "@rx (c)\1" "id:3,phase:2,pass,skipAfter:END"
SecRule ARGS "@rx d" "id:4,phase:2,pass,skipAfter:END"
SecRule ARGS "@rx e" "id:5,phase:2,pass,ctl:ruleRemoveById=6"
SecMarker END
SecRule ARGS "@rx (f)\1" "id:6,phase:2,pass"
SecRule ARGS "@rx g" "id:7,phase:2,pass"
SecRuleRemoveById 1
SecRuleRemoveByTag gone"#,
    );
    // A removed rule is not there at all, so nothing is reported about it.
    let expected = [(3, false), (4, true), (5, true), (6, false), (7, true)];
    assert_eq!(running(&program), expected);
    let refused: Vec<_> = program.refused().iter().map(|r| (r.id, r.line)).collect();
    assert_eq!(refused, [(3, 3), (6, 7)]);
    // A rule that is off keeps its place, so positions still point at the right rule.
    let rules = program.rules();
    assert_eq!(rules.links[1].skip_to, Some(3));
    let [Final::Ctl(Ctl::RemoveRules(removed)), _] = *program.effects(2).finals else {
        panic!("{:?}", program.effects(2));
    };
    assert_eq!(rules.indexes.get(removed), [3]);
}

#[test]
fn equal_operators_are_compiled_once_and_ip_match_per_negation() {
    let program = program(
        r#"SecRule ARGS "@rx a" "id:1,phase:2,pass"
SecRule ARGS "!@rx a" "id:2,phase:2,pass"
SecRule REMOTE_ADDR "@ipMatch 10.0.0.1" "id:3,phase:1,pass"
SecRule REMOTE_ADDR "!@ipMatch 10.0.0.1" "id:4,phase:1,pass"
SecAction "id:5,phase:1,pass"
SecRule ARGS "@rx (a)\1" "id:6,phase:2,pass"
SecRule ARGS "!@rx (a)\1" "id:7,phase:2,pass""#,
    );
    let rules = program.rules();
    let by_id = |id| {
        let link = rules.meta.iter().position(|meta| meta.id == id).unwrap();
        program.matcher(link).map(std::ptr::from_ref)
    };
    assert_eq!(by_id(1), by_id(2));
    assert_ne!(by_id(3), by_id(4));
    assert_eq!(by_id(5), None);
    assert_eq!(program.matchers().len(), 3);
    let [first, second] = program.refused() else {
        panic!("{:?}", program.refused());
    };
    assert!(Arc::ptr_eq(&first.reason, &second.reason));
    // A NUL byte: only the negated one says "no match" for it.
    let matched = |id| {
        let link = rules.meta.iter().position(|meta| meta.id == id).unwrap();
        let Some(Matcher::Compiled(operator)) = program.matcher(link) else {
            panic!("rule {id}");
        };
        operator.call(b"10.0.0.1\0", None).matched
    };
    assert_ne!(matched(3), matched(4));
}

#[test]
fn a_data_file_is_found_by_the_name_in_the_rule() {
    let mut files = MemoryLoader::default();
    files.insert("words.data", b"# a comment\nalpha\nbeta\n".to_vec());
    let program = program_with(
        r#"SecRule ARGS "@pmFromFile words.data" "id:1,phase:2,pass"
SecRule ARGS "@pmFromFile words.data " "id:2,phase:2,pass""#,
        &files,
    );
    assert_eq!(program.refused(), []);
    for link in 0..2 {
        let Some(Matcher::Compiled(operator)) = program.matcher(link) else {
            panic!("not compiled");
        };
        assert!(operator.call(b"xBETAx", None).matched);
        assert!(!operator.call(b"gamma", None).matched);
    }
}

#[test]
fn an_unsupported_address_file_operator_is_reported() {
    let mut files = MemoryLoader::default();
    files.insert("addresses.data", b"192.0.2.1\n".to_vec());
    let mut support = Support::crs();
    support.operators = Set::all();
    let program = program_for(
        r#"SecRule REMOTE_ADDR "@ipMatchFromFile addresses.data" "id:1,phase:1,pass""#,
        &files,
        &support,
    );
    let [refused] = program.refused() else {
        panic!("{:?}", program.refused());
    };
    assert_eq!(&*refused.reason, "@ipMatchFromFile: unknown operator");
    assert!(!program.runs(0));
}

#[test]
fn pm_from_file_reads_each_file_that_its_argument_names() {
    let mut files = MemoryLoader::default();
    files.insert("one.data", b"alpha\n".to_vec());
    files.insert("two.data", b"beta".to_vec());
    let program = program_with(
        r#"SecRule ARGS "@pmFromFile one.data two.data" "id:1,phase:2,pass"
SecRule ARGS "@pmf  two.data   one.data " "id:2,phase:2,pass""#,
        &files,
    );
    assert_eq!(program.refused(), []);
    for link in 0..2 {
        let Some(Matcher::Compiled(operator)) = program.matcher(link) else {
            panic!("not compiled");
        };
        for word in ["alpha", "beta"] {
            assert!(
                operator.call(word.as_bytes(), None).matched,
                "{link} {word}"
            );
        }
        // The last line of a file does not run into the first of the next.
        assert!(!operator.call(b"gamma", None).matched);
    }
    // Each file is kept once, whatever the number of rules that name it.
    assert_eq!(program.rules().data.len(), 2);
}

#[test]
fn chains_share_the_steps_that_they_start_with() {
    let program = program(
        r#"SecRule ARGS "@rx a" "id:1,phase:2,pass,t:none,t:urlDecodeUni,t:lowercase"
SecRule ARGS "@rx a" "id:2,phase:2,pass,t:none,t:urlDecodeUni,t:removeNulls"
SecRule ARGS "@rx a" "id:3,phase:2,pass,t:none,t:lowercase"
SecRule ARGS "@rx a" "id:4,phase:2,pass"
SecRule ARGS "@rx (a)\1" "id:5,phase:2,pass,t:none,t:sha1,t:hexEncode""#,
    );
    let paths: Vec<_> = (0..5).map(|link| program.path(link).to_vec()).collect();
    assert_eq!(paths, [vec![1, 2], vec![1, 3], vec![4], vec![], vec![]]);
    // Rule 5 is off, so nothing needs its chain.
    let steps: Vec<_> = program
        .steps()
        .iter()
        .map(|step| (step.parent, step.transformation))
        .collect();
    use Transformation::{Lowercase, RemoveNulls, UrlDecodeUni};
    assert_eq!(
        steps,
        [
            (0, UrlDecodeUni),
            (1, Lowercase),
            (1, RemoveNulls),
            (0, Lowercase)
        ]
    );
}

#[test]
fn key_names_have_one_number_in_any_case() {
    let long = "x".repeat(100);
    let program = program(&format!(
        r#"SecRule REQUEST_HEADERS:Host|REQUEST_HEADERS:{long} "@rx a" "id:1,phase:1,pass,setvar:'tx.Score=1'""#
    ));
    let rules = program.rules();
    let number = |name: &str| program.key_number(name.as_bytes());
    let targets = rules.targets.get(rules.links[0].targets);
    let Selector::Key(host) = targets[0].selector else {
        panic!("{:?}", targets[0]);
    };
    for name in ["host", "Host", "HOST"] {
        assert_eq!(number(name), Some(host.index() as u32));
    }
    assert!(number(&long.to_uppercase()).is_some());
    let TxName::Fixed(score, _) = program.effects(0).setvars[0].0 else {
        panic!("not a fixed name");
    };
    assert_eq!(number("SCORE"), Some(score.index() as u32));
    for name in ["", "hos", "hostx", &"x".repeat(101)] {
        assert_eq!(number(name), None, "{name:?}");
    }
}

#[test]
fn a_tx_expression_knows_the_names_that_it_selects() {
    let program = program(
        r#"SecAction "id:1,phase:1,pass,setvar:tx.score_a=1,setvar:tx.other=1,setvar:tx.score_b=1"
SecRule TX:/^SCORE_/ "@gt 0" "id:2,phase:2,pass""#,
    );
    let rules = program.rules();
    let link = &rules.links[1];
    let Selector::Regex(expression) = rules.targets.get(link.targets)[0].selector else {
        panic!("not an expression");
    };
    let regex = program.key_regex(expression).unwrap();
    let number = |name: &[u8]| program.key_number(name).unwrap();
    let known = regex.known.as_deref();
    assert_eq!(known, Some(&[number(b"score_a"), number(b"score_b")][..]));
    assert!(regex.pattern.is_match(b"score_dynamic"));
}

/// The first expression of a rule with one link, in its variables or its exclusions.
fn first_regex(program: &Program, rule: usize) -> &KeyRegex {
    let rules = program.rules();
    let link = &rules.links[rules.rule(rule).start];
    let lists = [link.targets, link.exclusions];
    let mut targets = lists.iter().flat_map(|&list| rules.targets.get(list));
    let expression = targets.find_map(|target| match target.selector {
        Selector::Regex(expression) => Some(expression),
        _ => None,
    });
    program.key_regex(expression.unwrap()).unwrap()
}

#[test]
fn only_a_tx_expression_has_known_names() {
    let program = program(
        r#"SecRule ARGS:/^both/ "@rx a" "id:1,phase:2,pass,setvar:tx.both=1"
SecRule ARGS:/^args/ "@rx a" "id:2,phase:2,pass,setvar:tx.args=1"
SecRule TX:/^BOTH/ "@rx a" "id:3,phase:2,pass"
SecRule TX:/^both/ "@rx a" "id:4,phase:2,pass"
SecRule TX:/^none/ "@rx a" "id:5,phase:2,pass"
SecRule TX:/^args/ "@rx (a)\1" "id:6,phase:2,pass"
SecRule TX|!TX:/^bot/ "@rx a" "id:7,phase:2,pass""#,
    );
    let known = |rule| first_regex(&program, rule).known.as_deref();
    let both = [program.key_number(b"both").unwrap()];
    // Rules 1 and 4 share the expression. So do 2 and 6, but 6 is off.
    assert_eq!(known(0), Some(&both[..]));
    assert_eq!(known(1), None);
    assert_eq!(known(2), Some(&both[..]));
    assert_eq!(known(3), Some(&both[..]));
    assert_eq!(known(4), Some(&[][..]));
    assert_eq!(known(6), Some(&both[..]));
}

#[test]
fn matching_known_names_has_a_limit() {
    // With 4 bytes for each name, 15 times all names fit in 16 MiB and 16 times do not.
    let name = "s".repeat(1 << 20);
    let mut text = format!("SecAction \"id:1,phase:1,pass,setvar:tx.{name}=1\"\n");
    // Rules that are off do not count.
    for id in 101..121 {
        writeln!(
            text,
            r#"SecRule TX:/^s{{{id}}}/ "@rx (a)\1" "id:{id},phase:2,pass""#
        )
        .unwrap();
    }
    for id in 2..20 {
        writeln!(
            text,
            r#"SecRule TX:/^s{{{id}}}/ "@gt 0" "id:{id},phase:2,pass""#
        )
        .unwrap();
    }
    let program = program(&text);
    assert_eq!(program.refused().len(), 20);
    let number = [program.key_number(name.as_bytes()).unwrap()];
    for rule in 1..19 {
        let regex = first_regex(&program, rule + 20);
        let expected = (rule <= 15).then_some(&number[..]);
        assert_eq!(regex.known.as_deref(), expected, "{rule}");
        // Without the list the caller asks this.
        assert!(regex.pattern.is_match(b"sssssssssssssssssssss"));
    }
}

#[test]
fn setvars_are_kept_apart_from_ctls() {
    let program = program(
        r#"SecAction "id:1,phase:1,pass,setvar:tx.a=1,ctl:ruleRemoveById=2,setvar:tx.b=+1"
SecRule ARGS "@rx a" "id:2,phase:2,pass""#,
    );
    let effects = program.effects(0);
    assert_eq!(effects.setvars.len(), 2);
    assert!(matches!(
        effects.setvars[1].1,
        Assign::Add(Number::Fixed(1))
    ));
    let pass = Final::Disrupt(Disruptive::Pass);
    let [Final::Ctl(Ctl::RemoveRules(_)), last] = *effects.finals else {
        panic!("{effects:?}");
    };
    assert_eq!(last, pass);
    assert!(program.effects(1).setvars.is_empty());
    assert_eq!(*program.effects(1).finals, [pass]);
}

// The pinned CRS.

struct Disk {
    root: PathBuf,
}

impl Disk {
    fn read(&self, name: String) -> Result<Source<'static>, String> {
        let bytes = fs::read(self.root.join(&name)).map_err(|error| error.to_string())?;
        Ok(Source {
            name: name.into(),
            bytes: bytes.into(),
        })
    }
}

impl Loader for Disk {
    fn include(&self, pattern: &str, _: &str, _: usize) -> Result<Vec<Source<'_>>, String> {
        let directory = Path::new(pattern).parent().unwrap_or(Path::new(""));
        let entries = fs::read_dir(self.root.join(directory)).map_err(|error| error.to_string())?;
        let mut names = Vec::new();
        for entry in entries {
            let name = directory.join(entry.map_err(|error| error.to_string())?.file_name());
            let name = name.to_str().ok_or("a file name is not UTF-8")?.to_owned();
            if wildcard_match(pattern.as_bytes(), name.as_bytes()) {
                names.push(name);
            }
        }
        names.sort();
        names.into_iter().map(|name| self.read(name)).collect()
    }

    fn data(&self, name: &str, from: &str, _: usize) -> Result<Source<'_>, String> {
        let name = Path::new(from).with_file_name(name);
        self.read(name.to_str().ok_or("not UTF-8")?.to_owned())
    }
}

/// `None` when there is nothing to test with.
fn crs() -> Option<Program> {
    let Some(root) = std::env::var_os("WAF_CRS_DIR") else {
        // Not `eprintln`: the test runner would hide it.
        let note = b"WAF_CRS_DIR is not set: NOTHING was checked with the CRS\n";
        std::io::stderr().write_all(note).unwrap();
        return None;
    };
    let disk = Disk { root: root.into() };
    let config = "Include crs-setup.conf.example\nInclude rules/*.conf\n";
    let first = Source {
        name: "main.conf".into(),
        bytes: config.as_bytes().into(),
    };
    let loaded = load(first, &disk, &Support::crs(), &Limits::default())
        .unwrap_or_else(|error| panic!("{error}"));
    Some(Program::new(loaded.rules))
}

#[test]
fn every_loaded_crs_rule_is_compiled() {
    let Some(program) = crs() else { return };
    let rules = program.rules();
    assert_eq!(program.refused(), []);
    assert!((0..rules.len()).all(|rule| program.runs(rule)));
    for (link, plan) in rules.links.iter().enumerate() {
        assert_eq!(plan.operator.is_some(), program.matcher(link).is_some());
    }

    // Links by phase, and rules by the length of their chain.
    let links = |phase| {
        rules
            .phase(phase)
            .map(|rule| rules.rule(rule).len())
            .sum::<usize>()
    };
    assert_eq!([links(1), links(2)], [219, 330]);
    let mut lengths = [0; 5];
    for rule in 0..rules.len() {
        lengths[rules.rule(rule).len() - 1] += 1;
    }
    assert_eq!(lengths, [426, 37, 12, 2, 1]);
}

#[test]
fn the_crs_operators_and_steps_are_as_counted() {
    let Some(program) = crs() else { return };
    let rules = program.rules();
    let mut operators = BTreeMap::new();
    let (mut negated, mut late) = (0, BTreeMap::new());
    for (link, plan) in rules.links.iter().enumerate() {
        let Some(number) = plan.operator else {
            continue;
        };
        let op = rules.operators[number as usize].op;
        *operators.entry(op).or_insert(0) += 1;
        negated += usize::from(plan.negated);
        if matches!(program.matcher(link), Some(Matcher::Late { .. })) {
            *late.entry(op).or_insert(0) += 1;
        }
    }
    let named = [
        (Op::Rx, 285),
        (Op::Lt, 123),
        (Op::Eq, 48),
        (Op::Ge, 19),
        (Op::Gt, 15),
        (Op::PmFromFile, 11),
        (Op::Within, 9),
        (Op::Streq, 7),
        (Op::ValidateByteRange, 6),
    ];
    for (op, count) in named {
        assert_eq!(operators[&op], count, "@{}", op.name());
    }
    assert_eq!(operators.values().sum::<usize>(), 544);
    assert_eq!(negated, 40);
    let expected = [
        (Op::EndsWith, 2),
        (Op::Ge, 2),
        (Op::Gt, 6),
        (Op::Lt, 3),
        (Op::Streq, 2),
        (Op::Within, 8),
    ];
    assert_eq!(late, BTreeMap::from(expected));

    let plain = (0..549).filter(|&link| program.path(link).is_empty());
    assert_eq!(plain.count(), 364);
    let chains: BTreeSet<_> = (0..549).map(|link| program.path(link)).collect();
    let chains = chains.iter().filter(|path| !path.is_empty());
    assert_eq!(chains.clone().count(), 37);
    // Over all links, the steps that the tree saves a value from repeating.
    let all: usize = (0..549).map(|link| program.path(link).len()).sum();
    assert_eq!(all, 377);
    assert_eq!(program.steps().len(), 51);
    // A node comes after its parent, and each link's nodes spell its own chain.
    for (number, step) in (1..).zip(program.steps()) {
        assert!(step.parent < number);
    }
    for (link, plan) in rules.links.iter().enumerate() {
        let mut parent = 0;
        let written = rules.transforms.get(plan.transforms);
        assert_eq!(program.path(link).len(), written.len());
        for (&node, &name) in program.path(link).iter().zip(written) {
            let step = program.steps()[node as usize - 1];
            assert_eq!(step.parent, parent);
            assert_eq!(
                Transformation::from_name(name.name()),
                Some(step.transformation)
            );
            parent = node;
        }
    }
}

#[test]
fn the_crs_effects_and_keys_are_as_counted() {
    let Some(program) = crs() else { return };
    let rules = program.rules();
    // Add with a macro, add a number, set, unset; names with a macro.
    let mut assigned = [0; 4];
    let (mut dynamic, mut places) = (0, [0; 3]);
    let (mut ctls, mut captures, mut multi, mut skips) = ([0; 5], 0, 0, 0);
    // Status, pass, anything else that is disruptive.
    let mut disruptive = [0; 3];
    for rule in 0..rules.len() {
        let links = rules.rule(rule);
        for link in links.clone() {
            let effects = program.effects(link);
            for &(name, value) in &effects.setvars {
                let kind = match value {
                    Assign::Add(Number::Dynamic(_)) | Assign::Subtract(Number::Dynamic(_)) => 0,
                    Assign::Add(_) | Assign::Subtract(_) => 1,
                    Assign::Set(_) => 2,
                    Assign::Unset => 3,
                };
                assigned[kind] += 1;
                dynamic += usize::from(matches!(name, TxName::Dynamic(_)));
                if links.len() > 1 {
                    let place = match link {
                        _ if link == links.start => 0,
                        _ if link + 1 == links.end => 2,
                        _ => 1,
                    };
                    places[place] += 1;
                }
            }
            for effect in &effects.finals {
                let ctl = match effect {
                    Final::Ctl(ctl) => ctl,
                    other => {
                        disruptive[match other {
                            Final::Status(_) => 0,
                            Final::Disrupt(Disruptive::Pass) => 1,
                            _ => 2,
                        }] += 1;
                        continue;
                    }
                };
                ctls[match ctl {
                    Ctl::BodyProcessor(_) => 0,
                    Ctl::RemoveRules(_) => 1,
                    Ctl::RemoveTarget { .. } => 2,
                    Ctl::Other { .. } => 3,
                    Ctl::RuleEngine(_) => 4,
                }] += 1;
            }
            let plan = &rules.links[link];
            captures += usize::from(plan.capture);
            multi += usize::from(plan.multi_match);
            skips += usize::from(plan.skip_to.is_some());
        }
    }
    assert_eq!(assigned, [521, 6, 90, 0]);
    assert_eq!(dynamic, 10);
    assert_eq!(places, [20, 3, 68]);
    // ruleRemoveById, and ruleRemoveByTag as the same effect; forceRequestBodyVariable twice.
    assert_eq!(ctls, [3, 2, 1, 2, 0]);
    assert_eq!(disruptive, [2, 474, 4]);
    assert_eq!((captures, multi, skips), (225, 8, 122));

    let (mut targets, mut counts, mut tx_regex) = (BTreeMap::new(), BTreeMap::new(), 0);
    let (mut exclusions, mut headers_by_key) = (BTreeMap::new(), 0);
    for plan in &rules.links {
        for target in rules.targets.get(plan.targets) {
            // `&NAME` is counted apart.
            let kind = if target.count {
                &mut counts
            } else {
                &mut targets
            };
            *kind.entry(target.var).or_insert(0) += 1;
            if let Selector::Regex(expression) = target.selector {
                let regex = program.key_regex(expression).expect("compiled");
                tx_regex += usize::from(target.var == Var::Tx);
                assert_eq!(regex.known.is_some(), target.var == Var::Tx);
                let known = regex.known.as_deref().unwrap_or_default();
                assert!(known.windows(2).all(|pair| pair[0] < pair[1]));
            }
            let by_key = matches!(target.selector, Selector::Key(_));
            headers_by_key +=
                usize::from(by_key && !target.count && target.var == Var::RequestHeaders);
        }
        for target in rules.targets.get(plan.exclusions) {
            let regex = matches!(target.selector, Selector::Regex(_));
            *exclusions.entry((target.var, regex)).or_insert(0) += 1;
            if let Selector::Regex(expression) = target.selector {
                assert!(program.key_regex(expression).is_some());
            }
        }
    }
    let named = [
        (Var::Xml, 356),
        (Var::Args, 193),
        (Var::ArgsNames, 189),
        (Var::Tx, 176),
        (Var::RequestCookies, 168),
        (Var::RequestCookiesNames, 167),
        (Var::RequestHeaders, 124),
        (Var::RequestFilename, 91),
        (Var::RequestBody, 19),
        (Var::MatchedVars, 13),
        (Var::Files, 9),
    ];
    for (var, count) in named {
        assert_eq!(targets[&var], count, "{}", var.name());
    }
    assert_eq!(targets.values().sum::<usize>(), 1561);
    assert_eq!(headers_by_key, 95);
    assert_eq!(tx_regex, 17);
    assert_eq!(counts.values().sum::<usize>(), 50);
    assert_eq!((counts[&Var::Tx], counts[&Var::RequestHeaders]), (29, 17));
    // 28 in the rules and 55 from the updates.
    let expected = [
        ((Var::ArgsNames, true), 3),
        ((Var::RequestCookies, false), 26),
        ((Var::RequestCookies, true), 28),
        ((Var::RequestHeaders, false), 26),
    ];
    assert_eq!(exclusions, BTreeMap::from(expected));
}

#[test]
fn the_crs_log_macros_are_as_counted() {
    let Some(program) = crs() else { return };
    let rules = program.rules();
    let mut macros = BTreeMap::new();
    for meta in &rules.meta {
        for text in meta.msg.into_iter().chain(meta.logdata) {
            for part in rules.texts.get(text) {
                if let Part::Macro { var, key } = *part {
                    let key = key.map(|key| rules.keys.get(key).to_vec());
                    *macros.entry((var.name(), key)).or_insert(0) += 1;
                }
            }
        }
    }
    let tx = |key: &str| ("TX", Some(key.as_bytes().to_vec()));
    assert_eq!(macros[&("MATCHED_VAR", None)], 270);
    assert_eq!(macros[&("MATCHED_VAR_NAME", None)], 228);
    assert_eq!(
        [macros[&tx("0")], macros[&tx("1")], macros[&tx("2")]],
        [201, 5, 1]
    );
}
