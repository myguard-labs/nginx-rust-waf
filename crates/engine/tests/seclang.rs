// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Parser cases on small rule files in memory. They need no rule set on disk.

use waf_engine::seclang::{
    Action, Allow, Ctl, CtlName, Disruptive, Effect, Error, Limits, Loaded, Loader, MemoryLoader,
    Mode, Name, Op, Part, Selector, Set, Severity, Skip, Source, Support, Target, Transform,
    Unsupported, Var, load,
};
use waf_engine::transform::Transformation;

fn run(text: &[u8], files: &MemoryLoader) -> Result<Loaded, Error> {
    let first = Source {
        name: "main.conf".into(),
        bytes: text.into(),
    };
    load(first, files, &Support::crs(), &Limits::default())
}

fn loaded(text: &str) -> Loaded {
    run(text.as_bytes(), &MemoryLoader::new()).unwrap_or_else(|error| panic!("{error}"))
}

/// The argument of the operator of a link.
fn argument(of: &Loaded, link: usize) -> (Op, &[u8]) {
    let operator = &of.rules.operators[of.rules.links[link].operator.unwrap() as usize];
    (operator.op, of.rules.strings.get(operator.argument))
}

/// The parser and `transform` each list the names behind `t:`. A name that only one of
/// them has would skip a rule, or accept one that cannot run. `none` only empties a list.
#[test]
fn the_parser_and_the_transformations_have_the_same_names() {
    let supported = Support::crs().transforms;
    for &parsed in Transform::ALL {
        let runs = Transformation::from_name(parsed.name()).is_some();
        assert_eq!(runs, supported.has(parsed), "{}", parsed.name());
    }
    for step in Transformation::ALL {
        if step != Transformation::None {
            let parsed = Transform::from_name(step.name().as_bytes());
            assert_eq!(parsed.map(Name::name), Some(step.name()));
        }
    }
}

/// The slash of the operator is not the end of the XPath selector.
#[test]
fn a_slash_in_the_operator_after_an_xpath() {
    let loaded = loaded("SecRule XML:/* \"@rx a/b\" \"id:1,phase:2,pass\"\n");
    assert_eq!(loaded.report.skips, []);
    let targets = loaded.rules.targets.get(loaded.rules.links[0].targets);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].var, Var::Xml);
    let Selector::Key(key) = targets[0].selector else {
        panic!("{:?}", targets[0]);
    };
    assert_eq!(loaded.rules.keys.get(key), b"/*");
    assert_eq!(argument(&loaded, 0), (Op::Rx, &b"a/b"[..]));
}

/// A `SecAction` for a phase that is not run, alone and with something else that is not
/// supported. The phase is what gets reported.
#[test]
fn a_sec_action_of_a_late_phase_is_skipped() {
    for phase in 3..=5 {
        for more in ["", ",initcol:ip=1", ",t:nothing"] {
            let text = format!(
                "SecAction \"id:7,phase:{phase},pass{more}\"\n\
                 SecAction \"id:8,phase:2,pass\"\n"
            );
            let loaded = loaded(&text);
            let skips = &loaded.report.skips;
            assert_eq!(skips.len(), 1, "{text}");
            assert_eq!(
                (skips[0].id, skips[0].rules, skips[0].line, skips[0].reason),
                (Some(7), 1, 1, Unsupported::Phase),
                "{text}"
            );
            assert_eq!(skips[0].item, phase.to_string());
            assert_eq!(loaded.rules.len(), 1);
            assert_eq!(loaded.rules.meta[0].id, 8);
        }
    }
}

#[test]
fn a_line_of_64_kib() {
    let long = "a".repeat(64 << 10);
    let loaded = loaded(&format!(
        "SecRule ARGS \"@rx {long}\" \"id:1,phase:2,pass\"\nSecMarker END\n"
    ));
    assert_eq!(argument(&loaded, 0), (Op::Rx, long.as_bytes()));
    assert_eq!(loaded.report.counts.sec_marker, 1);
}

/// The backslash joins the blank line, not the directive after it.
#[test]
fn a_backslash_before_a_blank_line() {
    for end in ["\n", "\r\n"] {
        let text = [
            "SecRule ARGS \"@rx a\" \"id:1,phase:2,pass\" \\",
            "",
            "SecRule ARGS \"@rx b\" \\",
            "",
            "SecRule ARGS \"@rx c\" \"id:2,phase:2,pass\"",
            "",
        ]
        .join(end);
        // The second rule has no actions, so no id: its line is the one of `SecRule`.
        let error = run(text.as_bytes(), &MemoryLoader::new()).unwrap_err();
        assert_eq!((&*error.file, error.line), ("main.conf", 3), "{error}");

        let text = text.replace(&format!("SecRule ARGS \"@rx b\" \\{end}{end}"), "");
        let loaded = loaded(&text);
        assert_eq!(loaded.rules.len(), 2);
        assert_eq!(loaded.rules.meta[1].line, 3);
    }
}

#[test]
fn blanks_at_the_end_of_lines() {
    let text = "SecRule ARGS \"@rx a \" \"id:1,phase:2,pass,chain\"  \t\n\
                \tSecRule ARGS \"@streq b\" \"t:none\"\t \r\n\
                SecMarker END   \n\
                SecRuleRemoveById 9 \t \n   \n";
    let loaded = loaded(text);
    assert_eq!(loaded.rules.len(), 1);
    assert_eq!(loaded.rules.links.len(), 2);
    assert_eq!(argument(&loaded, 0), (Op::Rx, &b"a "[..]));
    assert_eq!(argument(&loaded, 1), (Op::Streq, &b"b"[..]));
    assert_eq!(loaded.report.counts.sec_marker, 1);
    assert_eq!(loaded.report.counts.sec_rule_remove, 1);
}

#[test]
fn a_blank_between_not_and_the_operator() {
    let loaded = loaded(
        "SecRule ARGS \"! @streq a b\" \"id:1,phase:2,pass\"\n\
         SecRule ARGS \"!@streq a b\" \"id:2,phase:2,pass\"\n\
         SecRule ARGS \"@streq a b\" \"id:3,phase:2,pass\"\n",
    );
    let negated: Vec<_> = loaded.rules.links.iter().map(|link| link.negated).collect();
    assert_eq!(negated, [true, true, false]);
    for link in 0..3 {
        assert_eq!(argument(&loaded, link), (Op::Streq, &b"a b"[..]));
    }
}

#[test]
fn broken_input_gives_file_and_line() {
    const GOOD: &str = "SecRule ARGS \"@rx a\" \\\n    \"id:1,phase:2,pass\"\n";
    // The text after `GOOD`, which is two lines, and the line of the mistake.
    let cases = [
        ("SecRule ARGS \"@rx a \"id:2\"", 3),
        ("SecRule ARGS \\\n \"@rx a", 4),
        ("\n\nSecAction \"id:2,msg:'x\"", 5),
        ("SecAction \"id:two\"", 3),
        ("SecRule ARGS \"@rx a\" \"phase:2\"", 3),
        ("SecRule ARGS \"@rx a\" \\\n\"id:1\"", 3),
        ("SecRule ARGS:'/a' \"@rx a\" \"id:2\"", 3),
        ("Rule ARGS \"@rx a\" \"id:2\"", 3),
        ("NoSuchThing", 3),
        ("SecMarker", 3),
        // A blank after the backslash, so it does not join the lines.
        ("SecRule ARGS \"@rx a\" \"id:2\" \\ ", 3),
        ("Include absent.conf", 3),
        ("SecRule ARGS \"@pmFromFile absent.data\" \"id:2\"", 3),
    ];
    for (text, line) in cases {
        let text = format!("{GOOD}{text}\n");
        let error = run(text.as_bytes(), &MemoryLoader::new()).expect_err(&text);
        assert_eq!((&*error.file, error.line), ("main.conf", line), "{error}");
        assert!(!error.message.is_empty());
    }

    let files: MemoryLoader = [("more.conf", "# one\nSecAction \"id:two\"\n")]
        .into_iter()
        .collect();
    let error = run(b"Include more.conf\n", &files).unwrap_err();
    assert_eq!((&*error.file, error.line), ("more.conf", 2), "{error}");
    assert_eq!(error.to_string().split(": ").next(), Some("more.conf:2"));
}

#[test]
fn a_skipped_chain_is_counted_and_logged() {
    let loaded = loaded(
        "# comment\n\
         SecRule ARGS \"@rx a\" \"id:5,phase:2,pass,chain\"\n\
         \x20 SecRule GEO \"@rx b\" \"chain\"\n\
         \x20 SecRule ARGS \"@rx c\" \"t:none\"\n\
         SecRule ARGS \"@rx d\" \"id:6,phase:2,pass\"\n",
    );
    assert_eq!(loaded.report.counts.sec_rule, 4);
    assert_eq!(loaded.report.skipped_rules(), 3);
    let lines: Vec<_> = loaded
        .report
        .skips
        .iter()
        .map(ToString::to_string)
        .collect();
    // The line of the link with the problem.
    assert_eq!(
        lines,
        ["main.conf:3: rule 5 skipped: variable GEO is not supported"]
    );
    assert_eq!(loaded.rules.len(), 1);
    assert_eq!(loaded.rules.meta[0].id, 6);
    // Nothing of the skipped chain stays behind.
    assert_eq!(loaded.rules.operators.len(), 1);
}

/// As libmodsecurity: only a `SecRule` needs an id of its own.
#[test]
fn a_sec_action_needs_no_id_of_its_own() {
    let loaded = loaded(
        "SecAction \"phase:2,pass\"\n\
         SecAction \"id:1,phase:2,pass\"\n\
         SecAction \"id:1,phase:2,pass\"\n\
         SecRule ARGS \"a\" \"id:1,phase:2,pass\"\n",
    );
    assert_eq!(loaded.report.skips, []);
    assert_eq!(loaded.rules.len(), 4);
}

/// As libmodsecurity: a `ctl` by tag takes the links that have the tag themselves, and a
/// rule is removed only for a tag or id of its first link.
#[test]
fn a_ctl_on_a_chain_looks_at_each_link() {
    let loaded = loaded(
        "SecAction \"id:1,phase:1,pass,ctl:ruleRemoveTargetByTag=T;ARGS:x,\
         ctl:ruleRemoveByTag=T,ctl:ruleRemoveTargetById=10;ARGS:x\"\n\
         SecRule ARGS \"a\" \"id:10,phase:2,pass,chain\"\n\
         SecRule ARGS \"b\" \"tag:T\"\n",
    );
    let effects = loaded.rules.effects.get(loaded.rules.links[0].effects);
    let (last, ctls) = effects.split_last().unwrap();
    assert_eq!(*last, Effect::Disrupt(Disruptive::Pass));
    let found: Vec<_> = ctls
        .iter()
        .map(|effect| match *effect {
            Effect::Ctl(Ctl::RemoveTarget { links, .. }) => loaded.rules.indexes.get(links),
            Effect::Ctl(Ctl::RemoveRules(rules)) => loaded.rules.indexes.get(rules),
            _ => panic!("{effect:?}"),
        })
        .collect();
    // The second link has the tag; no rule is removed; the id is the one of the first link.
    assert_eq!(found, [&[2][..], &[], &[1]]);
}

/// As libmodsecurity: a `ctl` by id does not take a `SecAction`, which has no operator. By
/// tag it does, and so does a removal at load.
#[test]
fn a_ctl_by_id_leaves_a_sec_action() {
    let loaded = loaded(
        "SecAction \"id:1,phase:1,pass,ctl:ruleRemoveById=2,ctl:ruleRemoveById=2-3,\
         ctl:ruleRemoveByTag=T\"\n\
         SecAction \"id:2,phase:1,pass,tag:T\"\n\
         SecRule ARGS \"@unconditionalMatch\" \"id:3,phase:1,pass\"\n",
    );
    let effects = loaded.rules.effects.get(loaded.rules.links[0].effects);
    let (last, ctls) = effects.split_last().unwrap();
    assert_eq!(*last, Effect::Disrupt(Disruptive::Pass));
    let found: Vec<_> = ctls
        .iter()
        .map(|effect| match *effect {
            Effect::Ctl(Ctl::RemoveRules(rules)) => loaded.rules.indexes.get(rules),
            _ => panic!("{effect:?}"),
        })
        .collect();
    assert_eq!(found, [&[][..], &[2], &[1]]);
    assert_eq!(
        reports(&loaded),
        ["main.conf:1: skipped: id 2 matches no rule"]
    );
}

/// libmodsecurity reads the longest selector up to a `|`: here the expression is `a/b`.
#[test]
fn a_slash_inside_a_regex_selector() {
    let loaded = loaded("SecRule ARGS:/a/b/ \"@rx hit\" \"id:1,phase:2,pass\"\n");
    let targets = loaded.rules.targets.get(loaded.rules.links[0].targets);
    let Selector::Regex(regex) = targets[0].selector else {
        panic!("{:?}", targets[0]);
    };
    assert_eq!(loaded.rules.strings.get(regex), b"a/b");
}

/// The variables of the first rule as text: `~` before a regular expression, `!` before an
/// exclusion. Or the error.
fn variables(text: &str) -> String {
    let loaded = match run(text.as_bytes(), &MemoryLoader::new()) {
        Ok(loaded) => loaded,
        Err(error) => return error.to_string(),
    };
    assert_eq!(loaded.report.skips, [], "{text}");
    let rules = &loaded.rules;
    let show = |sign: &str, target: &Target| {
        let (kind, key) = match target.selector {
            Selector::All => ("", &b""[..]),
            Selector::Key(key) => (":", rules.keys.get(key)),
            Selector::Regex(regex) => (":~", rules.strings.get(regex)),
        };
        let key = String::from_utf8_lossy(key);
        let count = if target.count { "&" } else { "" };
        format!("{sign}{count}{}{kind}{key}", target.var.name())
    };
    let link = &rules.links[0];
    let mut out = Vec::new();
    out.extend(rules.targets.get(link.targets).iter().map(|t| show("", t)));
    let exclusions = rules.targets.get(link.exclusions);
    out.extend(exclusions.iter().map(|t| show("!", t)));
    for effect in rules.effects.get(link.effects) {
        if let Effect::Ctl(Ctl::RemoveTarget { target, .. }) = effect {
            out.push(show("-", target));
        }
    }
    out.join(" ")
}

/// Where a selector ends. All of this was compared with libmodsecurity 3.0.19.
#[test]
fn the_end_of_a_selector() {
    for (list, expected) in [
        ("ARGS:/a/", "ARGS:~a"),
        ("ARGS:/a/b/", "ARGS:~a/b"),
        ("ARGS:/a//b/", "ARGS:~a//b"),
        ("ARGS:/^a/$/", "ARGS:~^a/$"),
        (r"ARGS:/a\/b/", r"ARGS:~a\/b"),
        ("&ARGS:/a/b/", "&ARGS:~a/b"),
        // The longest expression in the item, commas included.
        ("ARGS:/a/b/|ARGS:c", "ARGS:~a/b ARGS:c"),
        ("ARGS:/a/b/,ARGS:c", "ARGS:~a/b ARGS:c"),
        ("ARGS:/a/|ARGS:/b/", "ARGS:~a ARGS:~b"),
        ("ARGS:/a/,ARGS:/b/", "ARGS:~a/,ARGS:/b"),
        ("ARGS:/a,b/", "ARGS:~a,b"),
        // Without a slash at the end it is a plain key.
        ("ARGS:/a", "ARGS:/a"),
        ("ARGS:/a/b", "ARGS:/a/b"),
        ("ARGS:/a/b/x,ARGS:c", "ARGS:/a/b/x ARGS:c"),
        ("ARGS:/a|ARGS:/b/", "ARGS:/a ARGS:~b"),
        ("ARGS:a/b/", "ARGS:a/b/"),
        ("ARGS:/", "ARGS:/"),
        // There is no empty expression.
        ("ARGS://", "ARGS://"),
        ("ARGS://,ARGS:/a,ARGS:c", "ARGS:// ARGS:/a ARGS:c"),
        ("ARGS:///", "ARGS:~/"),
        // Quoted.
        ("ARGS:'a'", "ARGS:a"),
        ("ARGS:'a/b'", "ARGS:a/b"),
        ("ARGS:'a,b'", "ARGS:a,b"),
        ("ARGS:'/a/b/'", "ARGS:~a/b"),
        ("ARGS:'/a|b/',ARGS:c", "ARGS:~a|b ARGS:c"),
        ("ARGS:a'b", "ARGS:a'b"),
    ] {
        for text in [
            format!("SecRule {list} \"@rx x\" \"id:1,phase:2,pass\"\n"),
            format!("SecRule \"{list}\" \"@rx x\" \"id:1,phase:2,pass\"\n"),
        ] {
            assert_eq!(variables(&text), expected, "{text}");
        }
    }
}

#[test]
fn a_malformed_selector() {
    for (list, expected) in [
        ("ARGS:", "empty selector"),
        ("ARGS:|ARGS:a", "empty selector"),
        ("ARGS:''", "empty selector"),
        ("ARGS:'//'", "empty selector"),
        ("ARGS:'a", "no closing quote for the selector"),
        ("ARGS:'/a'", "no closing slash for the selector"),
        ("ARGS:'/a/b'", "no closing slash for the selector"),
        ("ARGS:'/'", "no closing slash for the selector"),
        ("ARGS:'a'b", "unexpected text after ARGS"),
        ("ARGS:'/a/'b", "unexpected text after ARGS"),
        // Only quotes let an expression have a `|`, and nothing lets it have a blank.
        ("ARGS:/a|b/", "unexpected text after b"),
        ("ARGS:/a b/", "unexpected text after ARGS"),
        ("ARGS:'/a b/'", "a selector cannot have a blank"),
        ("ARGS:'a\tb'", "a selector cannot have a blank"),
        (
            "ARGS:'a|b'",
            "a selector that is not a regular expression has a |",
        ),
    ] {
        let text = format!("\nSecRule \"{list}\" \"@rx x\" \"id:1,phase:2,pass\"\n");
        assert_eq!(variables(&text), format!("main.conf:2: {expected}"));
        let text = format!(
            "SecRule ARGS \"@rx x\" \"id:1,phase:2,pass\"\nSecRuleUpdateTargetById 1 \"!{list}\"\n"
        );
        assert_eq!(variables(&text), format!("main.conf:2: {expected}"));
    }
}

/// The backslash that continues a line is not part of the key before it.
#[test]
fn a_selector_at_the_end_of_a_continued_line() {
    for newline in ["\n", "\r\n"] {
        let text = format!(
            "SecRule \"ARGS:a\\{newline}|ARGS:/b/c/\\{newline}|ARGS:d\" \"@rx x\" \"id:1,phase:2,pass\"\n"
        );
        assert_eq!(variables(&text), "ARGS:a ARGS:~b/c ARGS:d");
    }
}

#[test]
fn a_slash_inside_the_expression_of_an_exclusion() {
    let rule = "\"@rx x\" \"id:1,phase:2,pass,msg:'M',tag:'T'\"\n";
    for text in [
        format!("SecRule ARGS|!ARGS:/a/b/ {rule}"),
        format!("SecRule \"ARGS|!ARGS:'/a/b/'\" {rule}"),
        format!("SecRule ARGS {rule}SecRuleUpdateTargetById 1 !ARGS:/a/b/\n"),
        format!("SecRule ARGS {rule}SecRuleUpdateTargetById 1 \"!ARGS:/a/b/\"\n"),
        format!("SecRule ARGS {rule}SecRuleUpdateTargetByTag T \"!ARGS:/a/b/\"\n"),
        format!("SecRule ARGS {rule}SecRuleUpdateTargetByMsg M \"!ARGS:'/a/b/'\"\n"),
    ] {
        assert_eq!(variables(&text), "ARGS !ARGS:~a/b", "{text}");
    }
}

/// As libmodsecurity: slashes and quotes in a `ctl` target are part of the key. Reading
/// them as an expression would take more variables out of the inspection.
#[test]
fn the_target_of_a_ctl_is_a_plain_key() {
    let variables = |target: &str| {
        variables(&format!(
            "SecAction \"id:9,phase:1,pass,ctl:ruleRemoveTargetById=1;{target},nolog\"\n\
             SecRule ARGS \"@rx x\" \"id:1,phase:2,pass\"\n"
        ))
    };
    for (target, expected) in [
        ("ARGS", "-ARGS"),
        ("ARGS:a", "-ARGS:a"),
        ("ARGS:/a/", "-ARGS:/a/"),
        ("ARGS:/a/b/", "-ARGS:/a/b/"),
        ("ARGS:'/a/'", "-ARGS:'/a/'"),
        ("ARGS:'a", "-ARGS:'a"),
        ("ARGS://", "-ARGS://"),
    ] {
        assert_eq!(variables(target), expected);
    }
    for (target, expected) in [
        (
            "!ARGS:a",
            "main.conf:1: the variable to remove has a sign before it",
        ),
        (
            "ARGS:a|ARGS:b",
            "main.conf:1: only one variable can be removed at a time",
        ),
        (
            "ARGS:/a b/",
            "main.conf:1: only one variable can be removed at a time",
        ),
        ("", "main.conf:1: a variable was expected here"),
    ] {
        assert_eq!(variables(target), expected);
    }
}

/// An empty or impossible key must not take out the whole collection.
#[test]
fn a_ctl_target_that_fits_no_key_is_reported() {
    for target in ["ARGS:", "ARGS.a", "REQUEST_URI:x"] {
        let loaded = loaded(&format!(
            "SecAction \"id:9,phase:1,pass,ctl:ruleRemoveTargetById=1;{target}\"\n\
             SecRule ARGS \"@rx x\" \"id:1,phase:2,pass\"\n"
        ));
        assert_eq!(loaded.rules.len(), 1);
        let skip = &loaded.report.skips[0];
        assert_eq!(skip.reason, Unsupported::Selector);
        assert_eq!((skip.id, skip.item.as_str()), (Some(9), target));
    }
}

/// As libmodsecurity: every link of a chain is updated for its own id, tag or message.
#[test]
fn an_update_of_a_chain_looks_at_each_link() {
    for (which, head, child) in [("ById 1", 1, 0), ("ByTag T", 0, 1), ("ByMsg M", 0, 1)] {
        let loaded = loaded(&format!(
            "SecRule ARGS \"a\" \"id:1,phase:2,pass,chain\"\n\
             SecRule ARGS \"b\" \"tag:T,msg:M\"\n\
             SecRuleUpdateTarget{which} \"!ARGS:x\"\n"
        ));
        assert_eq!(loaded.report.skips, []);
        let rules = &loaded.rules;
        let count = |link: usize| rules.targets.get(rules.links[link].exclusions).len();
        assert_eq!((count(0), count(1)), (head, child), "{which}");
    }
}

/// Many names that start with a slash, in one item. Searching the rest of the item again
/// for each of them would take hours here.
#[test]
fn a_long_list_of_slashes_takes_linear_time() {
    let count = 1 << 18;
    let text = format!(
        "SecRule \"ARGS:/a{}\" \"@rx x\" \"id:1,phase:2,pass\"\n",
        ",ARGS:/a".repeat(count - 1)
    );
    let loaded = loaded(&text);
    let targets = loaded.rules.targets.get(loaded.rules.links[0].targets);
    assert_eq!(targets.len(), count);
}

/// Many macros in one text. Each of them could start a selector `/.../`, and searching the
/// rest of the text again for its end would take hours here.
#[test]
fn a_long_text_of_macros_takes_linear_time() {
    let count = 1 << 18;
    for (unit, end) in [("%{tx.a}", ""), ("%{tx./a}", ""), ("%{tx./a}", " /}")] {
        let text = format!(
            "SecAction \"id:1,phase:2,pass,setvar:'tx.b={}{end}'\"\n",
            unit.repeat(count)
        );
        let loaded = loaded(&text);
        assert_eq!(loaded.report.skips, [], "{unit}{end}");
        assert!(!loaded.rules.is_empty(), "{unit}{end}");
    }
}

fn reports(of: &Loaded) -> Vec<String> {
    of.report.skips.iter().map(ToString::to_string).collect()
}

fn fails(text: &str) -> String {
    let error = run(text.as_bytes(), &MemoryLoader::new()).expect_err(text);
    error.to_string()
}

/// Wherever it stands in the list, a transformation that is not supported is reported, and
/// the rules that inherit it are left out.
#[test]
fn an_unsupported_transformation_in_the_default_actions() {
    for list in [
        "t:md5,initcol:ip=1",
        "initcol:ip=1,t:md5",
        "t:lowercase,t:md5",
    ] {
        let loaded = loaded(&format!(
            "SecDefaultAction \"phase:2,log,pass,{list}\"\n\
             SecRule ARGS \"@rx a\" \"id:1,phase:2,deny\"\n\
             SecRule ARGS \"@rx a\" \"id:2,phase:2,deny,t:none\"\n\
             SecRule ARGS \"@rx a\" \"id:3,phase:1,deny\"\n"
        ));
        let mut expected = vec![
            "main.conf:1: skipped: transformation md5 is not supported",
            "main.conf:2: rule 1 skipped: transformation md5 is not supported",
        ];
        if list.contains("initcol") {
            let initcol =
                "main.conf:1: skipped: action initcol in SecDefaultAction is not supported";
            expected.insert(usize::from(list.starts_with('t')), initcol);
        }
        assert_eq!(reports(&loaded), expected, "{list}");
        let ids: Vec<_> = loaded.rules.meta.iter().map(|meta| meta.id).collect();
        assert_eq!(ids, [3, 2]);
    }

    // `t` itself is not supported.
    let mut support = Support::crs();
    support.actions = Set::of(&[Action::Id, Action::Phase, Action::Pass]);
    let first = Source {
        name: "main.conf".into(),
        bytes: b"SecDefaultAction \"phase:2,pass,t:lowercase\"\n\
                 SecRule ARGS \"@rx a\" \"id:1,phase:2,pass\"\n"
            .into(),
    };
    let loaded = load(first, &MemoryLoader::new(), &support, &Limits::default()).unwrap();
    assert_eq!(loaded.rules.len(), 0);
    assert_eq!(loaded.report.skips.len(), 2, "{:?}", loaded.report.skips);
}

/// What `block` does must be known, so this is an error and not a report.
#[test]
fn a_disruptive_default_action_that_is_not_supported() {
    assert_eq!(
        fails("\nSecDefaultAction \"phase:2,log,proxy:http://a.example/\"\n"),
        "main.conf:2: proxy in SecDefaultAction is not supported"
    );

    let mut support = Support::crs();
    for name in ["drop", "allow", "redirect"] {
        support
            .actions
            .remove(Action::from_name(name.as_bytes()).unwrap());
    }
    for (list, name) in [
        ("drop", "drop"),
        ("allow", "allow"),
        ("allow:phase", "allow"),
        ("deny,redirect:http://a.example/", "redirect"),
    ] {
        let text = format!("SecDefaultAction \"phase:2,log,{list}\"\n");
        let error = with(&support, &text, &MemoryLoader::new()).expect_err(list);
        assert_eq!(
            error.message,
            format!("{name} in SecDefaultAction is not supported")
        );
    }

    // An address that cannot be built. A rule with it would be skipped.
    let error = fails("SecDefaultAction \"phase:2,log,deny,redirect:/%{GEO.a}\"\n");
    assert_eq!(
        error,
        "main.conf:1: %{GEO.a} in a default redirect is not supported"
    );

    // `block` cannot say what `block` does.
    for list in ["log", "log,block"] {
        let error = fails(&format!("SecDefaultAction \"phase:2,{list}\"\n"));
        assert_eq!(
            error,
            "main.conf:1: SecDefaultAction needs a disruptive action, such as pass"
        );
    }
}

#[test]
fn proxy_is_disruptive_but_cannot_be_a_default() {
    let support = everything();
    let loader = MemoryLoader::new();
    for (actions, expected) in [
        ("deny,proxy:/sample", "proxy"),
        ("proxy:/sample,deny", "deny"),
    ] {
        let text = format!("SecAction \"id:1,phase:2,{actions}\"\n");
        let loaded = with(&support, &text, &loader).unwrap();
        assert_eq!(effects(&loaded, 0), expected, "{text}");
    }

    for actions in ["proxy:/sample", "pass,proxy:/sample", "proxy:/sample,pass"] {
        let text = format!("\nSecDefaultAction \"phase:2,{actions}\"\n");
        let error = with(&support, &text, &loader).unwrap_err();
        assert_eq!(
            error.to_string(),
            "main.conf:2: proxy in SecDefaultAction is not supported",
            "{text}"
        );
    }

    let error = with(
        &support,
        "SecRule ARGS \"@rx a\" \"id:1,phase:2,chain\"\nSecRule ARGS \"@rx b\" \"proxy:/sample\"\n",
        &loader,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "main.conf:2: only the first rule of a chain can have a disruptive action"
    );
}

/// As libmodsecurity they do nothing here. It says nothing about them.
#[test]
fn capture_and_multi_match_as_default_actions_are_reported() {
    let loaded = loaded(
        "SecDefaultAction \"phase:2,log,pass,capture,multiMatch\"\n\
         SecRule ARGS \"@rx a\" \"id:1,phase:2,pass\"\n",
    );
    assert_eq!(
        reports(&loaded),
        [
            "main.conf:1: skipped: action capture in SecDefaultAction is not supported",
            "main.conf:1: skipped: action multiMatch in SecDefaultAction is not supported",
        ]
    );
    let link = &loaded.rules.links[0];
    assert!(!link.capture && !link.multi_match);
}

#[test]
fn a_target_change_for_an_id_range_is_reported_once_and_a_removal_is_not() {
    let loaded = loaded(
        "SecRule ARGS \"@rx a\" \"id:1,phase:2,pass\"\n\
         SecRule ARGS \"@rx a\" \"id:2,phase:2,pass\"\n\
         SecRuleUpdateTargetById 1-2 \"!ARGS:a|!ARGS:b\"\n\
         SecAction \"id:3,phase:1,pass,ctl:ruleRemoveTargetById=1-2;ARGS:c\"\n\
         SecRuleUpdateTargetById 2-2 \"!ARGS:d\"\n\
         SecRuleRemoveById 1-2\n",
    );
    // The removal takes both rules, so the ctl finds no target of rule 1 any more.
    let range = "id range 1-2 only changes the targets of its first id, as in 3.0.19";
    assert_eq!(
        reports(&loaded),
        [
            format!("main.conf:3: skipped: {range}"),
            format!("main.conf:4: skipped: {range}"),
        ]
    );
}

#[test]
fn every_removal_without_a_rule_is_reported() {
    let loaded = loaded(
        "SecRule ARGS \"@rx a\" \"id:1,phase:2,pass\"\n\
         SecRuleRemoveById 8 1 9 20-30\n\
         SecRuleUpdateTargetById 7 \"!ARGS:a|!ARGS:b\"\n",
    );
    assert_eq!(
        reports(&loaded),
        [
            "main.conf:2: skipped: id 8 matches no rule",
            "main.conf:2: skipped: id 9 matches no rule",
            "main.conf:2: skipped: id 20-30 matches no rule",
            // Two variables, one update.
            "main.conf:3: skipped: id 7 matches no rule",
        ]
    );
    assert_eq!(loaded.rules.len(), 0);
}

/// Two stray quotes must not hide the rules between them, and neither must a backslash at
/// the end of a line. libmodsecurity refuses all of these but the backslash, which it
/// takes as a part of the value.
#[test]
fn a_directive_does_not_swallow_the_next_lines() {
    const RULE: &str = "SecRule ARGS \"@rx a\" \"id:1,phase:2,deny\"";
    for (before, after, message) in [
        (
            "SecDebugLog /tmp/a\"",
            "SecAuditLog /tmp/b\"",
            "main.conf:1: no closing quote",
        ),
        (
            "SecDebugLog \"/tmp/a",
            "SecAuditLog /tmp/b\"",
            "main.conf:1: no closing quote",
        ),
        (
            "SecArgumentSeparator \"",
            "",
            "main.conf:1: no closing quote",
        ),
        (
            "SecDebugLog a\"b\\\"",
            "SecAuditLog \"",
            "main.conf:1: no closing quote",
        ),
        (
            "SecRuleRemoveById 5\"",
            "SecRuleRemoveById 6\"",
            "main.conf:1: no closing quote",
        ),
        (
            "SecRuleRemoveById \"5",
            "6\"",
            "main.conf:1: no closing quote",
        ),
        (
            "SecDebugLog /tmp/a \\",
            "",
            "main.conf:2: a directive after a backslash at the end of a line",
        ),
        (
            "SecDebugLog \\",
            "",
            "main.conf:2: a directive after a backslash at the end of a line",
        ),
        (
            "SecDebugLog \"/tmp/a\" \\\r",
            "",
            "main.conf:2: a directive after a backslash at the end of a line",
        ),
        (
            "SecDebugLog \"a \\",
            "SecAuditLog b\"",
            "main.conf:2: a directive after a backslash at the end of a line",
        ),
    ] {
        let text = format!("{before}\n{RULE}\n{after}\n");
        assert_eq!(fails(&text), message, "{text}");
    }

    for start in [
        "SecMarker \"a",
        "SecMarker \"a \\",
        "Include \"a",
        "SecRuleRemoveByTag \"a",
        "SecRuleRemoveByMsg \"a",
        "SecRuleUpdateTargetById \"1",
        "SecRuleUpdateTargetByTag \"a",
        "SecRuleUpdateTargetByMsg \"a",
        "SecRuleUpdateTargetByTag a \"!ARGS:/a",
    ] {
        let text = format!("{RULE}\n{start}\nSecMarker b/\" ARGS\n");
        assert_eq!(fails(&text), "main.conf:2: no closing quote", "{text}");
    }

    // One directive on two lines, and quotes that end where they should.
    for line in [
        "SecResponseBodyMimeType text/plain \\\n text/html",
        "SecResponseBodyMimeType \"text/plain \\\r\n text/html\"",
        "SecDebugLog \"a\\\"b\"",
        "SecDebugLog \"\"",
        "SecDebugLog a\"b\"",
        "SecDebugLog \"/tmp/a\" \\\n",
    ] {
        let loaded = loaded(&format!("{line}\n{RULE}\n"));
        assert_eq!(loaded.rules.len(), 1, "{line}");
        assert_eq!(loaded.report.skips.len(), 1, "{line}");
        assert_eq!(loaded.report.skips[0].reason, Unsupported::Directive);
    }
}

/// What a link does, in order, in the words of the rules.
fn effects(of: &Loaded, link: usize) -> String {
    let rules = &of.rules;
    let list = rules.effects.get(rules.links[link].effects);
    let words = list.iter().map(|effect| match *effect {
        Effect::SetVar { .. } => "setvar".into(),
        Effect::Ctl(Ctl::RuleEngine(mode)) => format!("{mode:?}"),
        Effect::Ctl(_) => "ctl".into(),
        Effect::Status(status) => status.to_string(),
        Effect::Disrupt(Disruptive::Pass) => "pass".into(),
        Effect::Disrupt(Disruptive::Deny) => "deny".into(),
        Effect::Disrupt(Disruptive::Drop) => "drop".into(),
        Effect::Disrupt(Disruptive::Allow(Allow::All)) => "allow".into(),
        Effect::Disrupt(Disruptive::Allow(Allow::Request)) => "allow:request".into(),
        Effect::Disrupt(Disruptive::Allow(Allow::Phase)) => "allow:phase".into(),
        Effect::Disrupt(Disruptive::Redirect(text)) => {
            let parts = rules.texts.get(text).iter().map(|part| match *part {
                Part::Literal(text) => String::from_utf8_lossy(rules.strings.get(text)),
                Part::Macro { .. } => "%".into(),
            });
            parts.collect()
        }
        Effect::Other { action, .. } => action.name().into(),
    });
    words.collect::<Vec<_>>().join(" ")
}

/// The order of 3.0.19: the status of the defaults, the actions of the rule as written with
/// the disruptive defaults for every `block`, and the last disruptive action of the rule.
#[test]
fn what_a_rule_does_at_the_end_and_in_which_order() {
    const DENY: &str = "phase:2,log,deny,status:501";
    const PASS: &str = "phase:2,log,pass,status:501";
    const TWO: &str = "phase:2,status:401,redirect:/a%{ARGS.a},deny,status:402";
    for (default, actions, expected) in [
        ("", "log", ""),
        ("", "deny", "deny"),
        ("", "drop", "drop"),
        ("", "deny,block", "deny"),
        ("", "block", ""),
        ("", "deny,pass", "pass"),
        ("", "redirect:'/b,c',status:301", "301 /b,c"),
        ("", "redirect:/%{ARGS.a}/c,allow", "allow"),
        ("", "allow:PHASE", "allow:phase"),
        ("", "allow:request", "allow:request"),
        (
            "",
            "deny,setvar:tx.a=1,status:404,status:405",
            "setvar 404 405 deny",
        ),
        (DENY, "log", "501"),
        (DENY, "deny,status:404", "501 404 deny"),
        (DENY, "status:404,block", "501 404 deny"),
        (DENY, "block,status:404", "501 deny 404"),
        (DENY, "pass,block", "501 deny pass"),
        (DENY, "block,pass", "501 deny pass"),
        (PASS, "deny,block", "501 pass deny"),
        (PASS, "status:404,deny,block", "501 404 pass deny"),
        (PASS, "block,status:404,deny", "501 pass 404 deny"),
        (DENY, "ctl:ruleEngine=on,block", "501 On deny"),
        (DENY, "block,ctl:ruleEngine=OFF,drop", "501 deny Off drop"),
        (
            DENY,
            "ctl:ruleEngine=DetectionOnly,setvar:tx.a=1",
            "501 DetectionOnly setvar",
        ),
        (TWO, "log", "402"),
        (TWO, "block", "402 /a% deny"),
        (
            TWO,
            "block,setvar:tx.a=1,block,allow",
            "402 /a% deny setvar /a% deny allow",
        ),
        (
            "phase:2,block,allow:request,block",
            "block",
            "allow:request",
        ),
        // Another phase.
        ("phase:1,deny,status:501", "block,status:404", "404"),
    ] {
        let mut text = String::new();
        if !default.is_empty() {
            text = format!("SecDefaultAction \"{default}\"\n");
        }
        let one = format!("{text}SecRule ARGS \"@rx a\" \"id:1,phase:2,{actions}\"\n");
        let action = format!("{text}SecAction \"id:1,phase:2,{actions}\"\n");
        for text in [&one, &action] {
            let loaded = loaded(text);
            assert_eq!(reports(&loaded), [""; 0], "{text}");
            assert_eq!(effects(&loaded, 0), expected, "{text}");
            assert_eq!(
                loaded.rules.meta[0].block,
                actions.split(',').any(|action| action == "block"),
                "{text}"
            );
        }
        // Every link has its own list, and the defaults of the phase of the first rule.
        let chain = format!(
            "{text}SecRule ARGS \"@rx a\" \"id:1,phase:2,{actions},chain\"\n\
             SecRule ARGS \"@rx b\" \"status:405,block\"\n"
        );
        let link = match default {
            DENY => "501 405 deny",
            PASS => "501 405 pass",
            TWO => "402 405 /a% deny",
            _ if default.starts_with("phase:2") => "405 allow:request",
            _ => "405",
        };
        let loaded = loaded(&chain);
        assert_eq!(effects(&loaded, 0), expected, "{chain}");
        assert_eq!(effects(&loaded, 1), link, "{chain}");
        assert!(loaded.rules.meta[1].block);
    }
}

/// A chain that is skipped takes its effects along, and only those.
#[test]
fn a_skipped_chain_leaves_no_effect_behind() {
    let loaded = loaded(
        "SecDefaultAction \"phase:2,deny,status:501\"\n\
         SecRule ARGS \"a\" \"id:1,phase:2,block,status:404,chain\"\n\
         SecRule ARGS \"@nope b\" \"block\"\n\
         SecRule ARGS \"a\" \"id:2,phase:2,redirect:/%{GEO.a}\"\n\
         SecRule ARGS \"a\" \"id:3,phase:2,status:405,block\"\n",
    );
    assert_eq!(loaded.rules.len(), 1);
    assert_eq!(loaded.report.skips.len(), 2);
    assert_eq!(effects(&loaded, 0), "501 405 deny");
}

/// 3.0.19 loads no rule set with these.
#[test]
fn disruptive_actions_that_are_broken() {
    for (actions, error) in [
        ("allow:other", "other is not a value for allow"),
        ("allow:", " is not a value for allow"),
        ("redirect", "redirect needs a value"),
        ("deny:x", "deny has no value"),
        ("status:4o4", "4o4 is not an HTTP status"),
    ] {
        for text in [
            format!("SecRule ARGS \"a\" \"id:1,phase:2,{actions}\"\n"),
            format!("SecDefaultAction \"phase:2,pass,{actions}\"\n"),
        ] {
            let found = fails(&text);
            assert!(found.contains(error), "{text}{found}");
        }
    }
    // This one it loads, and redirects to a line break.
    let error = fails("SecRule ARGS \"a\" \"id:1,phase:2,redirect:\"\n");
    assert!(error.contains("is not an address"), "{error}");

    for action in [
        "deny",
        "drop",
        "pass",
        "allow",
        "allow:phase",
        "redirect:/a",
        "block,deny",
    ] {
        let text =
            format!("SecRule ARGS \"a\" \"id:1,phase:2,chain\"\nSecRule ARGS \"a\" \"{action}\"\n");
        assert_eq!(
            fails(&text),
            "main.conf:2: only the first rule of a chain can have a disruptive action"
        );
    }
}

/// The disruptive defaults are copied for every `block`, so they count for the limit.
#[test]
fn the_disruptive_defaults_that_rules_take_have_a_limit() {
    let text = "SecDefaultAction \"phase:2,deny,drop,pass\"\n\
                SecRule ARGS \"a\" \"id:1,phase:2,block,block\"\n\
                SecRule ARGS \"a\" \"id:2,phase:2,deny\"\n\
                SecRule ARGS \"a\" \"id:3,phase:2,block\"\n";
    let with = |references| {
        let first = Source {
            name: "main.conf".into(),
            bytes: text.as_bytes().into(),
        };
        let limits = Limits {
            references,
            ..Limits::default()
        };
        load(first, &MemoryLoader::new(), &Support::crs(), &limits)
    };
    assert_eq!(with(9).unwrap().rules.len(), 3);
    assert_eq!(with(8).unwrap_err().line, 4);
    assert_eq!(with(5).unwrap_err().line, 2);
}

/// 65536 times 65536 is zero in 32 bits, and must not pass the limit there.
#[test]
fn the_limit_of_disruptive_defaults_does_not_wrap() {
    let many = 1 << 16;
    let text = format!(
        "SecDefaultAction \"phase:2,{}pass\"\nSecRule ARGS \"a\" \"{}id:1,phase:2\"\n",
        "deny,".repeat(many - 1),
        "block,".repeat(many),
    );
    let first = Source {
        name: "main.conf".into(),
        bytes: text.into_bytes().into(),
    };
    let loaded = load(
        first,
        &MemoryLoader::new(),
        &Support::crs(),
        &Limits::default(),
    );
    assert_eq!(loaded.unwrap_err().line, 2);
}

/// In any case, never in quotes, and the last one counts for all rules. Compared with
/// libmodsecurity 3.0.19.
#[test]
fn the_mode_of_the_engine() {
    assert_eq!(loaded("").rules.mode, Mode::DetectionOnly);
    for (text, mode) in [
        ("SecRuleEngine On", Mode::On),
        ("secruleengine on\r\n", Mode::On),
        ("SecRuleEngine  \tOFF  \n", Mode::Off),
        ("SecRuleEngine DETECTIONONLY", Mode::DetectionOnly),
        ("SecRuleEngine \\\n On\n", Mode::On),
        ("SecRuleEngine On # as it is\n", Mode::On),
        ("SecRuleEngine On#\n", Mode::On),
        ("SecRuleEngine Off\nSecRuleEngine On\n", Mode::On),
        ("SecRuleEngine On\nSecRuleEngine Off\n", Mode::Off),
    ] {
        let loaded = loaded(text);
        assert_eq!(loaded.rules.mode, mode, "{text:?}");
        assert_eq!(loaded.report.skips, [], "{text:?}");
        assert_eq!(loaded.report.counts.other, 0, "{text:?}");
        let lines = text.trim_end().split('\n').filter(|l| l.len() > 4);
        assert_eq!(
            loaded.report.counts.sec_rule_engine,
            lines.count(),
            "{text:?}"
        );
    }
    for value in ["", "Foo", "Onx", "\"On\"", "'On'", "On Off", "On \"\"", "1"] {
        let error = fails(&format!("\nSecRuleEngine {value}\n"));
        assert_eq!(
            error,
            "main.conf:2: SecRuleEngine needs On, Off or DetectionOnly, without quotes"
        );
    }
}

/// 0 is no id: no removal could find the rule.
#[test]
fn a_rule_with_id_0_has_no_id() {
    for id in ["0", "00"] {
        let error = fails(&format!(
            "SecRule ARGS \"@rx a\" \"id:{id},phase:2,pass\"\n"
        ));
        assert_eq!(error, "main.conf:1: the rule has no id");
    }
    let loaded = loaded("SecAction \"id:0,phase:2,pass\"\nSecRuleRemoveById 0\n");
    assert_eq!(loaded.rules.len(), 1);
    assert_eq!(
        reports(&loaded),
        ["main.conf:2: skipped: id 0 matches no rule"]
    );
}

/// An exclusion with the same name and key takes away a count too. Any other exclusion does
/// not change what is counted. Compared with libmodsecurity 3.0.19.
#[test]
fn an_exclusion_beside_a_count() {
    for (list, expected) in [
        ("&ARGS|!ARGS", ""),
        ("&ARGS:foo|!ARGS:foo", ""),
        ("&ARGS:/oo/|!ARGS:/oo/", ""),
        ("&ARGS:foo|&ARGS:bar|!ARGS:foo", "&ARGS:bar"),
        ("&ARGS|!ARGS:foo", "&ARGS"),
        ("&ARGS:foo|!ARGS", "&ARGS:foo"),
        ("&ARGS:foo|!ARGS:/oo/", "&ARGS:foo"),
        ("&ARGS:/oo/|!ARGS:foo", "&ARGS:~oo"),
        ("&ARGS|ARGS|!ARGS:foo", "&ARGS ARGS !ARGS:foo"),
        ("ARGS:foo|!ARGS", "ARGS:foo"),
        ("ARGS:/oo/|!ARGS", "ARGS:~oo"),
        ("ARGS|!ARGS", ""),
    ] {
        let rule = format!("SecRule {list} \"@gt 0\" \"id:1,phase:2,pass\"\n");
        assert_eq!(variables(&rule), expected, "{list}");
        let (targets, exclusion) = list.rsplit_once('|').unwrap();
        let update = format!(
            "SecRule {targets} \"@gt 0\" \"id:1,phase:2,pass\"\n\
             SecRuleUpdateTargetById 1 \"{exclusion}\"\n"
        );
        assert_eq!(variables(&update), expected, "{list}");
    }
}

/// The work for a rule grows with the default actions, so it counts against a limit.
#[test]
fn inherited_transformations_count_against_the_limit() {
    let text = "SecDefaultAction \"phase:2,pass,t:lowercase,t:length\"\n\
                SecRule ARGS \"@rx a\" \"id:1,phase:2,pass\"\n\
                SecRule ARGS \"@rx a\" \"id:2,phase:2,pass,t:none,t:length\"\n\
                SecRule ARGS \"@rx a\" \"id:3,phase:2,pass,t:sha1\"\n\
                SecRuleRemoveById 2\n";
    let with = |references| {
        let first = Source {
            name: "main.conf".into(),
            bytes: text.as_bytes().into(),
        };
        let limits = Limits {
            references,
            ..Limits::default()
        };
        load(first, &MemoryLoader::new(), &Support::crs(), &limits)
    };
    // Two for rule 1, two for rule 3 and one for the removal.
    assert_eq!(with(5).unwrap().rules.len(), 2);
    assert_eq!(with(4).unwrap_err().line, 5);
    assert_eq!(with(3).unwrap_err().line, 4);
    assert_eq!(with(1).unwrap_err().line, 2);
}

/// As libmodsecurity: `chain` on a `SecAction` binds nothing, so the next rule stands alone.
#[test]
fn a_chain_on_a_sec_action_takes_no_rule_along() {
    for (phase, problem) in [
        (2, "action chain in a SecAction is not supported"),
        (5, "phase 5 is not supported"),
    ] {
        let skip = format!("main.conf:1: rule 1 skipped: {problem}");
        let action = format!("SecAction \"id:1,phase:{phase},pass,chain\"\n");
        for disruptive in ["pass", "block", "deny"] {
            let loaded = loaded(&format!(
                "{action}SecRule ARGS \"a\" \"id:2,phase:2,{disruptive}\"\n"
            ));
            assert_eq!(reports(&loaded), [skip.as_str()], "{disruptive}");
            assert_eq!(loaded.rules.len(), 1);
            assert_eq!(loaded.rules.meta[0].id, 2);
        }
        assert_eq!(reports(&loaded(&action)), [skip.as_str()]);
        assert_eq!(
            fails(&format!("{action}SecRule ARGS \"a\" \"t:none\"\n")),
            "main.conf:2: the rule has no id"
        );
    }
}

#[test]
fn a_pattern_without_an_operator_needs_rx() {
    let mut support = Support::crs();
    support.operators = Set::of(&[Op::Streq]);
    let first = Source {
        name: "main.conf".into(),
        bytes: b"SecRule ARGS \"a\" \"id:1,phase:2,pass\"\n\
                 SecRule ARGS \"!a\" \"id:2,phase:2,pass\"\n\
                 SecRule ARGS \"@streq a\" \"id:3,phase:2,pass\"\n"
            .into(),
    };
    let loaded = load(first, &MemoryLoader::new(), &support, &Limits::default()).unwrap();
    assert_eq!(
        reports(&loaded),
        [
            "main.conf:1: rule 1 skipped: operator @rx is not supported",
            "main.conf:2: rule 2 skipped: operator @rx is not supported",
        ]
    );
    assert_eq!(loaded.rules.len(), 1);
}

#[test]
fn a_chain_needs_the_chain_action() {
    let mut support = Support::crs();
    support.actions = Set::of(&[Action::Id, Action::Phase, Action::Pass]);
    let first = Source {
        name: "main.conf".into(),
        bytes: b"SecRule ARGS \"a\" \"id:1,phase:2,pass,chain\"\n\
                 SecRule ARGS \"b\"\n\
                 SecRule ARGS \"c\" \"id:2,phase:2,pass\"\n"
            .into(),
    };
    let loaded = load(first, &MemoryLoader::new(), &support, &Limits::default()).unwrap();
    assert_eq!(
        reports(&loaded),
        ["main.conf:1: rule 1 skipped: action chain is not supported"]
    );
    assert_eq!(loaded.report.skips[0].rules, 2);
    assert_eq!(loaded.rules.len(), 1);
    assert_eq!(loaded.rules.meta[0].id, 2);
}

/// Gives every data file the same name. Its content is the name that was asked for.
struct OneName;

impl Loader for OneName {
    fn include(&self, _: &str, _: &str, _: usize) -> Result<Vec<Source<'_>>, String> {
        Err("not found".into())
    }

    fn data(&self, name: &str, _: &str, _: usize) -> Result<Source<'_>, String> {
        Ok(Source {
            name: "words".into(),
            bytes: name.as_bytes().to_vec().into(),
        })
    }
}

#[test]
fn data_files_with_one_name_keep_their_own_bytes() {
    let first = Source {
        name: "main.conf".into(),
        bytes: b"SecRule ARGS \"@pmFromFile a\" \"id:1,phase:2,pass\"\n\
                 SecRule ARGS \"@pmFromFile b\" \"id:2,phase:2,pass\"\n\
                 SecRule ARGS \"@pmFromFile b\" \"id:3,phase:2,pass\"\n"
            .into(),
    };
    let loaded = load(first, &OneName, &Support::crs(), &Limits::default()).unwrap();
    let rules = &loaded.rules;
    let bytes: Vec<_> = rules
        .links
        .iter()
        .map(|link| {
            let operator = &rules.operators[link.operator.unwrap() as usize];
            let file = rules.indexes.get(operator.data.unwrap())[0];
            &rules.data[file as usize].bytes[..]
        })
        .collect();
    assert_eq!(bytes, [b"a", b"b", b"b"]);
    assert_eq!(rules.data.len(), 2);
}

#[test]
fn a_second_data_file_that_is_missing_is_an_error_with_its_line() {
    let files: MemoryLoader = [("one.data", "alpha\n")].into_iter().collect();
    let text = b"# rules\nSecRule ARGS \"@pmFromFile one.data  two.data\" \"id:1,phase:2,pass\"\n";
    let error = run(text, &files).unwrap_err();
    assert_eq!((&*error.file, error.line), ("main.conf", 2), "{error}");
    assert!(
        error.message.starts_with("cannot read two.data:"),
        "{error}"
    );
}

/// As libmodsecurity: blanks split the names for `@pmFromFile` only.
#[test]
fn ip_match_from_file_takes_one_name() {
    let text = b"SecRule ARGS \"@ipMatchFromFile a b\" \"id:1,phase:2,pass\"\n";
    let files: MemoryLoader = [("a", "10.0.0.1\n"), ("b", "10.0.0.2\n")]
        .into_iter()
        .collect();
    let text = std::str::from_utf8(text).unwrap();
    let error = with(&everything(), text, &files).unwrap_err();
    assert!(error.message.starts_with("cannot read a b:"), "{error}");
}

#[test]
fn a_ctl_takes_the_body_processors_that_libmodsecurity_has() {
    let rule = |value: &str| {
        format!("SecRule ARGS \"a\" \"id:1,phase:1,pass,ctl:requestBodyProcessor={value}\"\n")
    };
    for value in ["XML", "xml", "Json", "UrlEncoded"] {
        assert_eq!(loaded(&rule(value)).report.skips, [], "{value}");
    }
    for value in ["MULTIPART", "multipart", "MultiPart", "XMLx"] {
        let of = loaded(&rule(value));
        assert_eq!(of.rules.len(), 0, "{value}");
        let [skip] = &of.report.skips[..] else {
            panic!("{value}: {:?}", of.report.skips);
        };
        assert_eq!(skip.reason, Unsupported::Ctl, "{value}");
        assert!(skip.item.ends_with(value), "{value}: {}", skip.item);
        assert_eq!((&*skip.file, skip.line), ("main.conf", 1), "{value}");
    }
}

#[test]
fn a_ctl_of_the_engine_takes_the_values_that_libmodsecurity_has() {
    let rule = |action: &str| format!("SecRule ARGS \"a\" \"id:1,phase:1,pass,ctl:{action}\"\n");
    for (action, effect) in [
        ("ruleEngine=On", "On pass"),
        ("RuleEngine=off", "Off pass"),
        ("ruleEngine=DETECTIONONLY", "DetectionOnly pass"),
        ("forceRequestBodyVariable=On", "ctl pass"),
        ("forceRequestBodyVariable=oFF", "ctl pass"),
    ] {
        let loaded = loaded(&rule(action));
        assert_eq!(loaded.report.skips, [], "{action}");
        assert_eq!(effects(&loaded, 0), effect, "{action}");
    }
    // 3.0.19 loads no rule set with these.
    for action in [
        "ruleEngine=",
        "ruleEngine=Foo",
        "ruleEngine=Offx",
        "forceRequestBodyVariable=",
        "forceRequestBodyVariable=DetectionOnly",
    ] {
        let text = rule(action);
        let error = run(text.as_bytes(), &MemoryLoader::new()).err();
        let error = error.unwrap_or_else(|| panic!("{action} was accepted"));
        assert!(error.to_string().contains("needs On"), "{action}: {error}");
    }
}

/// An update reads its list to the end, also after a variable that is not supported.
#[test]
fn an_update_reads_its_whole_list() {
    const RULE: &str = "SecRule ARGS \"a\" \"id:1,phase:2,pass\"\n";
    for list in ["!GEO|!ARGS:", "!NOSUCH|!ARGS:", "!ARGS:|!GEO"] {
        assert_eq!(
            fails(&format!("{RULE}SecRuleUpdateTargetById 1 \"{list}\"\n")),
            "main.conf:2: empty selector",
            "{list}"
        );
    }
    let loaded = loaded(&format!(
        "{RULE}SecRuleUpdateTargetById 1 \"!ARGS:x|!GEO|!NOSUCH|!ARGS:y\"\n"
    ));
    assert_eq!(
        reports(&loaded),
        ["main.conf:2: skipped: variable GEO is not supported"]
    );
    let exclusions = loaded.rules.links[0].exclusions;
    assert_eq!(loaded.rules.targets.get(exclusions), []);
}

fn with(support: &Support, text: &str, loader: &dyn Loader) -> Result<Loaded, Error> {
    let first = Source {
        name: "main.conf".into(),
        bytes: text.as_bytes().into(),
    };
    load(first, loader, support, &Limits::default())
}

/// A backslash in an id list only joins two lines. Elsewhere it would make two ids of one.
#[test]
fn a_backslash_in_an_id_list() {
    const RULES: &str = "SecRule ARGS \"a\" \"id:1,phase:2,pass\"\n\
                         SecRule ARGS \"a\" \"id:2,phase:2,pass\"\n";
    for list in ["1\\2", "1\\ 2", "\\1", "1\\,2", "1\\ ", "1\\-3"] {
        let error = fails(&format!("{RULES}SecRuleRemoveById {list}\n"));
        assert!(error.ends_with("is not a rule id or a range"), "{error}");
    }
    for (list, left) in [
        ("1 \\\n2\n", 0),
        ("1 \\\r\n2\r\n", 0),
        ("1\\\n", 1),
        ("1\\\r\n", 1),
        ("1\\", 1),
    ] {
        let loaded = loaded(&format!("{RULES}SecRuleRemoveById {list}"));
        assert_eq!(loaded.report.skips, [], "{list:?}");
        assert_eq!(loaded.rules.len(), left, "{list:?}");
    }
}

/// Answers every `Include` with no file.
struct NoFile;

impl Loader for NoFile {
    fn include(&self, _: &str, _: &str, _: usize) -> Result<Vec<Source<'_>>, String> {
        Ok(Vec::new())
    }

    fn data(&self, _: &str, _: &str, _: usize) -> Result<Source<'_>, String> {
        Err("not found".into())
    }
}

#[test]
fn an_include_that_finds_no_file_is_an_error() {
    let error = with(&Support::crs(), "Include more.conf\n", &NoFile).expect_err("no file");
    assert_eq!(
        error.to_string(),
        "main.conf:1: cannot include more.conf: not found"
    );
}

/// A known action is refused for a missing or an extra value, supported or not. The value
/// of an action that is not supported is not read.
#[test]
fn a_value_is_checked_before_support() {
    for (action, message) in [
        ("drop:x", "drop has no value"),
        ("skip", "skip needs a value"),
    ] {
        let text = format!("SecRule ARGS \"a\" \"id:1,phase:2,{action}\"\n");
        assert_eq!(fails(&text), format!("main.conf:1: {message}"));
    }
    let loaded = loaded("SecRule ARGS \"a\" \"id:1,phase:2,exec:zzz\"\n");
    assert_eq!(
        reports(&loaded),
        ["main.conf:1: rule 1 skipped: action exec is not supported"]
    );
}

type Skips = Vec<(u64, Option<u64>)>;

/// The id of each link with `skipAfter`, and the id of the rule where it goes on. `None`
/// is the end of the phase.
fn skips_of(of: &Loaded) -> Skips {
    let rules = &of.rules;
    let mut found = Vec::new();
    for phase in 1..=2 {
        let end = rules.phase(phase).end;
        for rule in rules.phase(phase) {
            let head = rules.meta[rules.rule(rule).start].id;
            for link in rules.rule(rule) {
                if let Some(to) = rules.links[link].skip_to {
                    let to = to as usize;
                    assert!(to > rule && to <= end, "{head} goes to {to}");
                    let id = (to < end).then(|| rules.meta[rules.rule(to).start].id);
                    found.push((head, id));
                }
            }
        }
    }
    found
}

#[test]
fn skip_after_goes_to_the_next_marker() {
    let rule = |id: u32, phase: u32, more: &str| {
        format!("SecRule ARGS \"a\" \"id:{id},phase:{phase},pass{more}\"\n")
    };
    let r = |id| rule(id, 2, "");
    let skip = |id| rule(id, 2, ",skipAfter:E");
    let marker = "SecMarker E\n".to_string();
    let cases: Vec<(Vec<String>, Skips)> = vec![
        // A marker that is repeated.
        (
            vec![skip(1), r(2), marker.clone(), r(3), marker.clone(), r(4)],
            vec![(1, Some(3))],
        ),
        // The marker is before the rule, or there is none, or it differs in case.
        (vec![marker.clone(), skip(1), r(2)], vec![(1, None)]),
        (
            vec![skip(1), r(2), "SecMarker X\n".into(), r(3)],
            vec![(1, None)],
        ),
        (
            vec![skip(1), r(2), "SecMarker e\n".into(), r(3)],
            vec![(1, None)],
        ),
        (
            vec![skip(1), r(2), "SecMarker \"E\"\n".into(), r(3)],
            vec![(1, Some(3))],
        ),
        // A removed rule before the marker, after it, and a removed source.
        (
            vec![
                skip(1),
                r(2),
                r(3),
                marker.clone(),
                r(4),
                "SecRuleRemoveById 3\n".into(),
            ],
            vec![(1, Some(4))],
        ),
        (
            vec![
                skip(1),
                r(2),
                marker.clone(),
                r(4),
                r(5),
                "SecRuleRemoveById 4\n".into(),
            ],
            vec![(1, Some(5))],
        ),
        (
            vec![
                skip(1),
                r(2),
                marker.clone(),
                "SecRuleRemoveById 1\n".into(),
            ],
            vec![],
        ),
        // In the first and in the second link of a chain.
        (
            vec![
                rule(1, 2, ",skipAfter:E,chain"),
                "SecRule ARGS \"b\"\n".into(),
                r(2),
                marker.clone(),
                r(3),
            ],
            vec![(1, Some(3))],
        ),
        (
            vec![
                rule(1, 2, ",chain"),
                "SecRule ARGS \"b\" \"skipAfter:E\"\n".into(),
                r(2),
                marker.clone(),
                r(3),
            ],
            vec![(1, Some(3))],
        ),
        // A rule that is not supported, before the marker.
        (
            vec![skip(1), rule(2, 2, ",initcol:ip=1"), marker.clone(), r(3)],
            vec![(1, Some(3))],
        ),
        // Every marker counts in every phase.
        (
            vec![
                skip(1),
                rule(10, 1, ",skipAfter:E"),
                rule(11, 1, ""),
                marker.clone(),
                rule(12, 1, ""),
                r(3),
            ],
            vec![(10, Some(12)), (1, Some(3))],
        ),
    ];
    for (lines, want) in cases {
        let text = lines.concat();
        assert_eq!(skips_of(&loaded(&text)), want, "{text}");
    }
}

/// A caller that supports every name.
fn everything() -> Support {
    Support {
        vars: Set::all(),
        operators: Set::all(),
        transforms: Set::all(),
        actions: Set::all(),
        ctls: Set::all(),
        phases: [true; 5],
    }
}

/// A loader of the caller: two files for one `Include`, and one name for all files.
struct SameName;

impl Loader for SameName {
    fn include(&self, _: &str, _: &str, _: usize) -> Result<Vec<Source<'_>>, String> {
        let file = |id: u32| Source {
            name: "same".into(),
            bytes: format!("SecRule ARGS \"a\" \"id:{id},phase:2,pass\"\n")
                .into_bytes()
                .into(),
        };
        Ok(vec![file(1), file(2)])
    }

    fn data(&self, name: &str, _: &str, _: usize) -> Result<Source<'_>, String> {
        Ok(Source {
            name: "same".into(),
            bytes: name.as_bytes().to_vec().into(),
        })
    }
}

fn accepted(text: &str) -> Loaded {
    let loaded = with(&everything(), text, &SameName).unwrap_or_else(|e| panic!("{text}{e}"));
    assert_eq!(loaded.report.skips, [], "{text}");
    loaded
}

/// With everything supported, each name ends up in the rule set.
#[test]
fn no_name_is_lost_with_everything_supported() {
    let loaded = accepted("Include x\n");
    let ids: Vec<_> = loaded.rules.meta.iter().map(|meta| meta.id).collect();
    assert_eq!(ids, [1, 2]);

    for &var in Var::ALL {
        // XML is only read through an XPath.
        let xpath = if var == Var::Xml { ":/*" } else { "" };
        let text = format!(
            "SecRule {}{xpath} \"a\" \"id:1,phase:2,pass\"\n",
            var.name()
        );
        let loaded = accepted(&text);
        let targets = loaded.rules.targets.get(loaded.rules.links[0].targets);
        assert_eq!(targets.len(), 1, "{text}");
        assert_eq!(targets[0].var, var, "{text}");
    }
    for &op in Op::ALL {
        let text = format!("SecRule ARGS \"@{} w\" \"id:1,phase:2,pass\"\n", op.name());
        let loaded = accepted(&text);
        assert_eq!(argument(&loaded, 0), (op, &b"w"[..]), "{text}");
        let data = loaded.rules.data.first().map(|data| &data.bytes[..]);
        assert_eq!(data, op.reads_file().then_some(&b"w"[..]), "{text}");
    }
    for &transform in Transform::ALL {
        let name = transform.name();
        let text = format!("SecRule ARGS \"a\" \"id:1,phase:2,pass,t:{name}\"\n");
        let loaded = accepted(&text);
        let chain = loaded
            .rules
            .transforms
            .get(loaded.rules.links[0].transforms);
        assert_eq!(chain, [transform], "{text}");
    }
    for &name in CtlName::ALL {
        let value = match name {
            CtlName::RuleRemoveById => "5",
            CtlName::RuleRemoveByMsg => "m",
            CtlName::RuleRemoveByTag => "g",
            CtlName::RuleRemoveTargetById => "5;ARGS:a",
            CtlName::RuleRemoveTargetByMsg => "m;ARGS:a",
            CtlName::RuleRemoveTargetByTag => "g;ARGS:a",
            CtlName::RequestBodyProcessor => "XML",
            _ => "On",
        };
        let text = format!(
            "SecRule ARGS \"a\" \"id:1,phase:2,pass,ctl:{}={value}\"\n\
             SecRule ARGS \"a\" \"id:5,phase:2,pass,msg:m,tag:g\"\n",
            name.name()
        );
        let loaded = accepted(&text);
        let effects = loaded.rules.effects.get(loaded.rules.links[0].effects);
        assert!(matches!(effects, [Effect::Ctl(_), _]), "{text}{effects:?}");
    }
    for phase in 1..=5 {
        let loaded = accepted(&format!("SecAction \"id:1,phase:{phase},pass\"\n"));
        assert_eq!(loaded.rules.phase(phase).len(), 1, "phase {phase}");
    }
}

/// Every action changes the rule, or is kept for the caller as `Effect::Other`.
#[test]
fn no_action_is_lost_with_everything_supported() {
    for &action in Action::ALL {
        let name = action.name();
        let item = match action {
            // These two only say how good the rule is.
            Action::Accuracy | Action::Maturity => continue,
            // Read by every other case.
            Action::Id | Action::Phase => continue,
            Action::AuditLog
            | Action::Block
            | Action::Capture
            | Action::Chain
            | Action::Deny
            | Action::Drop
            | Action::Log
            | Action::MultiMatch
            | Action::NoAuditLog
            | Action::NoLog
            | Action::Pass => name.to_owned(),
            Action::Status => format!("{name}:418"),
            Action::Allow => format!("{name}:phase"),
            Action::Severity => format!("{name}:2"),
            Action::T => format!("{name}:trim"),
            Action::SetVar => format!("{name}:tx.a=b"),
            Action::Ctl => format!("{name}:ruleEngine=Off"),
            _ => format!("{name}:v"),
        };
        let mut text = format!("SecRule ARGS \"a\" \"id:1,phase:2,{item}\"\n");
        if action == Action::Chain {
            text.push_str("SecRule ARGS \"b\"\n");
        }
        if action == Action::SkipAfter {
            text.push_str("SecRule ARGS \"a\" \"id:2,phase:2\"\nSecMarker v\n");
        }
        let loaded = accepted(&text);
        let (rules, link, meta) = (&loaded.rules, &loaded.rules.links[0], loaded.rules.meta[0]);
        let effects = rules.effects.get(link.effects);
        let kept = match action {
            Action::AuditLog => meta.log && meta.audit_log,
            Action::NoAuditLog => !meta.log && !meta.audit_log,
            Action::Log => meta.log,
            Action::NoLog => !meta.log,
            Action::Block => meta.block && effects.is_empty(),
            Action::Pass => effects == [Effect::Disrupt(Disruptive::Pass)],
            Action::Deny => effects == [Effect::Disrupt(Disruptive::Deny)],
            Action::Drop => effects == [Effect::Disrupt(Disruptive::Drop)],
            Action::Allow => effects == [Effect::Disrupt(Disruptive::Allow(Allow::Phase))],
            Action::Redirect => matches!(effects, [Effect::Disrupt(Disruptive::Redirect(_))]),
            Action::Capture => link.capture,
            Action::MultiMatch => link.multi_match,
            Action::Chain => rules.rule(0).len() == 2,
            Action::Status => effects == [Effect::Status(418)],
            Action::Severity => meta.severity == Some(Severity::Critical),
            Action::Msg => meta.msg.is_some(),
            Action::LogData => meta.logdata.is_some(),
            Action::Tag => rules.tags.get(meta.tags).len() == 1,
            Action::Ver => meta.ver.is_some(),
            Action::Rev => meta.rev.is_some(),
            Action::T => rules.transforms.get(link.transforms) == [Transform::Trim],
            Action::SkipAfter => link.skip_to == Some(2),
            Action::SetVar => matches!(effects, [Effect::SetVar { .. }]),
            Action::Ctl => matches!(effects, [Effect::Ctl(_)]),
            _ => matches!(effects, [Effect::Other { action: other, .. }] if *other == action),
        };
        assert!(kept, "{text}{meta:?} {effects:?}");
    }
}

/// In `SecDefaultAction` an action is refused, reported or handed on to the rules.
#[test]
fn no_default_action_is_lost_with_everything_supported() {
    for &action in Action::ALL {
        let name = action.name();
        let item = match action {
            // The phase of the defaults, and what a rule gets without them.
            Action::Phase | Action::Pass => continue,
            _ if action == Action::Status => format!("{name}:418"),
            Action::Allow => format!("{name}:phase"),
            Action::T => format!("{name}:trim"),
            Action::AuditLog
            | Action::Block
            | Action::Capture
            | Action::Chain
            | Action::Deny
            | Action::Drop
            | Action::Log
            | Action::MultiMatch
            | Action::NoAuditLog
            | Action::NoLog => name.to_owned(),
            Action::Ctl => format!("{name}:ruleEngine=Off"),
            Action::SetVar => format!("{name}:tx.a=b"),
            Action::Severity => format!("{name}:2"),
            Action::Id => format!("{name}:9"),
            _ => format!("{name}:v"),
        };
        let text = format!(
            "SecDefaultAction \"phase:2,pass,{item}\"\n\
             SecRule ARGS \"a\" \"id:1,phase:2,block\"\n"
        );
        let Ok(loaded) = with(&everything(), &text, &SameName) else {
            continue;
        };
        if !loaded.report.skips.is_empty() {
            continue;
        }
        let (link, meta) = (&loaded.rules.links[0], loaded.rules.meta[0]);
        let pass = Effect::Disrupt(Disruptive::Pass);
        let effects = loaded.rules.effects.get(link.effects);
        let second = |action| effects == [pass, Effect::Disrupt(action)];
        let kept = match action {
            // `block` beside `pass` does nothing, and the rules log without being told.
            Action::Block => effects == [pass],
            Action::Log => meta.log,
            Action::NoLog => !meta.log,
            Action::AuditLog => meta.log,
            Action::NoAuditLog => !meta.log,
            Action::Status => effects == [Effect::Status(418), pass],
            Action::Deny => second(Disruptive::Deny),
            Action::Drop => second(Disruptive::Drop),
            Action::Allow => second(Disruptive::Allow(Allow::Phase)),
            Action::Redirect => matches!(
                effects,
                [first, Effect::Disrupt(Disruptive::Redirect(_))] if *first == pass
            ),
            Action::T => loaded.rules.transforms.get(link.transforms) == [Transform::Trim],
            _ => false,
        };
        assert!(kept, "{text}{meta:?}");
    }
}

/// A name in a message cannot carry terminal codes into a log. A long one stays whole.
#[test]
fn a_name_in_a_message_has_no_control_characters() {
    let long = "d/".repeat(60);
    for (text, expected) in [
        (
            "Include \"a\x1b[31m\"\n".to_string(),
            "cannot include a [31m: not found".to_string(),
        ),
        (
            "Include \"a\rb\"\n".to_string(),
            "cannot include a b: not found".to_string(),
        ),
        (
            "SecRule ARGS \"@pmFromFile a\x1bb\" \"id:1,phase:2,pass\"\n".to_string(),
            "cannot read a b: not found".to_string(),
        ),
        (
            format!("Include {long}x\n"),
            format!("cannot include {long}x: not found"),
        ),
    ] {
        let error = run(text.as_bytes(), &MemoryLoader::new()).expect_err(&text);
        assert_eq!(error.message, expected);
    }
    // U+2028 and U+2029 end a line in some log viewers, in a quoted name and in a file name.
    let first = Source {
        name: "m\u{2028}n".into(),
        bytes: "Include \"a\u{2028}b\u{2029}c\"\n".as_bytes().into(),
    };
    let error = load(
        first,
        &MemoryLoader::new(),
        &Support::crs(),
        &Limits::default(),
    )
    .expect_err("missing include");
    assert_eq!(error.to_string(), "m n:1: cannot include a b c: not found");
}

/// The name of the file with the problem, in an error and in the report.
#[test]
fn a_file_name_in_a_message_has_no_control_characters() {
    let load_text = |text: &str| {
        let first = Source {
            name: "m\x1bn".into(),
            bytes: text.as_bytes().into(),
        };
        load(
            first,
            &MemoryLoader::new(),
            &Support::crs(),
            &Limits::default(),
        )
    };
    let error = load_text("Bogus\n").expect_err("unknown directive");
    assert!(error.to_string().starts_with("m n:1: "), "{error}");
    let loaded = load_text("SecAuditEngine On\n").unwrap();
    assert_eq!(
        reports(&loaded),
        ["m n:1: skipped: directive SecAuditEngine is not supported"]
    );
}

/// A directive between the links of a chain neither joins the chain nor is lost with it.
#[test]
fn a_directive_between_the_links_of_a_chain() {
    for (operator, rules) in [("b", 3), ("@nope b", 2)] {
        let loaded = loaded(&format!(
            "SecRule ARGS \"a\" \"id:1,phase:2,pass\"\n\
             SecRule ARGS \"a\" \"id:2,phase:2,pass,chain\"\n\
             SecRuleUpdateTargetById 1 \"!ARGS:x\"\n\
             SecRule ARGS \"{operator}\" \"t:none\"\n\
             SecRule ARGS \"c\" \"id:3,phase:2,pass\"\n"
        ));
        assert_eq!(loaded.rules.len(), rules, "{operator}");
        let first = loaded.rules.links[0].exclusions;
        assert_eq!(loaded.rules.targets.get(first).len(), 1, "{operator}");
    }
}

/// An argument without a macro that expands is what libmodsecurity 3.0.19 compares.
#[test]
fn an_operator_argument_with_percent_signs() {
    for (written, read) in [
        ("@streq x%{}", &b"x"[..]),
        ("@contains a%{}b", b"ab"),
        ("@rx %{}", b""),
        ("@streq %%{tx.a}", b"%%{tx.a}"),
        ("@rx %{2}", b"%{2}"),
    ] {
        let loaded = loaded(&format!(
            "SecRule ARGS \"{written}\" \"id:1,phase:2,pass\"\n"
        ));
        assert_eq!(loaded.report.skips, [], "{written}");
        assert_eq!(argument(&loaded, 0).1, read, "{written}");
        let operator = loaded.rules.links[0].operator.unwrap() as usize;
        assert_eq!(loaded.rules.operators[operator].macros, None, "{written}");
    }
}

/// A rule is found by its message as it is read, and by the same spelling.
#[test]
fn a_message_with_an_empty_macro_is_found() {
    for (name, left) in [("ab", 0), ("a%{}b", 0), ("a", 1)] {
        let loaded = loaded(&format!(
            "SecAction \"id:1,phase:2,pass,msg:'a%{{}}b'\"\nSecRuleRemoveByMsg \"{name}\"\n"
        ));
        assert_eq!(loaded.rules.links.len(), left, "{name}");
    }
}

#[test]
fn removal_by_message_compares_literal_and_macro_parts() {
    for (name, left) in [
        ("hello %{tx.name}!", 0),
        ("hello %{TX.NAME}!", 0),
        ("hello %{tx.other}!", 1),
        ("hello %{tx.name}?", 1),
    ] {
        let rules = format!(
            "SecAction \"id:1,phase:2,pass,msg:'hello %{{tx.name}}!'\"\nSecRuleRemoveByMsg \"{name}\"\n"
        );
        assert_eq!(loaded(&rules).rules.len(), left, "{name}");
    }
}

#[test]
fn invalid_defaults_and_unkeyed_targets_report_their_location() {
    for (text, message) in [
        (
            "SecDefaultAction \"phase:2,pass,t:none\"",
            "SecDefaultAction cannot have t:none",
        ),
        (
            "SecDefaultAction \"phase:2,pass\"\nSecDefaultAction \"phase:2,deny\"",
            "there is another SecDefaultAction for phase 2",
        ),
        (
            "SecRule REQUEST_METHOD:key \"@streq GET\" \"id:1,phase:1,pass\"",
            "REQUEST_METHOD has no keys",
        ),
    ] {
        let error = run(text.as_bytes(), &MemoryLoader::new()).unwrap_err();
        assert_eq!(error.message, message, "{text}");
        assert_eq!(error.line, if text.contains('\n') { 2 } else { 1 });
    }
}

#[test]
fn pool_views_and_invalid_phases_are_consistent() {
    let rules = loaded("SecRule ARGS \"@streq hello\" \"id:1,phase:2,pass\"\n").rules;
    let pool = &rules.strings;
    assert!(!pool.is_empty());
    assert_eq!(pool.iter().count(), pool.len());
    assert!(pool.heap_size() >= pool.iter().map(<[u8]>::len).sum::<usize>());
    let id = rules.operators[0].argument;
    assert_eq!(format!("{id:?}"), format!("#{}", id.index()));
    assert_eq!(pool.iter().nth(id.index()), Some(pool.get(id)));
    assert_eq!(rules.phase(0), 0..0);
    assert_eq!(rules.phase(6), 0..0);
}

#[test]
fn a_skip_without_an_id_displays_its_rule_count_context() {
    let skip = Skip {
        file: "rules.conf".into(),
        line: 4,
        id: None,
        rules: 1,
        reason: Unsupported::Variable,
        item: "GEO".into(),
    };
    assert_eq!(
        skip.to_string(),
        "rules.conf:4: rule without id skipped: variable GEO is not supported"
    );
}

#[test]
fn file_limit_counts_the_initial_file_and_each_include() {
    let files: MemoryLoader = [("extra.conf", "SecAction \"id:1,phase:2,pass\"\n")]
        .into_iter()
        .collect();
    let source = || Source {
        name: "main.conf".into(),
        bytes: b"Include extra.conf\n".as_slice().into(),
    };
    let limits = Limits {
        files: 0,
        ..Limits::default()
    };
    let error = load(source(), &files, &Support::crs(), &limits).unwrap_err();
    assert_eq!((&*error.file, error.line), ("main.conf", 0));
    assert_eq!(error.message, "more than 0 files");

    let limits = Limits { files: 1, ..limits };
    let error = load(source(), &files, &Support::crs(), &limits).unwrap_err();
    assert_eq!((&*error.file, error.line), ("main.conf", 1));
    assert_eq!(
        error.message,
        "cannot include extra.conf: more than 1 files"
    );

    let limits = Limits { files: 2, ..limits };
    assert_eq!(
        load(source(), &files, &Support::crs(), &limits)
            .unwrap()
            .rules
            .len(),
        1
    );
}

/// A selector `/.../` in a macro is a regular expression in libmodsecurity 3.0.19. A
/// name is not read in its place: the rule is left out and reported.
#[test]
fn a_regular_expression_in_a_macro_is_not_supported() {
    for written in [
        "%{tx./^ab/}",
        "%{TX:/b/}",
        "%{tx./a}b/}",
        "%{tx./a/x/}",
        "%{request_headers./x-/}",
        "%{args./a/}",
    ] {
        for rule in [
            format!("SecRule ARGS \"@streq {written}\" \"id:7,phase:2,pass\""),
            format!("SecAction \"id:7,phase:2,pass,msg:'{written}'\""),
            format!("SecAction \"id:7,phase:2,pass,setvar:'tx.b={written}'\""),
            format!("SecAction \"id:7,phase:2,pass,setvar:'tx.{written}=1'\""),
        ] {
            let loaded = loaded(&format!("\n{rule}\n"));
            let skips = &loaded.report.skips;
            assert_eq!(skips.len(), 1, "{rule}");
            assert_eq!(
                (skips[0].id, skips[0].rules, skips[0].line, skips[0].reason),
                (Some(7), 1, 2, Unsupported::Macro),
                "{rule}"
            );
            assert_eq!(skips[0].item, written, "{rule}");
            assert_eq!(skips[0].file, "main.conf", "{rule}");
            assert!(loaded.rules.is_empty(), "{rule}");
        }
    }
    // The blank ends the search for the first macro only.
    let two = loaded("SecAction \"id:7,phase:2,pass,setvar:'tx.b=%{tx./a} %{tx./b/}'\"\n");
    assert_eq!(two.report.skips.len(), 1);
    assert_eq!(two.report.skips[0].item, "%{tx./b/}");
    // These are names.
    for written in [
        "%{tx./}",
        "%{tx./a}",
        "%{tx.a/}",
        "%{tx.//}",
        "%{tx./a/b}",
        "%{tx./a} /}",
        "%{tx./ /}",
    ] {
        let loaded = loaded(&format!(
            "SecAction \"id:7,phase:2,pass,setvar:'tx.b={written}'\"\n"
        ));
        assert_eq!(loaded.report.skips, [], "{written}");
    }
}

#[test]
fn long_unknown_directive_diagnostics_are_bounded() {
    for length in [79, 80, 81, 100] {
        let name = "Z".repeat(length);
        let error = run(format!("{name} value\n").as_bytes(), &MemoryLoader::new()).unwrap_err();
        let suffix = if length > 80 { "..." } else { "" };
        assert_eq!(
            error.to_string(),
            format!(
                "main.conf:1: unknown directive {}{suffix}",
                "Z".repeat(length.min(80))
            )
        );
    }
}

#[test]
fn unsupported_diagnostics_explain_each_reason() {
    use waf_engine::seclang::Skip;
    for (reason, message) in [
        (Unsupported::Selector, "selector example is not supported"),
        (Unsupported::Ctl, "ctl:example is not supported"),
        (
            Unsupported::Collection,
            "setvar on example is not supported",
        ),
        (Unsupported::Macro, "macro example is not supported"),
        (Unsupported::OpenChain, "the chain has no last rule"),
        (
            Unsupported::InComment,
            "example is part of the comment above it, which ends in a backslash",
        ),
        (Unsupported::NoSuchRule, "example matches no rule"),
        (
            Unsupported::IdRange,
            "id range example only changes the targets of its first id, as in 3.0.19",
        ),
    ] {
        let skip = Skip {
            file: "rules.conf".into(),
            line: 2,
            id: Some(7),
            rules: 1,
            reason,
            item: "example".into(),
        };
        assert_eq!(
            skip.to_string(),
            format!("rules.conf:2: rule 7 skipped: {message}")
        );
    }
}
