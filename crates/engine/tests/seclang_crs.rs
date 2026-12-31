// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Loads the pinned OWASP CRS, commit b8531dd5b, from the directory in `WAF_CRS_DIR`.
//! Without that variable nothing is checked, and the tests say so. A wrong directory fails.
//!
//! The expected numbers and lists were counted in the rule files with another program, not
//! taken from the parser. A new CRS version needs a new count.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use waf_engine::seclang::{
    Counts, Limits, Loaded, Loader, Selector, Skip, Source, Support, Unsupported, Var, load,
    wildcard_match,
};

/// 43 rules for phase 3.
const PHASE_3: &str = "
    950011 950013 950015 950017 950021 950100 951011 951013 951015 951017 952011 952013 \
    952015 952017 953011 953013 953015 953017 954011 954013 954015 954017 955011 955013 \
    955015 955017 956011 956013 956015 956017 959011 959013 959015 959017 959052 959053 \
    959054 959055 959101 959152 959153 959154 959155 \
";
/// 105 rules for phase 4.
const PHASE_4: &str = "
    950012 950014 950016 950018 950020 950022 950130 950140 950150 951012 951014 951016 \
    951018 951100 951110 951120 951130 951140 951150 951160 951170 951180 951190 951200 \
    951210 951220 951230 951240 951250 951260 952012 952014 952016 952018 952110 953012 \
    953014 953016 953018 953100 953101 953110 953120 953130 954012 954014 954016 954018 \
    954100 954101 954110 954120 954130 955012 955014 955016 955018 955100 955110 955120 \
    955130 955140 955150 955160 955170 955180 955190 955200 955210 955220 955230 955240 \
    955250 955260 955270 955280 955290 955300 955310 955320 955330 955340 955350 955400 \
    956012 956014 956016 956018 956100 956110 959012 959014 959016 959018 959059 959060 \
    959061 959062 959063 959100 959159 959160 959161 959162 959163 \
";
/// 13 rules for phase 5.
const PHASE_5: &str = "
    980041 980042 980043 980044 980045 980046 980047 980048 980049 980050 980051 980099 \
    980170 \
";

/// Skipped for something else than their phase: id, reason, item.
const OTHER: [(u64, Unsupported, &str); 5] = [
    (901320, Unsupported::Action, "initcol"),
    (901340, Unsupported::Ctl, "forceRequestBodyVariable"),
    (905100, Unsupported::Ctl, "auditEngine"),
    (905110, Unsupported::Ctl, "auditEngine"),
    (920480, Unsupported::Ctl, "forceRequestBodyVariable"),
];

/// Skipped rules that are a chain, with the number of `SecRule` lines. All others have one.
const CHAINS: [(u64, u32); 6] = [
    (901320, 3),
    (905100, 2),
    (905110, 3),
    (920480, 2),
    (954130, 2),
    (959101, 2),
];

/// Reads rule files from a directory, in the order of their names.
struct Disk {
    root: PathBuf,
}

impl Disk {
    /// `None` when there is nothing to test with.
    fn from_env() -> Option<Self> {
        let Some(root) = std::env::var_os("WAF_CRS_DIR") else {
            // Not `eprintln`: the test runner would hide it.
            let note = b"WAF_CRS_DIR is not set: NOTHING was checked with the CRS\n";
            std::io::stderr().write_all(note).unwrap();
            return None;
        };
        let root = PathBuf::from(root);
        assert!(
            root.join("rules").is_dir(),
            "WAF_CRS_DIR={} has no rules directory",
            root.display()
        );
        Some(Self { root })
    }

    fn read(&self, name: String) -> Result<Source<'static>, String> {
        let bytes = fs::read(self.root.join(&name)).map_err(|error| error.to_string())?;
        Ok(Source {
            name: name.into(),
            bytes: bytes.into(),
        })
    }

    fn load(&self, config: &str) -> Loaded {
        let first = Source {
            name: "main.conf".into(),
            bytes: config.as_bytes().into(),
        };
        load(first, self, &Support::crs(), &Limits::default())
            .unwrap_or_else(|error| panic!("{error}"))
    }
}

impl Loader for Disk {
    fn include(&self, pattern: &str, _: &str, _: usize) -> Result<Vec<Source<'_>>, String> {
        let directory = Path::new(pattern).parent().unwrap_or(Path::new(""));
        let mut names = Vec::new();
        let entries = fs::read_dir(self.root.join(directory)).map_err(|error| error.to_string())?;
        for entry in entries {
            let name = directory.join(entry.map_err(|error| error.to_string())?.file_name());
            let name = name.to_str().ok_or("a file name is not UTF-8")?.to_owned();
            if wildcard_match(pattern.as_bytes(), name.as_bytes()) {
                names.push(name);
            }
        }
        if names.is_empty() {
            return Err("not found".into());
        }
        names.sort();
        names.into_iter().map(|name| self.read(name)).collect()
    }

    fn data(&self, name: &str, from: &str, _: usize) -> Result<Source<'_>, String> {
        let name = Path::new(from).with_file_name(name);
        self.read(name.to_str().ok_or("not UTF-8")?.to_owned())
    }
}

const ALL: &str = "Include crs-setup.conf.example\nInclude rules/*.conf\n";

#[test]
fn every_directive_is_counted() {
    let Some(disk) = Disk::from_env() else { return };
    let expected = Counts {
        files: 28, // main.conf and 27 rule files
        sec_rule: 711,
        sec_action: 8,
        sec_marker: 31,
        sec_component_signature: 1,
        sec_rule_update_target_by_id: 55,
        ..Counts::default()
    };
    assert_eq!(disk.load("Include rules/*.conf").report.counts, expected);

    // The setup file adds these.
    let expected = Counts {
        files: 29,
        sec_action: 9,
        sec_default_action: 5,
        ..expected
    };
    assert_eq!(disk.load(ALL).report.counts, expected);
}

#[test]
fn what_is_not_skipped_is_loaded() {
    let Some(disk) = Disk::from_env() else { return };
    let Loaded { rules, report } = disk.load(ALL);
    let phases = [1, 2, 3, 4, 5].map(|phase| rules.phase(phase).len());
    assert_eq!(phases, [178, 298, 0, 0, 0]);
    assert_eq!(rules.len(), 476);
    assert_eq!(rules.links.len(), 546);
    assert_eq!(report.skipped_rules(), 174);
    // Together all 711 SecRule and 9 SecAction lines.
    assert_eq!(rules.links.len() + report.skipped_rules(), 720);
}

#[test]
fn exactly_the_known_rules_are_skipped() {
    let Some(disk) = Disk::from_env() else { return };
    let mut skips = disk.load(ALL).report.skips;
    skips.sort_by_key(|skip| skip.id);

    let mut expected = OTHER.to_vec();
    for (phase, ids) in [("3", PHASE_3), ("4", PHASE_4), ("5", PHASE_5)] {
        let ids = ids.split_whitespace().map(|id| id.parse().unwrap());
        expected.extend(ids.map(|id| (id, Unsupported::Phase, phase)));
    }
    expected.sort();
    let expected: Vec<_> = expected
        .into_iter()
        .map(|(id, reason, item)| {
            let chain = CHAINS.iter().find(|chain| chain.0 == id);
            (Some(id), chain.map_or(1, |chain| chain.1), reason, item)
        })
        .collect();
    let found: Vec<_> = skips
        .iter()
        .map(|skip| (skip.id, skip.rules, skip.reason, &*skip.item))
        .collect();
    assert_eq!(found, expected);

    for skip in &skips {
        check_place(&disk, skip);
    }
}

/// The file and line of a skip must be the directive with the problem.
fn check_place(disk: &Disk, skip: &Skip) {
    let file = fs::read_to_string(disk.root.join(&skip.file)).unwrap();
    let mut lines = file.lines().skip(skip.line as usize - 1).peekable();
    let first = lines.peek().copied().unwrap_or_default().trim_start();
    assert!(
        first.starts_with("SecRule ") || first.starts_with("SecAction "),
        "{skip}: the line is {first:?}"
    );
    let mut directive = String::new();
    for line in lines {
        directive.push_str(line);
        if !line.ends_with('\\') {
            break;
        }
    }
    let cause = match skip.reason {
        Unsupported::Phase => format!("id:{},", skip.id.unwrap()),
        _ => skip.item.clone(),
    };
    assert!(directive.contains(&cause), "{skip}: {cause} is not there");
}

/// `XML:/* "@rx (?i)/(` has a slash in the selector and one in the operator.
#[test]
fn an_xpath_selector_ends_before_the_operator() {
    let Some(disk) = Disk::from_env() else { return };
    let rules = disk.load(ALL).rules;
    let link = rules.meta.iter().position(|meta| meta.id == 932190);
    let link = &rules.links[link.expect("rule 932190 is loaded")];
    let targets = rules.targets.get(link.targets);
    assert_eq!([targets[0].var, targets[1].var], [Var::Args, Var::Xml]);
    assert_eq!(targets.len(), 2);
    let Selector::Key(key) = targets[1].selector else {
        panic!("{:?}", targets[1]);
    };
    assert_eq!(rules.keys.get(key), b"/*");
    let operator = &rules.operators[link.operator.unwrap() as usize];
    let argument = rules.strings.get(operator.argument);
    assert!(argument.starts_with(b"(?i)/(?:"), "{argument:?}");
}
