// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Loads many damaged copies of small rule files. No input may panic, and every error and
//! skip names a file and a line. The random numbers have a fixed seed, so a failure comes
//! back on the next run.

use std::panic::{AssertUnwindSafe, catch_unwind};

use waf_engine::seclang::{Limits, MemoryLoader, Source, Support, load};

const SEED: u64 = 0x5ec1_a461;
const ROUNDS: u32 = 40_000;

const SEEDS: [&str; 6] = [
    "SecRule ARGS|!ARGS:foo|&TX:a|REQUEST_HEADERS:/^x-/ \"@rx (?i)a\\\"b\" \\\n    \
     \"id:1,phase:2,block,capture,t:none,t:lowercase,msg:'m %{MATCHED_VAR}',\\\n    \
     logdata:'%{tx.0}',tag:'t/1',severity:'CRITICAL',setvar:'tx.a_%{rule.id}=+%{tx.b}',chain\"\n\
     \x20   SecRule XML:/* \"!@streq %{tx.a}\" \"t:urlDecodeUni\"\n",
    "SecDefaultAction \"phase:2,log,deny,status:403\"\n\
     SecAction \"id:2,phase:1,pass,nolog,setvar:tx.a=1,setvar:!tx.b,\\\n    \
     ctl:ruleRemoveById=1 3-9,ctl:ruleRemoveTargetByTag=t/1;ARGS:x,\\\n    \
     ctl:requestBodyProcessor=JSON,skipAfter:END\"\nSecMarker END\n",
    "Include more.conf\nSecRuleUpdateTargetById 1 \"!ARGS:q\"\n\
     SecRuleUpdateTargetByTag t/1 ARGS_NAMES\nSecRuleRemoveByMsg \"m\"\n",
    "# comment \\\nSecRule hidden\nSecComponentSignature \"a/1\"\n\
     SecRuleRemoveById 100 \"200-300\"\nSecRuleEngine On\n",
    "SecRule REQUEST_URI \"@pmFromFile words.data\" \"id:3,phase:1,deny\"\n\
     SecRule \"ARGS_GET:'/a b/'\" \"@validateByteRange 1-255\" \"id:4,phase:2,pass,multiMatch\"\n",
    "SecRule TX:a \"@ge %{tx.b}\" \"id:5,phase:4,pass,chain\"\nSecRule ARGS \"a\"\n\
     SecRuleRemoveByTag t/1\n",
];

/// Pieces that mean something to the parser.
const TOKENS: [&str; 40] = [
    "\"",
    "'",
    "\\",
    "\\\n",
    "\n",
    "\r\n",
    " ",
    "\t",
    "#",
    "/",
    "|",
    ",",
    ":",
    ";",
    "!",
    "&",
    "@",
    "=",
    "+",
    "-",
    "*",
    "?",
    "%{",
    "}",
    ".",
    "SecRule ",
    "SecAction ",
    "Include ",
    "id:1",
    "chain",
    "phase:9",
    "t:none",
    "@rx ",
    "@pmFromFile ",
    "ctl:ruleRemoveTargetById=",
    "setvar:tx.",
    "Include *.conf\n",
    "Include main.conf\n",
    "99999999999999999999",
    "\0\u{e9}",
];

/// A small xorshift generator: the same numbers everywhere.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % limit.max(1) as u64).unwrap()
    }
}

fn mutate(text: &mut Vec<u8>, random: &mut Random) {
    let at = random.below(text.len() + 1);
    let end = (at + 1 + random.below(24)).min(text.len());
    match random.below(7) {
        0 if at < text.len() => text[at] = random.below(256).to_le_bytes()[0],
        1 => {
            text.drain(at..end);
        }
        2 => {
            let copy = text[at..end].to_vec();
            let to = random.below(text.len() + 1);
            text.splice(to..to, copy);
        }
        3 => text.truncate(at),
        4 => {
            let other = SEEDS[random.below(SEEDS.len())].as_bytes();
            let from = random.below(other.len());
            text.splice(at..at, other[from..].iter().copied());
        }
        _ => {
            let token = TOKENS[random.below(TOKENS.len())].bytes();
            let end = if random.below(2) == 0 { at } else { end };
            text.splice(at..end, token);
        }
    }
}

#[test]
fn damaged_rule_files_do_not_panic() {
    let support = Support::crs();
    // Small, so that a file that includes itself is soon stopped.
    let limits = Limits {
        depth: 4,
        files: 16,
        bytes: 1 << 20,
        references: 1 << 16,
    };
    let mut random = Random(SEED);
    let (mut good, mut bad) = (0_u32, 0_u32);
    for round in 0..ROUNDS {
        let mut main = SEEDS[random.below(SEEDS.len())].as_bytes().to_vec();
        let mut more = SEEDS[random.below(2)].as_bytes().to_vec();
        for _ in 0..=random.below(4) {
            let text = if random.below(4) == 0 {
                &mut more
            } else {
                &mut main
            };
            mutate(text, &mut random);
        }
        let files: MemoryLoader = [
            ("main.conf", main.clone()),
            ("more.conf", more.clone()),
            ("words.data", b"a\nb\n".to_vec()),
        ]
        .into_iter()
        .collect();
        let first = Source {
            name: "main.conf".into(),
            bytes: main.as_slice().into(),
        };
        let input = || {
            format!(
                "seed {SEED:#x}, round {round}\nmain.conf: {:?}\nmore.conf: {:?}",
                String::from_utf8_lossy(&main),
                String::from_utf8_lossy(&more)
            )
        };
        let result = catch_unwind(AssertUnwindSafe(|| {
            load(first, &files, &support, &limits).map(|loaded| {
                for phase in 1..=5 {
                    for rule in loaded.rules.phase(phase) {
                        assert!(!loaded.rules.rule(rule).is_empty());
                    }
                }
                loaded.report.skips
            })
        }));
        let Ok(result) = result else {
            panic!("panic: {}", input());
        };
        let placed = |file: &str, line: u32| {
            let lines = |text: &[u8]| text.split(|&b| b == b'\n').count();
            let most = match file {
                "main.conf" => lines(&main),
                "more.conf" => lines(&more),
                // Only an `Include` of the data file gets here.
                "words.data" => 3,
                _ => 0,
            };
            line >= 1 && line as usize <= most
        };
        match result {
            Ok(skips) => {
                good += 1;
                for skip in skips {
                    assert!(placed(&skip.file, skip.line), "{skip}\n{}", input());
                }
            }
            Err(error) => {
                bad += 1;
                assert!(placed(&error.file, error.line), "{error}\n{}", input());
            }
        }
    }
    // Both ways through the parser are used.
    assert!(good > ROUNDS / 20 && bad > ROUNDS / 20, "{good} {bad}");
}
