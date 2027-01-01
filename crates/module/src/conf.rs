// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What the directives set, and the loading of rule files. Nothing here knows nginx.

use std::collections::BTreeMap;
use std::sync::Arc;

use waf_engine::program::{Program, Refused};
use waf_engine::seclang::{Error, Limits, Mode, Skip, Source, Support, load};
use waf_engine::transaction::{self, Engine};

use crate::disk::{self, Disk};
use crate::text::shown;

/// nginx cuts a configuration message at 1024 bytes. A path and a reason of this size, with
/// the fixed words around them, fit.
const MAX_SHOWN: usize = 400;

/// The rule files of one configuration cycle, by full path. Each is loaded once.
#[derive(Default)]
pub struct RuleFiles {
    loaded: BTreeMap<String, Arc<Engine>>,
}

impl RuleFiles {
    /// The rules in a file. When this is the first use of the file, `warn` gets a line for
    /// everything that was left out and one with the total.
    pub fn get(&mut self, path: &str, warn: impl FnMut(&str)) -> Result<Arc<Engine>, String> {
        if let Some(engine) = self.loaded.get(path) {
            return Ok(Arc::clone(engine));
        }
        let program = compile(path, warn)?;
        let engine = Arc::new(Engine::new(program, transaction::Limits::default()));
        self.loaded.insert(path.to_owned(), Arc::clone(&engine));
        Ok(engine)
    }
}

fn compile(path: &str, mut warn: impl FnMut(&str)) -> Result<Program, String> {
    let limits = Limits::default();
    let bytes = disk::read(path, limits.bytes as usize)
        .map_err(|reason| format!("cannot read {}: {reason}", shown(path, MAX_SHOWN)))?;
    let first = Source {
        name: path.into(),
        bytes: bytes.into(),
    };
    let loaded = load(first, &Disk, &Support::crs(), &limits).map_err(|error| {
        Error {
            file: shown(&error.file, MAX_SHOWN),
            message: shown(&error.message, MAX_SHOWN),
            ..error
        }
        .to_string()
    })?;
    let report = loaded.report;
    let mut rules = loaded.rules;
    if rules.mode == Mode::Off {
        warn(&format!(
            "{}: SecRuleEngine Off: no rule of this file runs",
            shown(path, MAX_SHOWN)
        ));
    } else if rules.mode != Mode::On && rules.detection_only() {
        // Only the administrator turns blocking on, not a rule in a set from somewhere else.
        warn(&format!(
            "{}: ctl:ruleEngine=On only detects without SecRuleEngine On: no request is refused",
            shown(path, MAX_SHOWN)
        ));
    }
    let program = Program::new(rules);

    let refused = program.refused();
    if report.skips.is_empty() && refused.is_empty() {
        return Ok(program);
    }
    let rules = report.skipped_rules() + refused.iter().map(|rule| rule.links).sum::<usize>();
    let others = report.skips.iter().filter(|skip| skip.rules == 0).count();
    for skip in report.skips {
        let line = Skip {
            file: shown(&skip.file, MAX_SHOWN),
            item: shown(&skip.item, MAX_SHOWN),
            ..skip
        };
        warn(&line.to_string());
    }
    for rule in refused {
        let line = Refused {
            file: shown(&rule.file, MAX_SHOWN).into(),
            reason: shown(&rule.reason, MAX_SHOWN).into(),
            ..rule.clone()
        };
        warn(&line.to_string());
    }
    warn(&format!(
        "{}: skipped {rules} of {} SecRule and SecAction directives and {others} other directives",
        shown(path, MAX_SHOWN),
        report.counts.sec_rule + report.counts.sec_action,
    ));
    Ok(program)
}

/// `waf on` or `waf off`.
#[derive(Clone)]
pub struct Switch {
    pub on: bool,
    /// The place of the directive, for a message: nginx is past it when the levels merge.
    pub place: Arc<str>,
}

impl Switch {
    pub fn new(on: bool, file: &str, line: usize) -> Self {
        let place = format!("{}:{line}", shown(file, MAX_SHOWN)).into();
        Self { on, place }
    }
}

/// The directives of one `http`, `server` or `location`. `None` is not set here. After the
/// merge the inherited values are filled in, and rules are present wherever the switch is on.
#[derive(Default)]
pub struct Location {
    pub switch: Option<Switch>,
    pub rules: Option<Arc<Engine>>,
}

impl Location {
    /// Takes what is not set here from the level above.
    pub fn inherit(&mut self, above: &Self) -> Result<(), String> {
        if self.switch.is_none() {
            self.switch.clone_from(&above.switch);
        }
        if self.rules.is_none() {
            self.rules.clone_from(&above.rules);
        }
        match &self.switch {
            Some(Switch { on: true, place }) if self.rules.is_none() => Err(format!(
                "\"waf on\" without \"waf_rules_file\" in {place}: it applies to a server or \
                 location that has no rules"
            )),
            _ => Ok(()),
        }
    }
}
