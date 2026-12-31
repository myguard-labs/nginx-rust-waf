// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! barbacane-waf, used as a library. Nothing of it is copied here.

use std::path::Path;

use bench_harness::{Engine, Loaded, Request, config_files, worker};
use parapet::{DirDataLoader, Directive, EngineMode, RuleSet, Transaction, Verdict, parse_all};

struct Barbacane(RuleSet);

/// Directives with their continuation lines joined, and where each one starts.
fn logical_lines(source: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut open = String::new();
    let mut start = 0;
    for (number, line) in source.lines().enumerate() {
        let line = line.trim();
        if open.is_empty() && (line.is_empty() || line.starts_with('#')) {
            continue;
        }
        if open.is_empty() {
            start = number + 1;
        }
        match line.strip_suffix('\\') {
            Some(head) => open.push_str(head),
            None => {
                open.push_str(line);
                lines.push((start, std::mem::take(&mut open)));
            }
        }
    }
    if !open.is_empty() {
        lines.push((start, open));
    }
    lines
}

/// Whether the text of a rule that did not parse names the `chain` action.
fn names_chain(line: &str) -> bool {
    line.match_indices("chain").any(|(at, word)| {
        let before = line[..at].trim_end().chars().last();
        let after = line[at + word.len()..].trim_start().chars().next();
        matches!(before, Some('"' | ',')) && matches!(after, Some('"' | ','))
    })
}

/// Parses rule by rule. A rule with a part that does not parse is dropped with
/// its whole chain: a part on its own would match something else.
fn parse_whole_rules(source: &str, name: &str) -> (Vec<Directive>, Vec<String>) {
    let (mut kept, mut skipped) = (Vec::new(), Vec::new());
    let (mut group, mut broken) = (Vec::new(), Vec::new());
    for (number, line) in logical_lines(source) {
        let (parsed, errors) = parse_all(&line, name);
        let chained = match parsed.first() {
            Some(Directive::Rule(rule) | Directive::Action(rule)) => rule.is_chained(),
            Some(_) => false,
            None => names_chain(&line),
        };
        group.extend(parsed);
        broken.extend(
            errors
                .iter()
                .map(|e| format!("{name}:{number}: {}", e.kind)),
        );
        if chained {
            continue;
        }
        if broken.is_empty() {
            kept.append(&mut group);
        } else {
            skipped.push(broken.swap_remove(0));
            group.clear();
            broken.clear();
        }
    }
    // A chain that is still open at the end of the file.
    if broken.is_empty() {
        kept.append(&mut group);
    } else {
        skipped.push(broken.swap_remove(0));
    }
    (kept, skipped)
}

impl Engine for Barbacane {
    /// The crate parses source text and has no `Include`, and it knows only the
    /// rule directives. What it cannot take is counted and reported; its own
    /// `compile` would refuse the whole set instead.
    fn load(conf: &Path) -> Result<(Self, Loaded), String> {
        let files = config_files(conf)?;
        let mut directives = Vec::new();
        let mut skipped = Vec::new();
        let mut data_dir = None;
        for file in &files {
            let source =
                std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("?");
            let (parsed, errors) = parse_whole_rules(&source, name);
            directives.extend(parsed);
            // Settings in the main file are not read; this engine sets only the blocking mode, in inspect.
            if file != conf {
                skipped.extend(errors);
                if file.parent().is_some_and(|d| d.ends_with("rules")) {
                    data_dir = file.parent();
                }
            }
        }
        let loader = DirDataLoader::new(data_dir.ok_or("no rules directory included")?);
        let (rules, errors) = RuleSet::compile_all(&directives, &loader);
        skipped.extend(errors.iter().map(|e| e.to_string()));
        eprintln!("barbacane rules: {}", rules.rule_count());
        let loaded = Loaded {
            skipped: skipped.len(),
            skipped_sample: skipped.into_iter().take(10).collect(),
        };
        Ok((Barbacane(rules), loaded))
    }

    fn inspect(&self, request: &Request) -> Result<bool, String> {
        let mut t = Transaction::new(&self.0, EngineMode::Blocking);
        t.set_remote_addr("127.0.0.1");
        t.process_uri(&request.method, &request.uri, "HTTP/1.1");
        for (n, v) in &request.headers {
            t.add_request_header(n, v);
        }
        let mut verdict = t.process_request_headers();
        if verdict == Verdict::Allow {
            if !request.body.is_empty() {
                t.set_request_body(&request.body, request.header("content-type"));
            }
            verdict = t.process_request_body();
        }
        t.process_logging();
        Ok(verdict != Verdict::Allow)
    }
}

fn main() {
    worker::<Barbacane>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rejected_part_drops_the_whole_chain() {
        let good = "SecRule ARGS \"@rx a\" \"id:1,pass\"\n";
        for broken in [
            "SecRule NO_SUCH \"@rx a\" \"id:2,chain\"\n    SecRule ARGS \"@rx b\" \"t:none\"\n",
            "SecRule ARGS \"@rx a\" \\\n    \"id:2,chain\"\n    SecRule NO_SUCH \"@rx b\" \"t:none\"\n",
        ] {
            let (kept, skipped) = parse_whole_rules(&format!("{broken}{good}"), "t");
            assert_eq!((kept.len(), skipped.len()), (1, 1), "{broken}");
        }
        let open = "SecRule ARGS \"@rx a\" \"id:2,chain\"\nSecRule NO_SUCH \"@rx b\" \"chain\"\n";
        let (kept, skipped) = parse_whole_rules(&format!("{good}{open}"), "t");
        assert_eq!((kept.len(), skipped.len()), (1, 1));
        let (kept, skipped) = parse_whole_rules(good, "t");
        assert_eq!((kept.len(), skipped.len()), (1, 0));
    }
}
