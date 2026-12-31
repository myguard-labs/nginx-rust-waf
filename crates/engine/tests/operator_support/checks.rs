// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The checks themselves. They take the compile function, so that the tests can
//! run them against a fake and see them fail.

use std::hint::black_box;
use std::time::{Duration, Instant};

use super::adapter::{Captures, Compile, Error, Operator, Options};
use super::vectors::{Case, load};

/// Differences shown before the rest are only counted.
const SHOWN: usize = 10;

/// Bytes as text, cut short.
pub fn show(bytes: &[u8]) -> String {
    let head = &bytes[..bytes.len().min(80)];
    let more = if head.len() < bytes.len() {
        format!(" ({} bytes)", bytes.len())
    } else {
        String::new()
    };
    format!("\"{}\"{more}", head.escape_ascii())
}

fn show_result(matched: bool, captures: &Captures) -> String {
    let captures: Vec<String> = captures
        .iter()
        .map(|c| c.as_deref().map_or("!".into(), show))
        .collect();
    format!("match={} [{}]", u8::from(matched), captures.join(", "))
}

/// Calls and drops unset captures at the end, as the vectors do not write them.
pub fn call(operator: &dyn Operator, value: &[u8]) -> (bool, Captures) {
    let mut captures = vec![Some(b"stale".to_vec())];
    let matched = operator.call(value, &mut captures);
    while captures.last() == Some(&None) {
        captures.pop();
    }
    (matched, captures)
}

/// Compiles the argument of a vector; its data file has the argument as name.
pub fn compile_case(
    compile: &Compile,
    operator: &str,
    case: &Case,
    options: Options,
) -> Result<Box<dyn Operator>, Error> {
    let name = String::from_utf8_lossy(&case.argument);
    // Passed also when empty; operators without files ignore it.
    compile(operator, &case.argument, &[(&name, &case.data)], options)
}

fn report(failures: Vec<String>) -> Result<(), String> {
    let count = failures.len();
    if count == 0 {
        return Ok(());
    }
    let shown = failures.into_iter().take(SHOWN).collect::<Vec<_>>();
    Err(format!("{count} differences:\n{}", shown.join("\n")))
}

/// Every case gives the verdict and the captures of the vector.
pub fn vectors(compile: &Compile, operator: &str, cases: &[Case]) -> Result<(), String> {
    let mut failures = Vec::new();
    for case in cases {
        let at = || {
            format!(
                "{operator} line {}: argument {} input {}",
                case.line,
                show(&case.argument),
                show(&case.input)
            )
        };
        match compile_case(compile, operator, case, Options::default()) {
            Err(error) => failures.push(format!("{}: {error:?}", at())),
            Ok(compiled) => {
                let (matched, captures) = call(&*compiled, &case.input);
                if compiled.incomplete(&case.input) {
                    failures.push(format!("{}: not inspected as a whole", at()));
                }
                if (matched, &captures) != (case.matched, &case.captures) {
                    failures.push(format!(
                        "{}\n  3.0.19: {}\n  ours:   {}",
                        at(),
                        show_result(case.matched, &case.captures),
                        show_result(matched, &captures)
                    ));
                }
            }
        }
    }
    report(failures)
}

/// `pending` names exactly the operators that answer "not implemented".
pub fn pending(compile: &Compile, pending: &[&str]) -> Result<(), String> {
    let mut failures = Vec::new();
    for (operator, _) in super::vectors::OPERATORS {
        let case = load(operator).swap_remove(0);
        let missing = matches!(
            compile_case(compile, operator, &case, Options::default()),
            Err(Error::NotImplemented)
        );
        if missing != pending.contains(&operator) {
            failures.push(format!(
                "{operator}: not implemented is {missing}, PENDING says {}",
                !missing
            ));
        }
    }
    report(failures)
}

/// The same verdict and captures with the prefilter on and off. Says whether
/// any value matched.
pub fn prefilter(on: &dyn Operator, off: &dyn Operator, values: &[&[u8]]) -> Result<bool, String> {
    if off.prefiltered() {
        return Err("prefiltered although switched off".into());
    }
    let mut any = false;
    for value in values {
        let (with, without) = (call(on, value), call(off, value));
        if with != without {
            return Err(format!(
                "{}: with the prefilter {}, without {}",
                show(value),
                show_result(with.0, &with.1),
                show_result(without.0, &without.1)
            ));
        }
        any |= with.0;
    }
    Ok(any)
}

/// The smallest and the largest value of the scaling check.
const FIRST: usize = 64 << 10;
const LAST: usize = 1 << 20;
/// How far above "double the value, double the time" a size may be, counted
/// from the smallest one. A square is 4 times too high after two doublings.
const SLACK: f64 = 2.5;
/// One call longer than this fails at once.
const TOO_LONG: Duration = Duration::from_secs(5);

/// The best mean time of one call over a few samples.
fn time(operator: &dyn Operator, value: &[u8]) -> Result<f64, String> {
    let mut captures = Captures::new();
    let mut best = f64::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        let mut calls = 0;
        while calls == 0 || start.elapsed() < Duration::from_millis(2) {
            let one = Instant::now();
            black_box(operator.call(black_box(value), &mut captures));
            calls += 1;
            if one.elapsed() > TOO_LONG {
                return Err(format!("{} bytes take {:?}", value.len(), one.elapsed()));
            }
        }
        best = best.min(start.elapsed().as_secs_f64() / f64::from(calls));
    }
    Ok(best)
}

/// The time for `unit` repeated grows with the length, not with its square.
pub fn scaling(operator: &dyn Operator, unit: &[u8]) -> Result<(), String> {
    let value: Vec<u8> = unit.iter().copied().cycle().take(LAST).collect();
    let first = time(operator, &value[..FIRST])?;
    let mut size = FIRST * 2;
    let mut factor = 2.0;
    while size <= LAST {
        let took = time(operator, &value[..size])?;
        if took > first * factor * SLACK {
            return Err(format!(
                "{}: {size} bytes take {:.1} times as long as {FIRST}",
                show(unit),
                took / first
            ));
        }
        size *= 2;
        factor *= 2.0;
    }
    Ok(())
}
