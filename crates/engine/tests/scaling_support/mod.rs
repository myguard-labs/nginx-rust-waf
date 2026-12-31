// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Whether time grows with the input, not with its square.

use std::time::Duration;

/// The large body is this many times the small one. A small step such as 2 does not
/// tell linear from square growth on a busy host.
const STEP: usize = 8;

/// Linear growth gives about `STEP` times the time, square growth `STEP` times that
/// (64). The limit is well away from both.
const MAX_RATIO: f64 = 20.0;

/// How many times the time of the small body the large one takes, from the fastest
/// of several rounds. The two sizes are timed in turn, so that load on the host
/// hits both. The small body is parsed `STEP` times in a row: both measurements are
/// then about as long, so one is no more likely than the other to run undisturbed or
/// on a fast core from start to end. While the ratio is over the limit there are
/// more rounds, which bring both times down to what the parser needs; square growth
/// stays over it.
fn fastest(mut time: impl FnMut(&[u8]) -> Duration, small: &[u8], large: &[u8]) -> f64 {
    let mut best = [Duration::MAX; 2];
    let mut ratio = f64::MAX;
    for round in 1..=50 {
        best[0] = best[0].min((0..STEP).map(|_| time(small)).sum());
        best[1] = best[1].min(time(large));
        ratio = STEP as f64 * best[1].as_secs_f64() / best[0].as_secs_f64().max(1e-9);
        if round >= 9 && ratio <= MAX_RATIO {
            break;
        }
    }
    ratio
}

/// `body(n)` against `body(STEP * n)`.
pub fn scaling(
    body: impl Fn(usize) -> Vec<u8>,
    n: usize,
    time: impl FnMut(&[u8]) -> Duration,
) -> Result<(), String> {
    let (small, large) = (body(n), body(STEP * n));
    let ratio = fastest(time, &small, &large);
    if ratio > MAX_RATIO {
        return Err(format!(
            "{} and {} bytes: {ratio:.1} times the time",
            small.len(),
            large.len()
        ));
    }
    Ok(())
}
