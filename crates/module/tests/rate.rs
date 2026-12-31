// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The limit of log lines per second, with a clock of the test.

#[path = "../src/rate.rs"]
mod rate;

use rate::{MAX_LINES_PER_SECOND, Rate, Turn};

const WRITE: Turn = Turn {
    dropped: 0,
    write: true,
};
const DROP: Turn = Turn {
    dropped: 0,
    write: false,
};

/// Fills the second `now` to the limit.
fn fill(rate: &mut Rate, now: i64) {
    for line in 0..MAX_LINES_PER_SECOND {
        assert_eq!(rate.line(now), WRITE, "line {line}");
    }
}

#[test]
fn nothing_is_dropped_up_to_the_limit() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    assert_eq!(rate.line(8), WRITE);
    assert_eq!(rate.take(), 0);
}

#[test]
fn the_count_comes_once_with_the_first_line_of_a_later_second() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    for _ in 0..3 {
        assert_eq!(rate.line(7), DROP);
    }
    let first = Turn {
        dropped: 3,
        write: true,
    };
    assert_eq!(rate.line(9), first);
    assert_eq!(rate.line(9), WRITE);
    assert_eq!(rate.take(), 0);
}

#[test]
fn a_clock_that_is_set_back_starts_a_second_too() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    assert_eq!(rate.line(7), DROP);
    let first = Turn {
        dropped: 1,
        write: true,
    };
    assert_eq!(rate.line(6), first);
}

#[test]
fn a_count_that_was_taken_is_gone() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    assert_eq!(rate.line(7), DROP);
    assert_eq!(rate.take(), 1);
    assert_eq!(rate.line(8), WRITE);
}
