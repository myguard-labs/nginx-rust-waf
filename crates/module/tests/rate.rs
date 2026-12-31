// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The limit of log lines per second, with a clock of the test.

#[path = "../src/rate.rs"]
mod rate;

use rate::{MAX_KEPT_LINES_PER_SECOND, MAX_LINES_PER_SECOND, Rate, Turn};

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
        assert_eq!(rate.line(now, false), WRITE, "line {line}");
    }
}

#[test]
fn nothing_is_dropped_up_to_the_limit() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    assert_eq!(rate.line(8, false), WRITE);
    assert_eq!(rate.take(), 0);
}

#[test]
fn the_count_comes_once_with_the_first_line_of_a_later_second() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    for _ in 0..3 {
        assert_eq!(rate.line(7, false), DROP);
    }
    let first = Turn {
        dropped: 3,
        write: true,
    };
    assert_eq!(rate.line(9, false), first);
    assert_eq!(rate.line(9, false), WRITE);
    assert_eq!(rate.take(), 0);
}

#[test]
fn a_clock_that_is_set_back_starts_a_second_too() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    assert_eq!(rate.line(7, false), DROP);
    let first = Turn {
        dropped: 1,
        write: true,
    };
    assert_eq!(rate.line(6, false), first);
}

#[test]
fn a_count_that_was_taken_is_gone() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    assert_eq!(rate.line(7, false), DROP);
    assert_eq!(rate.take(), 1);
    assert_eq!(rate.line(8, false), WRITE);
}

#[test]
fn lines_of_matches_cannot_push_out_the_lines_about_what_was_not_inspected() {
    let mut rate = Rate::NEW;
    fill(&mut rate, 7);
    assert_eq!(rate.line(7, false), DROP);
    for line in 0..MAX_KEPT_LINES_PER_SECOND {
        assert_eq!(rate.line(7, true), WRITE, "line {line}");
    }
    assert_eq!(rate.line(7, true), DROP);
    assert_eq!(rate.take(), 2);
    // A new second has all of them again, and they leave the others their whole number.
    for _ in 0..MAX_KEPT_LINES_PER_SECOND {
        assert_eq!(rate.line(8, true), WRITE);
    }
    fill(&mut rate, 8);
    assert_eq!(rate.line(8, true), DROP);
}

#[test]
fn kept_lines_use_the_ordinary_allowance_too() {
    let mut rate = Rate::NEW;
    for line in 0..MAX_KEPT_LINES_PER_SECOND + MAX_LINES_PER_SECOND {
        assert_eq!(rate.line(7, true), WRITE, "line {line}");
    }
    assert_eq!(rate.line(7, true), DROP);
    assert_eq!(rate.take(), 1);
}
