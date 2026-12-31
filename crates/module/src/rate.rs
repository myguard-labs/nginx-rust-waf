// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! How many lines about requests a worker writes to the error log in a second.

/// A line that nginx would cut is 2 KiB, so a worker writes at most about 1.2 MiB of them in a
/// second, with those of [`MAX_KEPT_LINES_PER_SECOND`].
pub const MAX_LINES_PER_SECOND: u32 = 500;

/// Lines about something that was not inspected have this many of their own on top, so that
/// the lines of matching rules cannot push them out. A flood of such lines still uses these
/// and then the others.
pub const MAX_KEPT_LINES_PER_SECOND: u32 = 100;

/// What became of the lines of a worker.
#[derive(Clone, Copy)]
pub struct Rate {
    /// The second that `lines` is about.
    second: i64,
    lines: u32,
    kept: u32,
    /// Lines over the limit that the log has not been told about.
    dropped: u64,
}

/// What to write now.
#[derive(Debug, PartialEq, Eq)]
pub struct Turn {
    /// Lines that were dropped before this second, to report. Zero: nothing to report.
    pub dropped: u64,
    /// Whether to write the line.
    pub write: bool,
}

impl Rate {
    pub const NEW: Self = Self {
        second: 0,
        lines: 0,
        kept: 0,
        dropped: 0,
    };

    /// Counts a line that comes in the second `now`.
    /// `keep` is for a line about something that was not inspected.
    pub fn line(&mut self, now: i64, keep: bool) -> Turn {
        let mut dropped = 0;
        // Also when the clock was set back.
        if now != self.second {
            self.second = now;
            self.lines = 0;
            self.kept = 0;
            dropped = self.take();
        }
        let own = keep && self.kept < MAX_KEPT_LINES_PER_SECOND;
        let write = own || self.lines < MAX_LINES_PER_SECOND;
        if own {
            self.kept += 1;
        } else if write {
            self.lines += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
        Turn { dropped, write }
    }

    /// The lines that were dropped and not reported, which now are.
    pub fn take(&mut self) -> u64 {
        std::mem::take(&mut self.dropped)
    }
}
