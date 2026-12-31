// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What nginx answers with when a rule refuses a request.

use waf_engine::transaction::Decision;

/// A redirect address over this many bytes is not sent. The buffer for the headers of a
/// response is 4 or 8 KiB in a proxy of nginx, for all of them together.
pub const MAX_ADDRESS: usize = 2048;

/// nginx closes the connection without an answer; its own `return 444` does the same.
const CLOSE: u16 = 444;

#[derive(Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    pub status: u16,
    /// For the `Location` header: not empty, and without control characters.
    pub address: Option<&'a [u8]>,
    /// Why there is no redirect although the rule has one.
    pub not_sent: Option<&'static str>,
}

impl<'a> Answer<'a> {
    pub fn new(decision: &'a Decision) -> Self {
        let mut answer = Self {
            status: match decision.status {
                // What nginx makes a whole answer of.
                status @ (201 | 204 | 300..=599) => status,
                _ => 403,
            },
            address: None,
            not_sent: None,
        };
        if decision.drop {
            answer.status = CLOSE;
        } else if let Some(address) = &decision.redirect {
            match check(address) {
                Ok(()) => answer.address = Some(address),
                Err(reason) => {
                    answer.status = 403;
                    answer.not_sent = Some(reason);
                }
            }
        }
        answer
    }
}

/// The address can hold any byte of the request. A line break would end the header, and what
/// comes after it would be a header or a body that the client chose.
fn check(address: &[u8]) -> Result<(), &'static str> {
    if address.is_empty() {
        Err("the address is empty")
    } else if address.len() > MAX_ADDRESS {
        Err("the address is too long")
    } else if address.iter().any(u8::is_ascii_control) {
        Err("a control character in the address")
    } else {
        Ok(())
    }
}
