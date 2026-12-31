// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What the engine reports about a request, as one line of nginx's error log.

use std::ascii;
use std::fmt::{self, Display, Formatter};

use waf_engine::seclang::{RuleSet, Var};
use waf_engine::transaction::{Event, Flag};

// The most that a field takes in the log. nginx cuts a line at 2048 bytes: with these, all
// fields fit, and there is room for the client, server and host that nginx adds.
const MAX_MSG: usize = 300;
const MAX_DATA: usize = 700;
const MAX_URI: usize = 400;

/// The line for an event. Every text in it can come from the client, the message too: a rule
/// puts names and values of arguments there.
pub struct Line<'a> {
    pub event: &'a Event,
    pub rules: &'a RuleSet,
    /// The request target as the client sent it.
    pub uri: &'a [u8],
}

impl Display for Line<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.event {
            Event::Rule(message) => {
                write!(f, "rule matched [id \"{}\"]", message.id)?;
                for (name, text, max) in [
                    ("msg", &message.msg, MAX_MSG),
                    ("data", &message.logdata, MAX_DATA),
                ] {
                    if !text.is_empty() {
                        write!(f, " [{name} \"{}\"]", Escaped { text, max })?;
                    }
                }
            }
            // Not "id": no rule matched here.
            Event::Flag { flag, link } => {
                write!(f, "not inspected in full [flag \"{}\"]", flag.name())?;
                if let Some(link) = link {
                    write!(f, " [rule \"{}\"]", self.rules.meta[*link].id)?;
                }
            }
        }
        let uri = Escaped {
            text: self.uri,
            max: MAX_URI,
        };
        write!(f, " [uri \"{uri}\"]")
    }
}

/// Whether the event says that the body has an error. When the engine did not get the body as
/// it was sent, that is not so: the end of a JSON text is missing after a cut, and an XML
/// document that nginx has thrown away is an empty one.
pub fn is_body_error(event: &Event, rules: &RuleSet) -> bool {
    match event {
        Event::Rule(message) => {
            let targets = rules.targets.get(rules.links[message.link].targets);
            // A rule with other variables too can have matched on those. SecAction has none.
            let error = |var| {
                matches!(
                    var,
                    Var::ReqbodyError
                        | Var::ReqbodyErrorMsg
                        | Var::ReqbodyProcessorError
                        | Var::ReqbodyProcessorErrorMsg
                )
            };
            !targets.is_empty() && targets.iter().all(|target| error(target.var))
        }
        Event::Flag { flag, .. } => *flag == Flag::BodyError,
    }
}

/// A text for between quotes in the log. What is not printable ASCII, a quote and a backslash
/// are escaped, so it cannot end its field or its line. It takes at most `max` bytes, plus
/// `...` when something was cut off, and nothing after the cut is read or escaped.
pub struct Escaped<'a> {
    pub text: &'a [u8],
    pub max: usize,
}

impl Display for Escaped<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut left = self.max;
        for &byte in self.text {
            let escaped = ascii::escape_default(byte);
            let Some(rest) = left.checked_sub(escaped.len()) else {
                return f.write_str("...");
            };
            left = rest;
            escaped.fmt(f)?;
        }
        Ok(())
    }
}
