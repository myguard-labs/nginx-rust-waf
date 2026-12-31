// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The rule engine. It has no web server dependency. No rule is evaluated and no request
//! is inspected yet.

#![forbid(unsafe_code)]

pub mod body;
pub mod operators;
pub mod program;
/// The values of a request that rules look at.
pub mod request;
/// Reads rule files and turns them into a rule set.
pub mod seclang;
pub mod transform;
/// The TX variables of one request and the replacement of macros.
pub mod tx;
