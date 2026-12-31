// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The transformations on arbitrary bytes, alone and in short chains. No input may panic,
//! and every result equals that of the plain version in the engine's tests.
//!
//! The first bytes are the chain: each names one transformation by its place in
//! `Transformation::ALL`, and its high bit says that another one follows, up to four in
//! all. The rest is the value.

#![no_main]

#[path = "../../../crates/engine/tests/transform_support/plain.rs"]
mod plain;

use std::borrow::Cow;

use libfuzzer_sys::fuzz_target;
use waf_engine::transform::{Buffers, Transformation};

const STEPS: usize = 4;

/// Bytes around the value in the larger buffer. A search that reads past either end of the
/// value meets something that it would act on.
const AROUND: &[u8; 32] = b"%u0041\\x41&lt;/*-->  /../\0\xc2\xa0\xc3\xa9#+";

/// The longest result that each transformation can give for `n` bytes.
fn longest(transformation: Transformation, n: usize) -> usize {
    use Transformation as T;
    match transformation {
        T::Base64Decode => n * 3 / 4,
        // Two bytes can become `%uHHHH`.
        T::Utf8ToUnicode => n * 3,
        T::HexEncode => n * 2,
        // The digits of a 64-bit number, and the size of a SHA-1.
        T::Length | T::Sha1 => 20,
        T::None
        | T::CmdLine
        | T::CompressWhitespace
        | T::CssDecode
        | T::EscapeSeqDecode
        | T::HtmlEntityDecode
        | T::JsDecode
        | T::Lowercase
        | T::NormalizePath
        | T::NormalizePathWin
        | T::RemoveCommentsChar
        | T::RemoveNulls
        | T::RemoveWhitespace
        | T::ReplaceComments
        | T::UrlDecodeUni => n,
    }
}

/// One step with all that it promises. Returns its result.
fn step(transformation: Transformation, input: &[u8], out: &mut Vec<u8>) -> Vec<u8> {
    let name = transformation.name();
    let expected = plain::apply(transformation, input);
    assert!(
        expected.len() <= longest(transformation, input.len()),
        "{name}"
    );

    let result = transformation.apply(input);
    assert!(
        *result == *expected,
        "{name}: differs from the plain version"
    );
    // Borrowed exactly when the bytes stay the same, and then it is the input itself.
    match &result {
        Cow::Borrowed(same) => assert!(
            expected == input && std::ptr::eq(*same, input),
            "{name}: borrowed"
        ),
        Cow::Owned(new) => assert!(new != input, "{name}: copied an unchanged value"),
    }
    assert!(transformation.apply(input) == result, "{name}: second call");

    // Into a buffer that holds the last result, at other places of a larger buffer.
    for offset in [1, 15, 2 + input.len() % 29] {
        let mut larger = Vec::with_capacity(offset + input.len() + AROUND.len());
        larger.extend_from_slice(&AROUND[..offset]);
        larger.extend_from_slice(input);
        larger.extend_from_slice(AROUND);
        let moved = &larger[offset..offset + input.len()];
        let changed = transformation.apply_into(moved, out);
        assert!(
            changed == (expected != input),
            "{name}: apply_into at {offset}"
        );
        assert!(!changed || *out == expected, "{name}: result at {offset}");
    }
    expected
}

fuzz_target!(|data: &[u8]| {
    let mut chain = Vec::with_capacity(STEPS);
    let mut value = data;
    while let Some((&byte, rest)) = value.split_first() {
        value = rest;
        chain.push(Transformation::ALL[usize::from(byte & 0x7f) % Transformation::ALL.len()]);
        if byte < 0x80 || chain.len() == STEPS {
            break;
        }
    }

    let mut out = Vec::new();
    let mut last = value.to_vec();
    let mut changed = false;
    for &transformation in &chain {
        let next = step(transformation, &last, &mut out);
        changed |= next != last;
        last = next;
    }
    // `None` when no step changed anything, also not one that a later step undid.
    let mut buffers = Buffers::default();
    for _ in 0..2 {
        let run = buffers.run(&chain, value);
        assert!(run == changed.then_some(&last[..]), "chain");
    }
});
