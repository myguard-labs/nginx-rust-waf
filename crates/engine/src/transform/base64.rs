// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `t:base64Decode`.

/// The value of a digit, 0x80 for a byte that is not one.
const DIGITS: [u8; 256] = {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut table = [0x80; 256];
    let mut i = 0;
    while i < alphabet.len() {
        table[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    table
};

/// Every byte outside the standard alphabet is skipped, also `=`, `-` and `_`. A single
/// digit left at the end gives nothing. So the result is always shorter than the input.
pub fn decode(input: &[u8], out: &mut Vec<u8>) -> bool {
    if input.is_empty() {
        return false;
    }
    out.clear();
    out.reserve(input.len() / 4 * 3 + 3);
    let mut rest = input;
    // The digits not written yet, less than one byte of them.
    let (mut bits, mut count) = (0u32, 0);
    while !rest.is_empty() {
        if count == 0 {
            while let [a, b, c, d, tail @ ..] = rest {
                let [a, b, c, d] = [a, b, c, d].map(|&b| u32::from(DIGITS[b as usize]));
                if a | b | c | d >= 0x80 {
                    break;
                }
                let group = a << 18 | b << 12 | c << 6 | d;
                out.extend_from_slice(&group.to_be_bytes()[1..]);
                rest = tail;
            }
        }
        // Digit by digit up to the next place where a group can start.
        while let [byte, tail @ ..] = rest {
            rest = tail;
            let digit = DIGITS[*byte as usize];
            if digit < 0x80 {
                bits = bits << 6 | u32::from(digit);
                count += 6;
            }
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
            if count == 0 {
                break;
            }
        }
    }
    true
}
