// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The transformations in their plainest form: one loop over the bytes, a new vector per
//! call, no fast path. The engine's versions are checked against these around the edges of
//! their blocks, and measured against them in the benchmark.

use waf_engine::transform::Transformation;

pub fn apply(transformation: Transformation, input: &[u8]) -> Vec<u8> {
    match transformation {
        Transformation::None => input.to_vec(),
        Transformation::Base64Decode => base64_decode(input),
        Transformation::CmdLine => cmd_line(input),
        Transformation::CompressWhitespace => compress_whitespace(input),
        Transformation::CssDecode => css_decode(input),
        Transformation::EscapeSeqDecode => escape_seq_decode(input),
        Transformation::HexEncode => hex_encode(input),
        Transformation::HtmlEntityDecode => html_entity_decode(input),
        Transformation::JsDecode => js_decode(input),
        Transformation::Length => input.len().to_string().into_bytes(),
        Transformation::Lowercase => input.iter().map(u8::to_ascii_lowercase).collect(),
        Transformation::NormalizePath => normalize_path(input, false),
        Transformation::NormalizePathWin => normalize_path(input, true),
        Transformation::RemoveCommentsChar => remove_comments_char(input),
        Transformation::RemoveNulls => input.iter().copied().filter(|&b| b != 0).collect(),
        Transformation::RemoveWhitespace => input
            .iter()
            .copied()
            .filter(|&b| !is_space(b) && b != 0xa0 && b != 0xc2)
            .collect(),
        Transformation::ReplaceComments => replace_comments(input),
        Transformation::Sha1 => sha1(input),
        Transformation::UrlDecodeUni => url_decode_uni(input),
        Transformation::Utf8ToUnicode => utf8_to_unicode(input),
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn digit(b: u8, radix: u32) -> Option<u32> {
    (b as char).to_digit(radix)
}

/// The value of the `n` hex digits at `at`, if they are all there.
fn hex(input: &[u8], at: usize, n: usize) -> Option<u32> {
    let mut value = 0;
    for i in at..at + n {
        value = value * 16 + digit(*input.get(i)?, 16)?;
    }
    Some(value)
}

/// The low byte; full-width ASCII, U+FF01 to U+FF5E, becomes plain ASCII.
fn narrow(code: u32) -> u8 {
    match code {
        0xff01..=0xff5e => (code - 0xff00 + 0x20) as u8,
        _ => code as u8,
    }
}

fn simple_escape(b: u8) -> Option<u8> {
    Some(match b {
        b'a' => 0x07,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0b,
        _ => return None,
    })
}

fn base64_decode(input: &[u8]) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for b in input {
        let Some(value) = alphabet.iter().position(|a| a == b) else {
            continue;
        };
        bits = bits << 6 | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

fn cmd_line(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut space = false;
    for &b in input {
        match b {
            b'"' | b'\'' | b'\\' | b'^' => {}
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if !space {
                    out.push(b' ');
                }
                space = true;
            }
            _ => {
                if space && (b == b'/' || b == b'(') {
                    out.pop();
                }
                space = false;
                out.push(b.to_ascii_lowercase());
            }
        }
    }
    out
}

fn compress_whitespace(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut space = false;
    for &b in input {
        if !is_space(b) {
            out.push(b);
        } else if !space {
            out.push(b' ');
        }
        space = is_space(b);
    }
    out
}

fn css_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        i += 1;
        let digits = (1..=6).take_while(|&n| hex(input, i, n).is_some()).count();
        if digits > 0 {
            let code = hex(input, i, digits).unwrap();
            // The digits before the last four must be zero for a full-width character.
            out.push(narrow(code));
            i += digits;
            if input[i..].starts_with(b"\r\n") {
                i += 2;
            } else if i < input.len() && is_space(input[i]) {
                i += 1;
            }
        } else if input[i..].starts_with(b"\r\n") {
            i += 2;
        } else if i < input.len() {
            if !matches!(input[i], b'\n' | b'\r' | 0x0c) {
                out.push(input[i]);
            }
            i += 1;
        }
    }
    out
}

fn escape_seq_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' || i + 1 == input.len() {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let next = input[i + 1];
        if let Some(b) = simple_escape(next) {
            out.push(b);
            i += 2;
        } else if let (b'x' | b'X', Some(value)) = (next, hex(input, i + 2, 2)) {
            out.push(value as u8);
            i += 4;
        } else if digit(next, 8).is_some() {
            let mut value = 0;
            i += 1;
            for _ in 0..3 {
                let Some(d) = input.get(i).and_then(|&b| digit(b, 8)) else {
                    break;
                };
                value = value * 8 + d;
                i += 1;
            }
            out.push(value as u8);
        } else {
            out.push(next);
            i += 2;
        }
    }
    out
}

fn hex_encode(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect()
}

const ENTITIES: [(&str, u8); 44] = [
    ("amp", b'&'),
    ("apos", b'\''),
    ("ast", b'*'),
    ("bsol", b'\\'),
    ("colon", b':'),
    ("comma", b','),
    ("commat", b'@'),
    ("diacriticalgrave", b'`'),
    ("dollar", b'$'),
    ("equals", b'='),
    ("excl", b'!'),
    ("grave", b'`'),
    ("gt", b'>'),
    ("hat", b'^'),
    ("lbrace", b'{'),
    ("lbrack", b'['),
    ("lcub", b'{'),
    ("lowbar", b'_'),
    ("lpar", b'('),
    ("lsqb", b'['),
    ("lt", b'<'),
    ("midast", b'*'),
    ("nbsp", 0xa0),
    ("newline", b'\n'),
    ("nonbreakingspace", 0xa0),
    ("num", b'#'),
    ("percnt", b'%'),
    ("period", b'.'),
    ("plus", b'+'),
    ("quest", b'?'),
    ("quot", b'"'),
    ("rbrace", b'}'),
    ("rbrack", b']'),
    ("rcub", b'}'),
    ("rpar", b')'),
    ("rsqb", b']'),
    ("semi", b';'),
    ("shy", 0xad),
    ("sol", b'/'),
    ("tab", b'\t'),
    ("underbar", b'_'),
    ("verbar", b'|'),
    ("vert", b'|'),
    ("verticalline", b'|'),
];

fn html_entity_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'&'
            && let Some((byte, len)) = entity(&input[i + 1..])
        {
            out.push(byte);
            i += 1 + len;
            if input.get(i) == Some(&b';') {
                i += 1;
            }
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

/// The byte for the entity after an ampersand, and how long the entity is.
fn entity(rest: &[u8]) -> Option<(u8, usize)> {
    if rest.first() == Some(&b'#') {
        let hex = matches!(rest.get(1), Some(b'x' | b'X'));
        let (start, radix) = if hex { (2, 16) } else { (1, 10) };
        let digits = rest[start..]
            .iter()
            .take_while(|&&b| digit(b, radix).is_some())
            .count();
        let text = std::str::from_utf8(&rest[start..start + digits]).unwrap();
        // A number that does not fit is the largest one that does.
        let value = match i64::from_str_radix(text, radix) {
            Ok(value) => value,
            Err(_) if digits == 0 => return None,
            Err(_) => i64::MAX,
        };
        return Some((value as u8, start + digits));
    }
    let len = rest
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    let name = String::from_utf8(rest[..len].to_ascii_lowercase()).unwrap();
    if let Some((_, byte)) = ENTITIES.iter().find(|(n, _)| *n == name) {
        return Some((*byte, len));
    }
    // These also work without a semicolon, in front of more letters.
    ["amp", "gt", "lt", "nbsp", "quot", "shy"]
        .iter()
        .find(|n| name.starts_with(**n))
        .map(|n| (ENTITIES.iter().find(|e| e.0 == *n).unwrap().1, n.len()))
}

fn js_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if input[i] != b'\\' || i + 1 == input.len() {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let next = input[i + 1];
        if let (b'u', Some(code)) = (next, hex(input, i + 2, 4)) {
            out.push(narrow(code));
            i += 6;
        } else if let (b'x', Some(value)) = (next, hex(input, i + 2, 2)) {
            out.push(value as u8);
            i += 4;
        } else if digit(next, 8).is_some() {
            let mut value = 0;
            i += 1;
            for _ in 0..3 {
                let Some(d) = input.get(i).and_then(|&b| digit(b, 8)) else {
                    break;
                };
                if value * 8 + d > 0xff {
                    break;
                }
                value = value * 8 + d;
                i += 1;
            }
            out.push(value as u8);
        } else {
            out.push(simple_escape(next).unwrap_or(next));
            i += 2;
        }
    }
    out
}

fn normalize_path(input: &[u8], win: bool) -> Vec<u8> {
    let separator = |b: &u8| *b == b'/' || win && *b == b'\\';
    let absolute = input.first().is_some_and(separator);
    let mut kept: Vec<&[u8]> = Vec::new();
    for segment in input.split(separator) {
        match segment {
            b"" | b"." => {}
            b".." if kept.last().is_some_and(|last| *last != b"..") => {
                kept.pop();
            }
            b".." if absolute => {}
            _ => kept.push(segment),
        }
    }
    let mut out = Vec::new();
    if absolute {
        out.push(b'/');
    }
    out.extend(kept.join(&b'/'));
    if !kept.is_empty() && input.last().is_some_and(separator) {
        out.push(b'/');
    }
    out
}

fn remove_comments_char(input: &[u8]) -> Vec<u8> {
    let marks: [&[u8]; 6] = [b"/*", b"*/", b"<!--", b"-->", b"--", b"#"];
    let mut out = Vec::new();
    let mut rest = input;
    while let Some((&first, tail)) = rest.split_first() {
        if let Some(mark) = marks.iter().find(|m| rest.starts_with(m)) {
            rest = &rest[mark.len()..];
        } else {
            out.push(first);
            rest = tail;
        }
    }
    out
}

fn replace_comments(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if !input[i..].starts_with(b"/*") {
            out.push(input[i]);
            i += 1;
            continue;
        }
        i += 2;
        while i < input.len() && !input[i..].starts_with(b"*/") {
            i += 1;
        }
        i += 2;
        out.push(b' ');
    }
    out
}

fn sha1(input: &[u8]) -> Vec<u8> {
    let mut message = input.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend((input.len() as u64 * 8).to_be_bytes());
    let mut state = [
        0x67452301u32,
        0xefcdab89,
        0x98badcfe,
        0x10325476,
        0xc3d2e1f0,
    ];
    for block in message.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => (b & c | !b & d, 0x5a827999),
                1 => (b ^ c ^ d, 0x6ed9eba1),
                2 => (b & c | b & d | c & d, 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
    state.iter().flat_map(|s| s.to_be_bytes()).collect()
}

fn url_decode_uni(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        let next = input.get(i + 1);
        if let (b'%', Some(b'u' | b'U'), Some(code)) = (input[i], next, hex(input, i + 2, 4)) {
            out.push(narrow(code));
            i += 6;
        } else if let (b'%', Some(value)) = (input[i], hex(input, i + 1, 2)) {
            out.push(value as u8);
            i += 3;
        } else {
            out.push(if input[i] == b'+' { b' ' } else { input[i] });
            i += 1;
        }
    }
    out
}

fn utf8_to_unicode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        let lead = input[i];
        i += 1;
        // The number of bytes that must follow, and the bits the lead byte gives.
        let (follow, bits) = match lead {
            0 if i < input.len() => continue,
            0xc0..=0xdf => (1, lead & 0x1f),
            0xe0..=0xef => (2, lead & 0x0f),
            0xf0..=0xf4 => (3, lead & 0x07),
            _ => {
                out.push(lead);
                continue;
            }
        };
        let tail = input.get(i..i + follow).unwrap_or_default();
        if tail.is_empty() || tail.iter().any(|b| b & 0xc0 != 0x80) {
            continue;
        }
        let code = tail
            .iter()
            .fold(u32::from(bits), |code, b| code << 6 | u32::from(b & 0x3f));
        if code > 0x10ffff {
            out.push(lead);
            continue;
        }
        out.extend(format!("%u{code:04x}").into_bytes());
        i += follow;
    }
    out
}
