// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! Searching, and the loops that the transformations share.
//!
//! The tests on a byte are written with `|` and `&` instead of `||` and `&&`: without a
//! branch the compiler tests a whole block at once.

use memchr::memchr;

/// The bytes that are looked at together, one vector register on every 64-bit target.
const BLOCK: usize = 16;

pub type Block = [u8; BLOCK];

/// How many places `find` and `find_two` test one by one before they take a block. Tests that
/// the processor can predict are faster than a block if the hit is very near.
const FIRST: usize = 4;

/// How many bytes `replace` and `rewrite` take one by one after a hit, before they look
/// further. Where much changes, the next hit is close.
const STEPS: usize = 8;

/// A bit for every byte of the block that is a `hit`, the first byte in the lowest bit.
///
/// In these two steps the compiler finds the vector instructions, also for a `hit` that
/// tests for many bytes. Measure before writing it in another way.
#[inline(always)]
pub fn hits(block: &Block, hit: impl Fn(u8) -> bool) -> u32 {
    let mut marks = [0u8; BLOCK];
    for (mark, &b) in marks.iter_mut().zip(block) {
        *mark = if hit(b) { 0xff } else { 0 };
    }
    bits(&marks)
}

#[inline(always)]
fn bits(marks: &Block) -> u32 {
    let mut bits = 0;
    for (n, mark) in marks.iter().enumerate() {
        bits |= u32::from(mark >> 7) << n;
    }
    bits
}

/// The place of the first bit, `BLOCK` if there is none.
#[inline(always)]
fn first(bits: u32) -> usize {
    (bits | 1 << BLOCK).trailing_zeros() as usize
}

/// The first byte at or after `at` that is a `hit`. `far` is a search for the same bytes
/// that is fast on long runs.
#[inline(always)]
pub fn find(
    input: &[u8],
    at: usize,
    hit: impl Fn(u8) -> bool,
    far: impl Fn(&[u8]) -> Option<usize>,
) -> Option<usize> {
    let rest = input.get(at..)?;
    let (near, rest) = rest.split_at(rest.len().min(FIRST));
    if let Some(n) = near.iter().position(|&b| hit(b)) {
        return Some(at + n);
    }
    let at = at + near.len();
    let Some((block, rest)) = rest.split_first_chunk::<BLOCK>() else {
        return rest.iter().position(|&b| hit(b)).map(|n| at + n);
    };
    match first(hits(block, hit)) {
        BLOCK => far(rest).map(|n| at + BLOCK + n),
        n => Some(at + n),
    }
}

/// The first byte that is a `hit`.
#[inline(always)]
pub fn find_class(input: &[u8], hit: impl Fn(u8) -> bool) -> Option<usize> {
    let mut at = 0;
    while let Some(block) = input[at..].first_chunk() {
        let bits = hits(block, &hit);
        if bits != 0 {
            return Some(at + first(bits));
        }
        at += BLOCK;
    }
    // The last block overlaps the one before it, in which nothing was found.
    if let Some(block) = input.last_chunk() {
        let bits = hits(block, &hit);
        return (bits != 0).then(|| input.len() - BLOCK + first(bits));
    }
    input.iter().position(|&b| hit(b))
}

/// The first position where a byte and the one after it are a `hit` together. After the last
/// byte comes a zero.
#[inline(always)]
pub fn find_pair(input: &[u8], hit: impl Fn(u8, u8) -> bool) -> Option<usize> {
    let (&last, before) = input.split_last()?;
    let (blocks, rest) = before.as_chunks::<32>();
    let (next_blocks, next_rest) = input[1..].as_chunks::<32>();
    for (n, (a, b)) in blocks.iter().zip(next_blocks).enumerate() {
        let pairs = a.iter().zip(b);
        if pairs.fold(0, |any, (&a, &b)| any | u8::from(hit(a, b))) != 0 {
            let at = a.iter().zip(b).position(|(&a, &b)| hit(a, b));
            return at.map(|at| n * 32 + at);
        }
    }
    let at = rest.iter().zip(next_rest).position(|(&a, &b)| hit(a, b));
    at.map(|at| blocks.len() * 32 + at)
        .or_else(|| hit(last, 0).then_some(before.len()))
}

/// Where `pair` starts, one byte of which is a star. That is what a long search looks for,
/// because the slash is far more common.
#[inline(always)]
pub fn find_two(input: &[u8], pair: [u8; 2]) -> Option<usize> {
    for n in 0..FIRST {
        let (&a, &b) = (input.get(n)?, input.get(n + 1)?);
        if (a == pair[0]) & (b == pair[1]) {
            return Some(n);
        }
    }
    let mut at = 0;
    if let Some(next) = input.get(1..).and_then(<[u8]>::first_chunk::<BLOCK>) {
        let mut marks = [0u8; BLOCK];
        for ((mark, &a), &b) in marks.iter_mut().zip(input).zip(next) {
            *mark = if (a == pair[0]) & (b == pair[1]) {
                0xff
            } else {
                0
            };
        }
        let pairs = bits(&marks);
        if pairs != 0 {
            return Some(first(pairs));
        }
        at = BLOCK;
    }
    let star = usize::from(pair[1] == b'*');
    loop {
        at += memchr(b'*', input.get(at + star..)?)?;
        if input[at..].starts_with(&pair) {
            return Some(at);
        }
        at += 1;
    }
}

/// What to put in the place of the first `len` bytes.
pub struct Piece {
    pub byte: Option<u8>,
    pub len: usize,
}

/// Where the first piece starts. Not inlined: that keeps the loop in `replace` fast.
#[inline(never)]
fn first_piece(
    input: &[u8],
    mut at: usize,
    hit: impl Fn(u8) -> bool,
    far: impl Fn(&[u8]) -> Option<usize>,
    piece: impl Fn(&[u8]) -> Option<Piece>,
) -> Option<usize> {
    loop {
        at = find(input, at, &hit, &far)?;
        if piece(&input[at..]).is_some() {
            return Some(at);
        }
        at += 1;
    }
}

/// Copies `input` to `out` with pieces replaced. A piece may start at a `hit`; `far` finds
/// the next one fast on long runs, and may also stop too early. `piece` gets the bytes from
/// the hit on and tells what to do with them, or `None` to leave the first byte alone. No
/// piece starts before `at`.
///
/// Returns false, without touching `out`, when there was nothing to replace. A piece must
/// be longer than what replaces it, or differ from it: then true means changed bytes.
#[inline(always)]
pub fn replace(
    input: &[u8],
    out: &mut Vec<u8>,
    at: usize,
    hit: impl Fn(u8) -> bool,
    far: impl Fn(&[u8]) -> Option<usize>,
    piece: impl Fn(&[u8]) -> Option<Piece>,
) -> bool {
    let Some(mut at) = first_piece(input, at, &hit, &far, &piece) else {
        return false;
    };
    // The output never gets ahead of the input, so this is long enough.
    out.resize(input.len(), 0);
    let buf = out.as_mut_slice();
    buf[..at].copy_from_slice(&input[..at]);
    let mut len = at;
    let mut run = 0;
    while let Some(&b) = input.get(at) {
        if hit(b)
            && let Some(piece) = piece(&input[at..])
        {
            if let Some(byte) = piece.byte {
                buf[len] = byte;
                len += 1;
            }
            at += piece.len;
            run = 0;
            continue;
        }
        buf[len] = b;
        len += 1;
        at += 1;
        run += 1;
        if run == STEPS {
            let end = find(input, at, &hit, &far).unwrap_or(input.len());
            let same = &input[at..end];
            buf[len..len + same.len()].copy_from_slice(same);
            len += same.len();
            at = end;
            run = 0;
        }
    }
    out.truncate(len);
    true
}

/// The bits of the bytes that come after a byte in `bits`. `carry` tells whether there is
/// one just before the block.
#[inline(always)]
pub fn after(bits: u32, carry: bool) -> u32 {
    bits << 1 | u32::from(carry)
}

/// Writes `input` to `out`, which is never longer. Bytes before `at` stay the same. After
/// that `step` writes byte by byte: it gets the output, its length, whether it ends in a
/// space, and the next byte, and gives the new length and whether it now ends in a space.
///
/// Up to the first bit in what `hit` makes of a block and "ends in a space", the bytes go
/// through `plain` instead. There `step` must do the same.
#[inline(always)]
pub fn rewrite(
    input: &[u8],
    out: &mut Vec<u8>,
    mut at: usize,
    hit: impl Fn(&Block, bool) -> u32,
    plain: impl Fn(u8) -> u8,
    step: impl Fn(&mut [u8], usize, bool, u8) -> (usize, bool),
) {
    out.resize(input.len(), 0);
    let buf = out.as_mut_slice();
    buf[..at].copy_from_slice(&input[..at]);
    let mut len = at;
    // Grows as long as the blocks give nothing.
    let mut steps = STEPS;
    let mut space = input[..at].last() == Some(&b' ');
    while at < input.len() {
        let some = &input[at..input.len().min(at + steps)];
        for &b in some {
            (len, space) = step(buf, len, space, b);
        }
        at += some.len();
        steps = 64.min(steps * 2);
        while let Some(block) = input[at..].first_chunk::<BLOCK>() {
            let same = first(hit(block, space));
            if same < STEPS {
                break;
            }
            buf[len..len + BLOCK].copy_from_slice(&block.map(&plain));
            len += same;
            at += same;
            space = input[at - 1] == b' ';
            steps = STEPS;
            if same < BLOCK {
                break;
            }
        }
    }
    out.truncate(len);
}

/// Copies `input` to `out` without the bytes that are a `hit`. There is none before `at`.
#[inline(always)]
pub fn remove(input: &[u8], out: &mut Vec<u8>, at: usize, hit: impl Fn(u8) -> bool) {
    out.resize(input.len(), 0);
    let buf = out.as_mut_slice();
    let (same, rest) = input.split_at(at);
    buf[..at].copy_from_slice(same);
    let mut len = at;
    let (blocks, rest) = rest.as_chunks::<BLOCK>();
    for block in blocks {
        if hits(block, &hit) == 0 {
            buf[len..len + BLOCK].copy_from_slice(block);
            len += BLOCK;
            continue;
        }
        // No branch on a single byte, so it takes the same time however many go.
        for &b in block {
            buf[len] = b;
            len += usize::from(!hit(b));
        }
    }
    for &b in rest {
        buf[len] = b;
        len += usize::from(!hit(b));
    }
    out.truncate(len);
}
