// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! What the vectors do not cover: names, what `apply` and `apply_into` promise for any
//! input, the edges of the blocks that the engine works on, and a few more results of
//! libmodsecurity 3.0.19.

#[path = "transform_support/plain.rs"]
mod plain;

use std::borrow::Cow;
use waf_engine::transform::{Buffers, Transformation};

use Transformation as T;

#[test]
fn names_as_the_rules_write_them() {
    let names = [
        "none",
        "base64Decode",
        "cmdLine",
        "compressWhitespace",
        "cssDecode",
        "escapeSeqDecode",
        "hexEncode",
        "htmlEntityDecode",
        "jsDecode",
        "length",
        "lowercase",
        "normalizePath",
        "normalizePathWin",
        "removeCommentsChar",
        "removeNulls",
        "removeWhitespace",
        "replaceComments",
        "sha1",
        "urlDecodeUni",
        "utf8toUnicode",
    ];
    assert_eq!(names.len(), T::ALL.len());
    for (name, transformation) in names.into_iter().zip(T::ALL) {
        assert_eq!(transformation.name(), name);
        assert_eq!(T::from_name(name), Some(transformation));
        assert_eq!(
            T::from_name(name.to_ascii_uppercase()),
            Some(transformation)
        );
        assert_eq!(
            T::from_name(name.to_ascii_lowercase()),
            Some(transformation)
        );
    }
    assert_eq!(T::from_name("normalisePath"), Some(T::NormalizePath));
    assert_eq!(T::from_name("NORMALISEPATHWIN"), Some(T::NormalizePathWin));
    for name in [
        &b""[..],
        b"t:none",
        b"none ",
        b"lowercase\0",
        b"urlDecode",
        b"sha",
        b"normalise",
        b"\xff",
    ] {
        assert_eq!(T::from_name(name), None, "{}", name.escape_ascii());
    }
}

/// `apply` borrows exactly when the bytes stay, `apply_into` says the same and replaces
/// what was in its buffer, and the result keeps its bound.
fn check(transformation: T, input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(b"left from the call before");
    let changed = transformation.apply_into(input, out);
    let result = transformation.apply(input);
    let got: &[u8] = if changed { out } else { input };
    let holds = *result == *got
        && changed == (got != input)
        && matches!(result, Cow::Owned(_)) == changed
        && result.len() <= (3 * input.len()).max(20);
    assert!(
        holds,
        "{} on \"{}\": changed={changed}, apply_into {} bytes, apply {} bytes",
        transformation.name(),
        input.escape_ascii(),
        got.len(),
        result.len()
    );
}

#[test]
fn every_input_of_up_to_two_bytes() {
    let mut out = Vec::new();
    for transformation in T::ALL {
        check(transformation, b"", &mut out);
        for first in 0..=255 {
            check(transformation, &[first], &mut out);
            for second in 0..=255 {
                check(transformation, &[first, second], &mut out);
            }
        }
    }
}

/// Starts of escapes, entities, comments and paths, repeated to a long value, and cut off
/// at every length near the end.
#[test]
fn long_and_cut_off_input() {
    let pieces: [&[u8]; 14] = [
        b"%",
        b"%u",
        b"%uff",
        b"\\",
        b"\\u00",
        b"\\x4",
        b"&#x",
        b"&#9",
        b"/*",
        b"<!--",
        b"../",
        b" \t\0\xa0\xc2",
        b"\xf0\x9f\x98",
        b"QUJD=",
    ];
    let mut out = Vec::new();
    for transformation in T::ALL {
        for piece in pieces {
            let long = piece.repeat(20_000);
            for cut in 0..=piece.len() {
                check(transformation, &long[..long.len() - cut], &mut out);
            }
        }
    }
}

/// The bytes that each transformation with block code looks for, and bytes above 0x7F. The
/// others have no edges to get wrong.
fn special_pieces(transformation: Transformation) -> &'static [&'static [u8]] {
    match transformation {
        T::None | T::Base64Decode | T::HexEncode | T::Length | T::Sha1 => &[],
        T::Lowercase => &[b"A", b"AZ", b"\x80\xc0\xff"],
        T::RemoveNulls => &[b"\0", b"\0\0", b"\x80\0\xff"],
        T::RemoveWhitespace => &[b" ", b"\t\n \x0b\x0c\r", b"\xa0", b"\xc2\xa0", b"\x80\xff"],
        T::CompressWhitespace => &[
            b" ",
            b"  ",
            b" \t ",
            b"\t",
            b"\n",
            b"\x0b",
            b"\x0c",
            b"\r",
            b"\x80  \xff",
        ],
        T::CmdLine => &[
            b" ",
            b"  ",
            b" /",
            b" (",
            b"\t \t",
            b"\r",
            b"\n",
            b" ^ /",
            b"A",
            b",;",
            b"\"'\\",
            b"\x80 \xff",
        ],
        T::RemoveCommentsChar => &[
            b"/*",
            b"*/",
            b"/**/",
            b"<!--",
            b"-->",
            b"--",
            b"#",
            b"<!-",
            b"\x80#\xff",
        ],
        T::ReplaceComments => &[b"/*", b"*/", b"/**/", b"/*/", b"**//*", b"/*\x80\xff*/"],
        T::NormalizePath | T::NormalizePathWin => &[
            b"/",
            b"//",
            b"/./",
            b"../",
            b"/..",
            b"a/../",
            b"\\..\\",
            b".",
            b"/\x80\xff/",
        ],
        T::UrlDecodeUni => &[
            b"+", b"%41", b"%4", b"%", b"%u0041", b"%u00", b"%uff01", b"%80%ff", b"\x80+",
        ],
        T::JsDecode | T::CssDecode | T::EscapeSeqDecode => &[
            b"\\",
            b"\\n",
            b"\\x41",
            b"\\x4",
            b"\\u0041",
            b"\\u00",
            b"\\101",
            b"\\ff01 ",
            b"\x80\\\xff",
        ],
        T::HtmlEntityDecode => &[
            b"&",
            b"&#x41;",
            b"&#65",
            b"&#x",
            b"&lt;",
            b"&quo",
            b"&nbsp",
            b"\x80&amp\xff",
        ],
        T::Utf8ToUnicode => &[
            b"\xc3\xa9",
            b"\xe2\x82\xac",
            b"\xf0\x9f\x98\x80",
            b"\xe2\x82",
            b"\xf0\x9f\x98",
            b"\x80\xff",
        ],
    }
}

/// The engine works on blocks of 16 and 32 bytes. Special bytes are put at every place of
/// values around one, two, three and six times 16, so that they fall on, before and after
/// every edge, cross it or are cut off by the end. The plain version tells the result.
///
/// What stands in front matters too: a change early in the value starts the loop that
/// writes, and its blocks are counted from where it is, not from the start of the value.
#[test]
fn block_edges_agree_with_the_plain_version() {
    let lengths = [
        15, 16, 17, 31, 32, 33, 34, 47, 48, 49, 50, 63, 64, 65, 95, 96, 97,
    ];
    let mut input = Vec::new();
    let mut out = Vec::new();
    for transformation in T::ALL {
        for &piece in special_pieces(transformation) {
            // Nothing, the same piece, and a run of it over more than a block.
            let run = piece.repeat(20 / piece.len() + 1);
            for head in [&b""[..], piece, &run] {
                for length in lengths {
                    for at in head.len()..length {
                        input.clear();
                        input.resize(length, b'a');
                        input[..head.len().min(length)]
                            .copy_from_slice(&head[..head.len().min(length)]);
                        let end = length.min(at + piece.len());
                        input[at..end].copy_from_slice(&piece[..end - at]);
                        agrees(transformation, &input, &mut out);
                    }
                }
            }
            // Runs of the piece that cross the edges.
            let long = piece.repeat(100);
            for length in lengths {
                for start in 0..length {
                    input.clear();
                    input.resize(start, b'a');
                    input.extend_from_slice(&long[..length - start]);
                    agrees(transformation, &input, &mut out);
                }
            }
        }
    }
}

fn agrees(transformation: Transformation, input: &[u8], out: &mut Vec<u8>) {
    let changed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        transformation.apply_into(input, out)
    }));
    let expected = plain::apply(transformation, input);
    assert!(
        matches!(changed, Ok(changed) if (if changed { &out[..] } else { input }) == expected),
        "{} differs from the plain version on \"{}\"",
        transformation.name(),
        input.escape_ascii()
    );
}

/// Full-width characters on both sides of U+FF01 to U+FF5E and entity numbers around and
/// above 63 and 64 bits. The vectors have only some of them. The expected bytes are those
/// of libmodsecurity 3.0.19, taken from the library.
#[test]
fn more_results_of_libmodsecurity() {
    let full_width: [(&str, u8); 8] = [
        ("ff00", 0x00),
        ("ff01", 0x21),
        ("ff5e", 0x7e),
        ("ff5f", 0x5f),
        ("FF01", 0x21),
        ("Ff5E", 0x7e),
        ("fe01", 0x01),
        ("0100", 0x00),
    ];
    for (transformation, prefix) in [
        (T::UrlDecodeUni, "%u"),
        (T::JsDecode, "\\u"),
        (T::CssDecode, "\\"),
    ] {
        for (digits, byte) in full_width {
            let input = format!("{prefix}{digits}");
            assert_eq!(
                *transformation.apply(input.as_bytes()),
                [byte],
                "{} on {input}",
                transformation.name()
            );
        }
    }
    let entities: [(&str, u8); 13] = [
        ("&#9223372036854775806;", 0xfe),
        ("&#9223372036854775873;", 0xff),
        ("&#x7ffffffffffffffe;", 0xfe),
        ("&#x8000000000000041;", 0xff),
        ("&#18446744073709551615;", 0xff),
        ("&#18446744073709551616;", 0xff),
        ("&#18446744073709551681;", 0xff),
        ("&#999999999999999999999;", 0xff),
        ("&#x10000000000000000;", 0xff),
        ("&#x10000000000000041;", 0xff),
        ("&#4294967361;", 0x41),
        ("&#x100000041;", 0x41),
        ("&#321;", 0x41),
    ];
    for (input, byte) in entities {
        assert_eq!(
            *T::HtmlEntityDecode.apply(input.as_bytes()),
            [byte],
            "htmlEntityDecode on {input}"
        );
    }
    assert!(matches!(T::Length.apply(b"1"), Cow::Borrowed(b"1")));
    assert!(matches!(
        T::Lowercase.apply(b"\x80\xc0\xff"),
        Cow::Borrowed(_)
    ));
}

#[test]
fn buffers_start_again_for_every_value() {
    let mut buffers = Buffers::default();
    let chain = [T::Lowercase, T::RemoveWhitespace, T::None];
    assert_eq!(buffers.run(&chain, b"A B C"), Some(&b"abc"[..]));
    assert_eq!(buffers.run(&chain, b"xyz"), None);
    assert_eq!(buffers.run(&chain, b""), None);
    assert_eq!(buffers.run(&chain, b"x y"), Some(&b"xy"[..]));
    assert_eq!(buffers.run(&chain, b" "), Some(&b""[..]));
    assert_eq!(buffers.run(&[], b"A B"), None);
    // Changed and changed back: still a result of its own.
    let there_and_back = [T::Length, T::HexEncode];
    assert_eq!(buffers.run(&there_and_back, b"32"), Some(&b"32"[..]));
}

#[test]
fn named_html_entities_and_unknown_names() {
    for (input, expected) in [
        ("&ast;", &b"*"[..]),
        ("&midast;", &b"*"[..]),
        ("&bsol;", &b"\\"[..]),
        ("&comma;", &b","[..]),
        ("&commat;", &b"@"[..]),
        ("&grave;", &b"`"[..]),
        ("&dollar;", &b"$"[..]),
        ("&equals;", &b"="[..]),
        ("&excl;", &b"!"[..]),
        ("&hat;", &b"^"[..]),
        ("&lbrace;", &b"{"[..]),
        ("&rcub;", &b"}"[..]),
        ("&lsqb;", &b"["[..]),
        ("&rbrack;", &b"]"[..]),
        ("&underbar;", &b"_"[..]),
        ("&lpar;", &b"("[..]),
        ("&rpar;", &b")"[..]),
        ("&nonbreakingspace;", &[0xa0][..]),
        ("&newline;", &b"\n"[..]),
        ("&num;", &b"#"[..]),
        ("&percnt;", &b"%"[..]),
        ("&period;", &b"."[..]),
        ("&plus;", &b"+"[..]),
        ("&quest;", &b"?"[..]),
        ("&semi;", &b";"[..]),
        ("&sol;", &b"/"[..]),
        ("&tab;", &b"\t"[..]),
        ("&verticalline;", &b"|"[..]),
        ("&unknown;", &b"&unknown;"[..]),
    ] {
        assert_eq!(
            &*T::HtmlEntityDecode.apply(input.as_bytes()),
            expected,
            "{input}"
        );
    }
}

#[test]
fn coverage_transform_boundaries_and_map_debug() {
    use waf_engine::transform::UnicodeMap;

    for (input, expected) in [
        (&b"&shy;"[..], &b"\xad"[..]),
        (&b"&shyword"[..], &b"\xadword"[..]),
        (&b"&sh"[..], &b"&sh"[..]),
    ] {
        assert_eq!(&*T::HtmlEntityDecode.apply(input), expected);
    }
    assert_eq!(&*T::Utf8ToUnicode.apply(b"\xf4\x8f\xbf\xbf"), b"%u10ffff");
    assert_eq!(
        &*T::Utf8ToUnicode.apply(b"\xf4\x90\x80\x80"),
        b"\xf4\x90\x80\x80"
    );
    assert_eq!(&*T::Base64Decode.apply(b"QUJDREVG"), b"ABCDEF");
    assert_eq!(&*T::Base64Decode.apply(b"QUJD!REVG"), b"ABCDEF");
    let map = UnicodeMap::parse(b"123 0041:42 0042:43", 123).unwrap();
    assert_eq!(format!("{map:?}"), "UnicodeMap(6 entries)");
}
