// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The JSON body parser: where a backend could read a body differently, what is
//! borrowed, and the limits. The vectors are in body_vectors.rs.

use std::hint::black_box;
use std::time::{Duration, Instant};

use waf_engine::body::{Bytes, Error, File, Flag, Limits, Processor, Sink, parse};

/// What a sink got; the bytes copied, and whether they were a part of the body.
#[derive(Default)]
struct Got {
    args: Vec<(String, Vec<u8>)>,
    borrowed: Vec<bool>,
    /// The bytes given as built.
    built: usize,
    flags: Vec<Flag>,
}

impl<'b> Sink<'b> for Got {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        for text in [name, value] {
            if let Bytes::Built(text) = text {
                self.built += text.len();
            }
        }
        self.borrowed.push(matches!(value, Bytes::Body(_)));
        let name = name.escape_ascii().to_string();
        self.args.push((name, value.to_vec()));
    }

    fn file(&mut self, _: File<'b, '_>) {
        panic!("a file");
    }

    fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
        panic!("a file name");
    }

    fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
        panic!("a header");
    }

    fn flag(&mut self, flag: Flag) {
        self.flags.push(flag);
    }
}

fn read_with(body: &[u8], limits: &Limits) -> (Got, Result<(), Error>) {
    let mut got = Got::default();
    let result = parse(Processor::Json, b"", body, limits, &mut got);
    (got, result)
}

/// Checks the arguments and the flags of a body without an error.
#[track_caller]
fn check(body: &[u8], args: &[(&str, &[u8])], flags: &[Flag]) {
    let (got, result) = read_with(body, &Limits::default());
    assert_eq!(result, Ok(()), "{}", body.escape_ascii());
    assert_args(&got, args, body);
    assert_eq!(got.flags, flags, "{}", body.escape_ascii());
}

/// Checks that a body is an error, and the arguments before it.
#[track_caller]
fn check_error(body: &[u8], args: &[(&str, &[u8])]) {
    let (got, result) = read_with(body, &Limits::default());
    let text = body.escape_ascii();
    assert!(matches!(result, Err(Error::Json(_))), "{text}: {result:?}");
    assert_args(&got, args, body);
}

#[track_caller]
fn assert_args(got: &Got, args: &[(&str, &[u8])], body: &[u8]) {
    let args: Vec<_> = args
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_vec()))
        .collect();
    assert_eq!(got.args, args, "{}", body.escape_ascii());
}

#[test]
fn duplicate_keys_are_all_reported_and_flagged() {
    let two: &[(&str, &[u8])] = &[("json.a", b"1"), ("json.a", b"2")];
    let flag = &[Flag::JsonDuplicateKey];
    check(br#"{"a":1,"a":2}"#, two, flag);
    // The same key after decoding.
    check(br#"{"a":1,"\u0061":2}"#, two, flag);
    check(
        br#"{"a":1,"b":{"":2,"c":3,"":4},"a":5}"#,
        &[
            ("json.a", b"1"),
            ("json.b.empty-key", b"2"),
            ("json.b.c", b"3"),
            ("json.b.empty-key", b"4"),
            ("json.a", b"5"),
        ],
        flag,
    );
    // Also without an argument of that name.
    check(br#"[{"a":{},"a":[]}]"#, &[], flag);
    // Half of a surrogate pair is decoded to a question mark.
    check(
        br#"{"\ud800":1,"?":2}"#,
        &[("json.?", b"1"), ("json.?", b"2")],
        &[Flag::JsonInvalidText, Flag::JsonDuplicateKey],
    );
}

#[test]
fn equal_names_in_other_objects_are_no_duplicate_keys() {
    check(
        br#"{"a":{"a":1},"b":[{"a":2},{"a":3}],"A":4,"":5,"empty-key":6,"a.a":7}"#,
        &[
            ("json.a.a", b"1"),
            ("json.b.array_0.a", b"2"),
            ("json.b.array_1.a", b"3"),
            ("json.A", b"4"),
            ("json.empty-key", b"5"),
            ("json.empty-key", b"6"),
            ("json.a.a", b"7"),
        ],
        &[],
    );
    // Keys of all lengths that differ in one byte, or only in length.
    let mut keys: Vec<String> = Vec::new();
    for len in 1..40 {
        for at in 0..len {
            let mut key = "k".repeat(len);
            key.replace_range(at..=at, "x");
            keys.push(key);
        }
        keys.push("k".repeat(len));
        keys.push("0".repeat(len));
    }
    let members: Vec<String> = keys.iter().map(|key| format!("\"{key}\":[]")).collect();
    let body = |members: &[String]| format!("{{{}}}", members.join(",")).into_bytes();
    check(&body(&members), &[], &[]);
    // A key again at any distance is seen.
    for at in [0, 1, 400, members.len() - 1] {
        let mut members = members.clone();
        members.push(members[at].clone());
        check(&body(&members), &[], &[Flag::JsonDuplicateKey]);
    }
}

/// The hash pads the last word of a key with zeros, so only the length tells these
/// keys apart.
#[test]
fn keys_that_differ_in_trailing_nuls_are_no_duplicate_keys() {
    for key in ["", "a", "abcdefg", "abcdefgh"] {
        let body = format!(r#"{{"{key}":1,"{key}\u0000":2}}"#);
        let (got, result) = read_with(body.as_bytes(), &Limits::default());
        assert_eq!((got.args.len(), result), (2, Ok(())), "{body}");
        assert_eq!(got.flags, [Flag::JsonNul], "{body}");
    }
}

/// A known gap, as in 3.0.19: no rule sees the key of an empty object or array.
#[test]
fn keys_of_empty_objects_and_arrays_are_not_reported() {
    check(
        br#"{"<script>":{},"b":[{"c":[]}],"d":1}"#,
        &[("json.d", b"1")],
        &[],
    );
}

#[test]
fn escaped_nul_is_kept_and_flagged() {
    let nul = &[Flag::JsonNul];
    check(br#"["a\u0000b"]"#, &[("json.array_0", b"a\0b")], nul);
    check(br#"{"a\u0000b":1}"#, &[(r"json.a\x00b", b"1")], nul);
    check(br#"["\u0001"]"#, &[("json.array_0", b"\x01")], &[]);
    // Not an escape for a NUL.
    check(br#"["\\u0000"]"#, &[("json.array_0", br"\u0000")], &[]);
    // At most once.
    let (got, _) = read_with(br#"["\u0000","\u0000\ud800","\ud800"]"#, &Limits::default());
    assert_eq!(got.flags, [Flag::JsonNul, Flag::JsonInvalidText]);
    check_error(b"[\"a\0b\"]", &[]);
}

#[test]
fn escapes_are_decoded_in_names_and_values() {
    check(
        br#"{"\"\\\/\b\f\n\r\t":"\"\\\/\b\f\n\r\t"}"#,
        &[(r#"json.\"\\/\x08\x0c\n\r\t"#, b"\"\\/\x08\x0c\n\r\t")],
        &[],
    );
    check(
        r#"["\u0041\u00e9\u20AC\ud83d\ude00\uDBFF\udfff\ud7ff\ue000é"]"#.as_bytes(),
        &[(
            "json.array_0",
            "A\u{e9}\u{20ac}\u{1f600}\u{10ffff}\u{d7ff}\u{e000}é".as_bytes(),
        )],
        &[],
    );
    for bad in [
        &br"\x41"[..],
        br"\u",
        br"\u12",
        br"\u12G4",
        br"\u+123",
        br"\U0041",
        br"\0",
        br"\'",
        b"\\\n",
    ] {
        check_error(&[b"[1,\"", bad, b"\"]"].concat(), &[("json.array_0", b"1")]);
        check_error(&[b"{\"", bad, b"\":1}"].concat(), &[]);
    }
}

/// Every place in a string, before and after the length where the search changes.
#[test]
fn special_bytes_are_seen_at_every_place() {
    for len in 0..70 {
        let start = [b"[\"".to_vec(), vec![b'p'; len]].concat();
        for tail in 0..20 {
            let end = [&vec![b'q'; tail], &b"\"]"[..]].concat();
            let with = |middle: &[u8]| [&start, middle, &end].concat();
            let value = |middle: &[u8]| {
                let text = with(middle);
                text[2..text.len() - 2].to_vec()
            };
            check(&with(b""), &[("json.array_0", &value(b""))], &[]);
            check(&with(br"\/"), &[("json.array_0", &value(b"/"))], &[]);
            let invalid = &[Flag::JsonInvalidText];
            let overlong = b"\xc0\xaf";
            check(
                &with(overlong),
                &[("json.array_0", &value(overlong))],
                invalid,
            );
            for bad in [&b"\x1f"[..], b"\n", b"\0", b"\xff", b"\x80", b"\\z"] {
                check_error(&with(bad), &[]);
            }
        }
    }
}

#[test]
fn invalid_utf8_is_kept_and_flagged_or_an_error() {
    let invalid = &[Flag::JsonInvalidText];
    // Overlong, a surrogate, and over the last character.
    for text in [
        &b"\xc0\xaf"[..],
        b"\xe0\x80\xaf",
        b"\xf0\x80\x80\xaf",
        b"\xed\xa0\x80",
        b"\xf4\x90\x80\x80",
        b"\xf7\xbf\xbf\xbf",
        b"\xc3\xa9\xc0\xaf\xc3\xa9",
    ] {
        let name = format!("json.{}", text.escape_ascii());
        let body = [b"{\"", text, b"\":\"", text, b"\"}"].concat();
        check(&body, &[(&name, text)], invalid);
    }
    // No character at all: some bytes would be read as part of the next one.
    for text in [
        &b"\xff"[..],
        b"\xf8\x88\x80\x80\x80",
        b"\x80",
        b"\xc3",
        b"\xc3a",
        b"\xe2\x82",
        b"\xf0\x9f\x98",
        b"\xc3\\n",
        b"\xc0\xaf\xff",
        b"\xc3\xa9\xa9",
    ] {
        let body = [b"[1,\"", text, b"\"]"].concat();
        check_error(&body, &[("json.array_0", b"1")]);
    }
    check(
        "[\"é€😀\"]".as_bytes(),
        &[("json.array_0", "é€😀".as_bytes())],
        &[],
    );
}

#[test]
fn half_a_surrogate_pair_hides_nothing() {
    let invalid = &[Flag::JsonInvalidText];
    for (text, value) in [
        (&br"\ud800x"[..], &b"?x"[..]),
        (br"\udbff", b"?"),
        (br"\ud800\n", b"?\n"),
        // 3.0.19 makes U+10027 of this, and no rule sees the quote.
        (br"\ud800\u0027", b"?'"),
        (br"\ud800\ud83d\ude00", b"?\xf0\x9f\x98\x80"),
        (br"\udc00", b"\xed\xb0\x80"),
        (br"\udfffx", b"\xed\xbf\xbfx"),
        (br"\udc00\ud800", b"\xed\xb0\x80?"),
    ] {
        let body = [b"[\"", text, b"\"]"].concat();
        check(&body, &[("json.array_0", value)], invalid);
    }
    check_error(br#"["\ud800\u00"]"#, &[]);
}

#[test]
fn text_after_the_document_is_an_error() {
    for tail in [
        &b"{\"b\":2}"[..],
        b"x",
        b" 1",
        b"\0",
        b"\"",
        b"\"abc",
        b",",
        b"}",
        b"/**/",
        b"\xff",
    ] {
        check_error(&[b"{\"a\":1}", tail].concat(), &[("json.a", b"1")]);
    }
    check(b"{\"a\":1} \r\n\t\x0b\x0c", &[("json.a", b"1")], &[]);
}

#[test]
fn an_empty_body_is_no_error_but_a_blank_one_is() {
    check(b"", &[], &[]);
    check_error(b" ", &[]);
    check_error(b"\r\n\t", &[]);
}

#[test]
fn a_scalar_at_the_top() {
    for (body, value) in [
        (&br#""x""#[..], &b"x"[..]),
        (br#""""#, b""),
        (b" -1.50E+3 ", b"-1.50E+3"),
        (b"true", b"true"),
        (b"false", b"false"),
        (b"null", b""),
    ] {
        check(body, &[("json", value)], &[]);
    }
}

#[test]
fn numbers_are_reported_as_written() {
    for number in [
        "0",
        "-0",
        "1.50",
        "1E+3",
        "0e-0",
        "-0.0E-0",
        "1e999",
        "123456789012345678901234567890",
    ] {
        let body = format!("[{number}]");
        check(body.as_bytes(), &[("json.array_0", number.as_bytes())], &[]);
    }
    // What was a number before the error is reported, as in 3.0.19.
    for (text, value) in [("01", "0"), ("1x", "1"), ("1.5.2", "1.5"), ("0x10", "0")] {
        let value = value.as_bytes();
        check_error(format!("[{text}]").as_bytes(), &[("json.array_0", value)]);
    }
    for text in [
        "-", "+1", ".5", "1.", "1.e3", "1e", "1e+", "-a", "--1", "NaN", "Infinity", "\u{661}",
    ] {
        check_error(format!("[{text}]").as_bytes(), &[]);
        check_error(text.as_bytes(), &[]);
    }
}

#[test]
fn a_byte_order_mark_or_another_encoding_is_an_error() {
    check_error(b"\xef\xbb\xbf{\"a\":1}", &[]);
    for text in ["{\"a\":1}", "\u{feff}{\"a\":1}"] {
        let little: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let big: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        check_error(&little, &[]);
        check_error(&big, &[]);
    }
}

#[test]
fn malformed_bodies_keep_what_is_before_the_error() {
    let one: &[(&str, &[u8])] = &[("json.a", b"1")];
    for body in [
        &br#"{"a":1,}"#[..],
        br#"{"a":1 "b":2}"#,
        br#"{"a":1]"#,
        br#"{"a":1:2}"#,
        br#"{"a":1,b:2}"#,
        br#"{"a":1,"b"}"#,
        br#"{"a":1,"b",2}"#,
        br#"{"a":1,"b":}"#,
        br#"{"a":1,"b":tr}"#,
        br#"{"a":1,"b":nul"#,
        br#"{"a":1,"b":"<script"#,
        br#"{"a":1,"b":"\"#,
        br#"{"a":1,"b"#,
        br#"{"a":1,"b""#,
        br#"{"a":1,"b":"#,
        br#"{"a":1,"#,
        br#"{"a":1"#,
        br#"{"a":1/*x*/}"#,
        br#"{"a":1,'b':2}"#,
        br#"{"a":1,"b":'x'}"#,
    ] {
        check_error(body, one);
    }
    for body in [
        &b"{"[..],
        b"[",
        b"[,1]",
        b"{,}",
        b"[}",
        b"{]",
        b"}",
        b"a=1",
        b"{1:2}",
    ] {
        check_error(body, &[]);
    }
    check_error(b"[1,]", &[("json.array_0", b"1")]);
    check_error(b"[1}", &[("json.array_0", b"1")]);
    check_error(b"[1 2]", &[("json.array_0", b"1")]);
}

#[test]
fn names_are_right_after_nested_values() {
    check(
        br#"{"long key":[[],[1,{"b":[2]},{}],3],"c":{"d":{}},"e":4}"#,
        &[
            ("json.long key.array_1.array_0", b"1"),
            ("json.long key.array_1.array_1.b.array_0", b"2"),
            ("json.long key.array_2", b"3"),
            ("json.e", b"4"),
        ],
        &[],
    );
    let (got, result) = read_with(
        format!("[{}0]", "0,".repeat(120)).as_bytes(),
        &Limits::default(),
    );
    assert_eq!((got.args.len(), result), (121, Ok(())));
    for (index, (name, _)) in got.args.iter().enumerate() {
        assert_eq!(*name, format!("json.array_{index}"));
    }
}

#[test]
fn values_without_an_escape_are_borrowed() {
    let body = br#"["plain","\n",12,true,null,""]"#;
    let (got, result) = read_with(body, &Limits::default());
    assert_eq!(result, Ok(()));
    assert_eq!(got.borrowed, [true, false, true, true, true, true]);
}

#[test]
fn argument_limit() {
    let limits = Limits {
        arguments: 3,
        ..Limits::default()
    };
    let (got, result) = read_with(b"[1,[2],{\"a\":3},{},[]]", &limits);
    assert_eq!((got.args.len(), result), (3, Ok(())));
    assert_eq!(got.flags, []);
    let (got, result) = read_with(b"[1,[2],{\"a\":3},4,\"x", &limits);
    assert_eq!((got.args.len(), result), (3, Err(Error::ArgumentsLimit)));
    assert_eq!(got.flags, [Flag::ArgumentsLimit]);
}

#[test]
fn no_files_limit() {
    let limits = Limits {
        no_files: 5,
        ..Limits::default()
    };
    let (got, result) = read_with(b"[123]", &limits);
    assert_eq!((got.args.len(), result), (1, Ok(())));
    let (got, result) = read_with(b"[1234]", &limits);
    assert_eq!((got.args.len(), result), (0, Err(Error::NoFilesLimit)));
    assert_eq!(got.flags, [Flag::InboundData]);
}

fn nested(depth: usize) -> Vec<u8> {
    let pairs: Vec<_> = (0..depth)
        .map(|n| [("[", "]"), ("{\"k\":", "}")][n % 2])
        .collect();
    let open: String = pairs.iter().map(|p| p.0).collect();
    let close: String = pairs.iter().rev().map(|p| p.1).collect();
    format!("{open}1{close}").into_bytes()
}

#[test]
fn depth_limit() {
    for depth in [1, 2, 512] {
        let limits = Limits {
            depth,
            ..Limits::default()
        };
        let (got, result) = read_with(&nested(depth), &limits);
        assert_eq!((got.args.len(), result), (1, Ok(())));
        assert_eq!(got.flags, []);
        let (got, result) = read_with(&nested(depth + 1), &limits);
        assert_eq!(got.args.len(), 0);
        assert!(matches!(result, Err(Error::Json(_))));
        assert_eq!(got.flags, [Flag::DepthLimit]);
    }
    let none = Limits {
        depth: 0,
        ..Limits::default()
    };
    assert_eq!(read_with(b"1", &none).1, Ok(()));
    assert_eq!(read_with(b"[]", &none).0.flags, [Flag::DepthLimit]);
}

/// Without a limit the depth costs memory on the heap, not the stack.
#[test]
fn deep_nesting_does_not_recurse() {
    let open = Limits {
        depth: usize::MAX,
        no_files: usize::MAX,
        built: usize::MAX,
        ..Limits::default()
    };
    let (got, result) = read_with(&nested(1_000_000), &open);
    assert_eq!((got.args.len(), result), (1, Ok(())));
}

#[test]
fn built_limit() {
    // Names of 12 bytes, and a decoded value of one byte; the plain values are free.
    let body = br#"["1234567890","\n",3]"#;
    let limits = |built| Limits {
        built,
        ..Limits::default()
    };
    let (got, result) = read_with(body, &limits(12 + 13 + 12));
    assert_eq!((got.args.len(), got.built, result), (3, 37, Ok(())));
    assert_eq!(got.flags, []);
    let (got, result) = read_with(body, &limits(12 + 13 + 11));
    assert_eq!((got.args.len(), result), (2, Err(Error::BuiltLimit)));
    assert_eq!(got.flags, [Flag::BuiltLimit]);
    let (got, result) = read_with(body, &limits(12 + 12));
    assert_eq!((got.args.len(), result), (1, Err(Error::BuiltLimit)));
    // Only what is reported counts, so not a key without a value.
    let (got, result) = read_with(br#"{"a long key":[],"another":{}}"#, &limits(0));
    assert_eq!((got.args.len(), result), (0, Ok(())));
    let text = format!(r#"["{}"]"#, r"\n".repeat(5000));
    let (got, result) = read_with(text.as_bytes(), &limits(12 + 4999));
    assert_eq!((got.args.len(), result), (0, Err(Error::BuiltLimit)));
}

/// A long key above many values: the work is bounded by the limit, not by the length
/// of the key times the number of values.
#[test]
fn a_long_key_is_not_repeated_without_end() {
    let body = format!("{{\"{}\":[{}1]}}", "k".repeat(100_000), "1,".repeat(999));
    let (got, result) = read_with(body.as_bytes(), &Limits::default());
    assert_eq!((got.args.len(), result), (10, Err(Error::BuiltLimit)));
    assert!(got.built <= 1 << 20);
    assert_eq!(got.flags, [Flag::BuiltLimit]);
    // An ordinary body of the largest size is far from it.
    let record = r#"{"id":12345,"name":"some name","tags":["x","y"],"note":"a\nb"},"#;
    let body = format!("{{\"records\":[{}0]}}", record.repeat(199));
    let (got, result) = read_with(body.as_bytes(), &Limits::default());
    assert_eq!((got.args.len(), result), (996, Ok(())));
    assert!(got.built < 1 << 15, "{}", got.built);
}

/// Counts and keeps nothing, so that only the parser is timed.
struct Count(usize);

impl<'b> Sink<'b> for Count {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        self.0 += black_box(name.len() + value.len());
    }
    fn file(&mut self, _: File<'b, '_>) {}
    fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}
    fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {}
    fn flag(&mut self, _: Flag) {}
}

/// Eight times the body takes about eight times the time; square growth would be 64
/// times. A smaller step does not tell the two apart on a busy host.
#[test]
fn the_time_grows_with_the_body() {
    let open = Limits {
        arguments: usize::MAX,
        no_files: usize::MAX,
        depth: usize::MAX,
        built: usize::MAX,
        ..Limits::default()
    };
    let time = |body: &[u8]| {
        let start = Instant::now();
        let mut sink = Count(0);
        let _ = black_box(parse(
            Processor::Json,
            b"",
            black_box(body),
            &open,
            &mut sink,
        ));
        start.elapsed()
    };
    fn wrap(head: &[u8], unit: &[u8], n: usize, tail: &[u8]) -> Vec<u8> {
        [head, &unit.repeat(n), tail].concat()
    }
    type Shape = fn(usize) -> Vec<u8>;
    let shapes: [(&str, Shape); 9] = [
        ("elements", |n| wrap(b"[", b"1234567,", n, b"1]")),
        ("keys", |n| {
            let keys: String = (0..n).map(|i| format!("\"key{i}\":1,")).collect();
            wrap(b"{", keys.as_bytes(), 1, b"\"z\":1}")
        }),
        ("escapes", |n| wrap(b"[\"", br"\u0041\\", n, b"\"]")),
        ("half pairs", |n| wrap(b"[\"", br"\ud800", n, b"\"]")),
        ("invalid", |n| {
            wrap(b"[\"", b"\xc3\xa9\xc0\xaf\\n", n, b"\"]")
        }),
        ("empty arrays", |n| wrap(b"[", b"[],", n, b"1]")),
        ("deep", |n| wrap(&b"[".repeat(n), b"1", 1, &b"]".repeat(n))),
        ("deep long keys", |n| {
            wrap(b"", b"{\"abcdefgh\":", n, &wrap(b"1", b"}", n, b""))
        }),
        ("never closed", |n| {
            wrap(b"[", br#""abcdefg","\n","#, n, b"")
        }),
    ];
    for (shape, body) in shapes {
        let (small, large) = (body(2048), body(16384));
        // An error near the start would leave nothing to time.
        let end = match shape {
            "never closed" => Err(Error::Json("the text ends too early")),
            _ => Ok(()),
        };
        for body in [&small, &large] {
            let result = parse(Processor::Json, b"", body, &open, &mut Count(0));
            assert_eq!(result, end, "{shape}");
        }
        let mut best = [Duration::MAX; 2];
        // The small body eight times in a row: both measurements are about as long.
        // More rounds while the ratio is over the limit; square growth stays over it.
        let mut ratio = f64::MAX;
        for round in 1..=50 {
            best[0] = best[0].min((0..8).map(|_| time(&small)).sum());
            best[1] = best[1].min(time(&large));
            ratio = 8.0 * best[1].as_secs_f64() / best[0].as_secs_f64().max(1e-9);
            if round >= 9 && ratio <= 20.0 {
                break;
            }
        }
        assert!(ratio <= 20.0, "{shape}: {ratio:.1} times the time");
    }
}
