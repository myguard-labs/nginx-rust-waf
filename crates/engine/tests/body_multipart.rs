// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The multipart parser itself: what it says about bodies that backends read in
//! different ways, where its limits are, and what it borrows from the body.

use waf_engine::body::multipart::{self, MAX_PART_HEADERS, MAX_PARTS};
use waf_engine::body::{Bytes, Error, File, Flag, Limits, Processor, Sink};

/// A name or value, and whether it is borrowed from the body.
type Text = (Vec<u8>, bool);

#[derive(Debug, PartialEq, Eq)]
struct SeenFile {
    name: Text,
    filename: Text,
    star: Option<Text>,
    content: Vec<u8>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    arguments: Vec<(Text, Text)>,
    files: Vec<SeenFile>,
    filenames: Vec<Text>,
    headers: Vec<(Text, Text)>,
    flags: Vec<Flag>,
}

/// Also checks that what is said to be borrowed is in the body.
struct Collect<'b> {
    body: &'b [u8],
    seen: Seen,
}

impl<'b> Collect<'b> {
    fn text(&self, bytes: Bytes<'b, '_>) -> Text {
        let borrowed = matches!(bytes, Bytes::Body(_));
        assert_eq!(bytes.range_in(self.body).is_some(), borrowed, "{bytes:?}");
        (bytes.to_vec(), borrowed)
    }
}

impl<'b> Sink<'b> for Collect<'b> {
    fn argument(&mut self, name: Bytes<'b, '_>, value: Bytes<'b, '_>) {
        let pair = (self.text(name), self.text(value));
        self.seen.arguments.push(pair);
    }

    fn file(&mut self, file: File<'b, '_>) {
        assert!(Bytes::Body(file.content).range_in(self.body).is_some());
        let seen = SeenFile {
            name: self.text(file.name),
            filename: self.text(file.filename),
            star: file.filename_star.map(|star| self.text(star)),
            content: file.content.to_vec(),
        };
        self.seen.files.push(seen);
    }

    fn filename(&mut self, _: Bytes<'b, '_>, filename: Bytes<'b, '_>) {
        let filename = self.text(filename);
        self.seen.filenames.push(filename);
    }

    fn part_header(&mut self, name: Bytes<'b, '_>, line: Bytes<'b, '_>) {
        let pair = (self.text(name), self.text(line));
        self.seen.headers.push(pair);
    }

    fn flag(&mut self, flag: Flag) {
        self.seen.flags.push(flag);
    }
}

const CT: &str = "multipart/form-data; boundary=XyZ";
const CD: &str = "Content-Disposition: form-data; name=\"a\"";
const END: &str = "--XyZ--\r\n";

fn part(headers: &str, value: &str) -> String {
    format!("--XyZ\r\n{headers}\r\n\r\n{value}\r\n")
}

fn open() -> Limits {
    Limits {
        arguments: usize::MAX,
        no_files: usize::MAX,
        ..Limits::default()
    }
}

fn run(content_type: &str, body: &str, limits: &Limits) -> (Seen, Result<(), Error>) {
    let mut collect = Collect {
        body: body.as_bytes(),
        seen: Seen::default(),
    };
    let result = multipart::parse(
        content_type.as_bytes(),
        body.as_bytes(),
        limits,
        &mut collect,
    );
    (collect.seen, result)
}

fn values(seen: &Seen) -> Vec<(&[u8], &[u8])> {
    let pairs = seen.arguments.iter();
    pairs.map(|(n, v)| (&n.0[..], &v.0[..])).collect()
}

/// One body whose parts are read: its flags and arguments.
fn read(case: &str, content_type: &str, body: &str, flags: &[Flag], arguments: &[(&str, &str)]) {
    let (seen, result) = run(content_type, body, &Limits::default());
    assert_eq!(result, Ok(()), "{case}");
    assert_eq!(seen.flags, flags, "{case}");
    let expected: Vec<_> = arguments
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    assert_eq!(values(&seen), expected, "{case}");
}

use Flag::{InvalidPart, InvalidQuoting, MultipartStrict};

#[test]
fn a_bare_cr_in_a_header_is_an_invalid_part() {
    let body = part(&format!("{CD}\r\nX-A: 1\rX-B: 2"), "v") + END;
    read(
        "header",
        CT,
        &body,
        &[MultipartStrict, InvalidPart],
        &[("a", "v")],
    );
}

#[test]
fn a_boundary_with_a_special_character_needs_quotes() {
    let body = (part(CD, "v") + END).replace("XyZ", "X(y)Z");
    let content_type = "multipart/form-data; boundary=X(y)Z";
    let flags = [MultipartStrict, InvalidQuoting];
    read("unquoted", content_type, &body, &flags, &[("a", "v")]);
}

#[test]
fn a_short_delimiter_line_is_data() {
    let body = part(CD, "1\r\n--Xy\r\n2") + END;
    let flags = [Flag::UnmatchedBoundaryInPart];
    read("short", CT, &body, &flags, &[("a", "1\r\n--Xy\r\n2")]);
}

#[test]
fn a_backslash_in_a_name_is_flagged() {
    let header = r#"Content-Disposition: form-data; name="a\"b\\c\d""#;
    let body = part(header, "v") + END;
    let flags = [MultipartStrict, InvalidQuoting];
    read("name", CT, &body, &flags, &[(r#"a"b\c\d"#, "v")]);
}

#[test]
fn both_file_names_are_given_when_they_differ() {
    let header = format!("{CD}; filename=\"a.txt\"; filename*=UTF-8''b.php");
    let body = part(&header, "data") + END;
    let (seen, result) = run(CT, &body, &Limits::default());
    assert_eq!(result, Ok(()));
    assert_eq!(seen.flags, [Flag::FilenameMismatch]);
    let names: Vec<&[u8]> = seen.filenames.iter().map(|n| &n.0[..]).collect();
    assert_eq!(names, [&b"a.txt"[..], b"b.php"]);
    let [file] = &seen.files[..] else {
        panic!("one file: {:?}", seen.files)
    };
    assert_eq!(file.filename.0, b"a.txt");
    assert_eq!(file.star.as_ref().map(|s| &s.0[..]), Some(&b"b.php"[..]));
    assert_eq!(file.content, b"data");
    assert_eq!(seen.arguments, []);
}

#[test]
fn equal_decoded_file_names_do_not_flag_a_mismatch() {
    let header = format!("{CD}; filename=notes.txt; filename*=UTF-8''notes%2Etxt");
    let body = part(&header, "data") + END;
    let (seen, result) = run(CT, &body, &open());
    assert_eq!(result, Ok(()));
    assert_eq!(seen.flags, []);
    assert_eq!(seen.filenames, [(b"notes.txt".to_vec(), false)]);
    let [file] = &seen.files[..] else {
        panic!("one file: {:?}", seen.files)
    };
    assert_eq!(file.filename, (b"notes.txt".to_vec(), true));
    assert_eq!(file.star, None);
    assert_eq!(file.content, b"data");
    assert_eq!(seen.arguments, []);
}

#[test]
fn a_nested_multipart_is_an_invalid_part() {
    let header = format!("{CD}\r\nContent-Type: multipart/mixed; boundary=in");
    let body = part(&header, "--in\r\n\r\nx\r\n--in--") + END;
    let flags = [MultipartStrict, InvalidPart, Flag::UnmatchedBoundaryInPart];
    let value = "--in\r\n\r\nx\r\n--in--";
    read("mixed", CT, &body, &flags, &[("a", value)]);
}

#[test]
fn line_breaks_stay_in_a_value() {
    for value in ["l1\r\nl2\nl3\rl4", "v\r\n", "\r\n\r\n", "\n", "\r"] {
        let body = part(CD, value) + END;
        read(value, CT, &body, &[], &[("a", value)]);
    }
}

#[test]
fn an_empty_boundary_is_refused() {
    let body = part(CD, "v") + END;
    let (seen, result) = run("multipart/form-data; boundary=", &body, &Limits::default());
    let why = "Invalid boundary in C-T (empty).";
    assert_eq!(result, Err(Error::Multipart(why)));
    assert_eq!(seen.flags, [MultipartStrict]);
    assert_eq!((seen.arguments, seen.headers), (vec![], vec![]));
}

#[test]
fn a_tab_and_another_parameter_in_the_content_type() {
    let body = part(CD, "v") + END;
    let content_type = "\tmultipart/form-data; boundary=XyZ; charset=utf-8";
    let selected = Processor::from_content_type(content_type.as_bytes());
    assert_eq!(selected, Some(Processor::Multipart));
    read("after", content_type, &body, &[], &[("a", "v")]);

    let before = "\tmultipart/form-data; charset=utf-8; boundary=XyZ";
    let (seen, result) = run(before, &body, &Limits::default());
    let why = "Invalid boundary in C-T (malformed).";
    assert_eq!(result, Err(Error::Multipart(why)));
    assert_eq!(seen.flags, [MultipartStrict]);
    assert_eq!(seen.arguments, []);
}

/// A body that the parser stops on: the error, the flags and no part.
fn refused(content_type: &str, body: &str, why: &str, flags: &[Flag]) {
    let (seen, result) = run(content_type, body, &open());
    let Err(Error::Multipart(got)) = result else {
        panic!("{why}: {result:?}")
    };
    assert_eq!(got, why);
    assert_eq!(seen.flags, flags, "{why}");
    assert_eq!((seen.arguments, seen.files), (vec![], vec![]), "{why}");
}

#[test]
fn missing_boundary_parameters_have_distinct_diagnostics() {
    for (header, why) in [
        ("", "Content-Type header not available."),
        (
            "multipart/form-data; boundary",
            "Invalid boundary in C-T (malformed).",
        ),
        (
            "multipart/form-data; boundary=one; boundary=two",
            "Multiple boundary parameters in C-T.",
        ),
    ] {
        refused(header, "", why, &[MultipartStrict]);
    }
}

#[test]
fn boundary_line_typos_are_reported() {
    refused(
        CT,
        "preamble\r\n-- XyZ\r\n",
        "Invalid boundary (whitespace).",
        &[MultipartStrict, Flag::DataBefore],
    );
    refused(
        "multipart/form-data; boundary=\"XyZ\"",
        "--\"XyZ\"\r\n",
        "Invalid boundary (quotes).",
        &[MultipartStrict, Flag::BoundaryQuoted],
    );
}

#[test]
fn a_part_header_line_needs_a_colon() {
    for (line, flag) in [("--XyZ--", None), ("---", Some(Flag::UnmatchedBoundary))] {
        let body = format!("--XyZ\r\n{line}\r\n");
        let mut flags = vec![MultipartStrict, InvalidPart];
        flags.extend(flag);
        refused(CT, &body, "Invalid part header (colon missing).", &flags);
    }
}

#[test]
fn a_delimiter_mentioned_in_a_header_stays_in_the_header() {
    let body = part(&format!("{CD}\r\nX-Notes: --XyZ"), "notes") + END;
    let (seen, result) = run(CT, &body, &open());
    assert_eq!(result, Ok(()));
    assert_eq!(
        seen.flags,
        [MultipartStrict, InvalidPart, Flag::UnmatchedBoundaryInPart]
    );
    assert_eq!(values(&seen), [(b"a".as_slice(), b"notes".as_slice())]);
    assert_eq!(
        seen.headers.last(),
        Some(&((b"a".to_vec(), true), (b"X-Notes: --XyZ".to_vec(), true)))
    );
}

#[test]
fn a_final_delimiter_at_eof_can_leave_a_part_unnamed() {
    let body = "--XyZ\r\nX-Notes: draft\r\nX-Page: 1\r\n--XyZ--";
    let (seen, result) = run(CT, body, &open());
    assert_eq!(result, Ok(()));
    assert_eq!(seen.flags, [MultipartStrict, InvalidPart]);
    assert_eq!((seen.arguments, seen.files), (vec![], vec![]));
    assert_eq!(
        seen.headers,
        [((vec![], false), (b"X-Notes: draft".to_vec(), true))]
    );
}

#[test]
fn incomplete_disposition_parameters_are_refused() {
    for (suffix, why) in [
        ("; filename", "parameter has no value."),
        ("; filename other", "expected '=' after parameter name."),
        ("; filename=", "parameter value is empty."),
    ] {
        let body = part(&format!("{CD}{suffix}"), "notes") + END;
        let message = format!("Invalid Content-Disposition header: {why}");
        refused(CT, &body, &message, &[MultipartStrict, InvalidPart]);
    }
    let body = part(&format!("{CD};  "), "notes") + END;
    refused(
        CT,
        &body,
        "Invalid Content-Disposition header: missing parameter after ';'.",
        &[MultipartStrict, InvalidQuoting, InvalidPart],
    );
}

#[test]
fn unusual_form_field_names_are_kept() {
    for (parameter, name, flags) in [
        (
            "name=first*",
            "first*",
            &[MultipartStrict, InvalidQuoting][..],
        ),
        (
            "name=\"=?UTF-8?Q?ca\x66=C3=A9?=\"",
            "=?UTF-8?Q?ca\x66=C3=A9?=",
            &[MultipartStrict, InvalidQuoting],
        ),
        (r#"name="=?UTF-8?X?notes?=""#, "=?UTF-8?X?notes?=", &[]),
        (r#"name="?= note =?""#, "?= note =?", &[]),
    ] {
        let body = part(
            &format!("Content-Disposition: form-data; {parameter}"),
            "notes",
        ) + END;
        read(parameter, CT, &body, flags, &[(name, "notes")]);
    }
}

#[test]
fn whitespace_around_the_field_name_equals_is_reported() {
    let body = part("Content-Disposition: form-data; name =a", "notes") + END;
    refused(
        CT,
        &body,
        "Invalid Content-Disposition header (name).",
        &[MultipartStrict, InvalidPart],
    );
}

#[test]
fn a_part_header_needs_a_name() {
    let body = part(&format!("{CD}\r\n: value"), "notes") + END;
    refused(
        CT,
        &body,
        "Invalid part header (header name missing).",
        &[MultipartStrict, InvalidPart],
    );
}

#[test]
fn extended_file_names_can_use_ascii_and_latin1() {
    for (charset, extended, expected) in [
        ("US-ASCII", "report.txt", &b"report.txt"[..]),
        ("ISO-8859-1", "notes-%E9.txt", &b"notes-\xe9.txt"[..]),
    ] {
        let header = format!("{CD}; filename=notes.txt; filename*={charset}''{extended}");
        let body = part(&header, "notes") + END;
        let (seen, result) = run(CT, &body, &open());
        assert_eq!(result, Ok(()), "{charset}");
        assert_eq!(seen.files.len(), 1, "{charset}");
        assert_eq!(seen.files[0].filename.0, b"notes.txt", "{charset}");
        assert_eq!(seen.files[0].content, b"notes", "{charset}");
        assert_eq!(
            seen.files[0].star.as_ref().map(|s| s.0.as_slice()),
            Some(expected),
            "{charset}"
        );
        assert_eq!(seen.flags, [Flag::FilenameMismatch], "{charset}");
    }
}

#[test]
fn an_extended_file_name_decodes_ordinary_utf8_text() {
    let header = format!("{CD}; filename=\"notes.txt\"; filename*=UTF-8'en'notes-%C3%A9.txt");
    let body = part(&header, "notes") + END;
    let (seen, result) = run(CT, &body, &open());
    assert_eq!(result, Ok(()));
    assert_eq!(seen.files.len(), 1);
    assert_eq!(seen.files[0].filename.0, b"notes.txt");
    assert_eq!(
        seen.files[0].star.as_ref().map(|s| s.0.as_slice()),
        Some("notes-é.txt".as_bytes())
    );
    assert_eq!(seen.flags, [Flag::FilenameMismatch]);
    assert_eq!(seen.files[0].content, b"notes");
}

#[test]
fn extended_file_name_syntax_errors_have_distinct_diagnostics() {
    for (extended, why) in [
        ("UTF-8'en", "invalid language or closing quote not found."),
        ("UTF-8''notes'", "invalid character."),
    ] {
        let body = part(&format!("{CD}; filename*={extended}"), "notes") + END;
        let message = format!("Invalid Content-Disposition header: filename*: {why}");
        refused(
            CT,
            &body,
            &message,
            &[MultipartStrict, InvalidQuoting, InvalidPart],
        );
    }
}

#[test]
fn unsupported_file_names_are_reported_with_the_file() {
    for (parameter, filename, star) in [
        ("filename=\"notes\t.txt\"", &b"notes\t.txt"[..], None),
        (
            "filename=notes.txt; filename*=unknown''notes.txt",
            &b"notes.txt"[..],
            None,
        ),
        (
            "filename=notes.txt; filename*=US-ASCII''notes-%E9.txt",
            &b"notes.txt"[..],
            Some(&b"notes-\xe9.txt"[..]),
        ),
    ] {
        let body = part(&format!("{CD}; {parameter}"), "draft") + END;
        let (seen, result) = run(CT, &body, &open());
        assert_eq!(result, Ok(()), "{parameter}");
        let mut flags = vec![MultipartStrict, InvalidPart];
        flags.extend(star.map(|_| Flag::FilenameMismatch));
        assert_eq!(seen.flags, flags, "{parameter}");
        let [file] = &seen.files[..] else {
            panic!("expected one file for {parameter}: {:?}", seen.files);
        };
        assert_eq!(file.filename.0, filename, "{parameter}");
        assert_eq!(
            file.star.as_ref().map(|name| name.0.as_slice()),
            star,
            "{parameter}"
        );
        assert_eq!(file.content, b"draft", "{parameter}");
    }
}

#[test]
fn incomplete_quoted_file_names_report_the_cause() {
    for (suffix, why) in [
        ("; filename=\"", "end of header after opening quote."),
        ("; filename=\"notes\\", "backslash at end of quoted value."),
    ] {
        let body = part(&format!("{CD}{suffix}"), "notes") + END;
        let message = format!("Invalid Content-Disposition header: {why}");
        refused(
            CT,
            &body,
            &message,
            &[MultipartStrict, InvalidQuoting, InvalidPart],
        );
    }
}

#[test]
fn whitespace_in_a_file_name_parameter_is_reported() {
    let body = part(&format!("{CD}; filename =\"notes.txt\""), "notes") + END;
    let (seen, result) = run(CT, &body, &open());
    assert_eq!(
        result,
        Err(Error::Multipart(
            "Invalid Content-Disposition header (filename)."
        ))
    );
    assert_eq!(seen.flags, [MultipartStrict, InvalidPart]);
    assert!(seen.files.is_empty());
}

#[test]
fn the_parts_of_a_body_are_limited() {
    let body = part(CD, "v").repeat(MAX_PARTS) + END;
    let (seen, result) = run(CT, &body, &open());
    assert_eq!((result, &seen.flags[..]), (Ok(()), &[][..]));
    assert_eq!(seen.arguments.len(), MAX_PARTS);

    let body = part(CD, "v").repeat(MAX_PARTS + 1) + END;
    let flags = [MultipartStrict, InvalidPart];
    refused(CT, &body, "Too many parts.", &flags);
}

/// The headers of one part, `len` bytes with their line breaks and the empty line.
fn headers_of(len: usize) -> String {
    let mut headers = format!("{CD}\r\n");
    let mut number = 0;
    // Each line is under the line limit; the last one takes what is left.
    while len - headers.len() - 2 > 2000 {
        headers.push_str(&format!("X-{number:04}: {}\r\n", "h".repeat(990)));
        number += 1;
    }
    let left = len - headers.len() - 2;
    headers.push_str(&format!("Y: {}\r\n", "h".repeat(left - 5)));
    headers
}

#[test]
fn the_headers_of_a_part_are_limited() {
    for (len, fits) in [(MAX_PART_HEADERS, true), (MAX_PART_HEADERS + 1, false)] {
        let headers = headers_of(len);
        assert_eq!(headers.len() + 2, len);
        // The limit is for each part.
        let one = format!("--XyZ\r\n{headers}\r\nv\r\n");
        let body = one.repeat(2) + END;
        if fits {
            let (seen, result) = run(CT, &body, &open());
            assert_eq!((result, &seen.flags[..]), (Ok(()), &[][..]));
            assert_eq!(seen.arguments.len(), 2);
        } else {
            let flags = [MultipartStrict, InvalidPart];
            refused(CT, &body, "Part headers over 65536 bytes long", &flags);
        }
    }
}

#[test]
fn a_content_type_of_1024_bytes_is_read_and_one_more_is_not() {
    let body = part(CD, "v") + END;
    let content_type = |len: usize| {
        let start = format!("{CT}; a=");
        format!("{start}{}", "b".repeat(len - start.len()))
    };
    let at = content_type(1024);
    assert_eq!(at.len(), 1024);
    read("1024", &at, &body, &[], &[("a", "v")]);
    let why = "Invalid boundary in C-T (length).";
    refused(&content_type(1025), &body, why, &[MultipartStrict]);
}

#[test]
fn a_header_line_of_4095_bytes_is_read_and_one_more_is_not() {
    // With the CR LF.
    let body = |len: usize| part(&format!("{CD}\r\nX: {}", "h".repeat(len - 5)), "v") + END;
    read("4095", CT, &body(4095), &[], &[("a", "v")]);
    let flags = [MultipartStrict, InvalidPart];
    refused(
        CT,
        &body(4096),
        "Part header line over 4096 bytes long",
        &flags,
    );
}

#[test]
fn a_nul_line_does_not_count_for_the_line_ends() {
    let why = "Nul byte in part headers.";
    // The line with the NUL ends without CR.
    let body = "--XyZ\r\nX-A: \0\n\r\nv\r\n".to_owned() + END;
    refused(CT, &body, why, &[MultipartStrict, InvalidPart]);
    // The line with the NUL is the only one with a CR.
    let body = "--XyZ\nX-A: \0\r\n\nv\n".to_owned() + END;
    let flags = [MultipartStrict, Flag::LfLine, InvalidPart];
    refused(CT, &body, why, &flags);
}

#[test]
fn a_folded_line_without_a_header_is_flagged() {
    let why = "Invalid part header (folding error).";
    // Only the first blank is looked at then.
    for (start, invalid) in [
        (" \x0c", false),
        ("\t", false),
        ("\x0b", true),
        ("\x0c ", true),
    ] {
        let body = part(&format!("{start}x\r\n{CD}"), "v") + END;
        let mut flags = vec![MultipartStrict, Flag::HeaderFolding];
        flags.extend(invalid.then_some(Flag::InvalidHeaderFolding));
        flags.push(InvalidPart);
        refused(CT, &body, why, &flags);
    }
}

#[test]
fn text_is_borrowed_from_the_body_where_it_is_not_built() {
    let body = [
        part(CD, "plain"),
        part(
            "Content-Disposition: form-data; name=\"f\"; filename=\"x.png\"\r\nContent-Type: image/png",
            "PNG",
        ),
        part(
            r#"Content-Disposition: form-data; name="q\"q"; filename="a\"b"; filename*=UTF-8''c%20d"#,
            "",
        ),
        part("Content-Disposition: form-data;\r\n name=\"folded\"", "w"),
    ]
    .concat()
        + END;
    let (seen, result) = run(CT, &body, &Limits::default());
    assert_eq!(result, Ok(()));

    let borrowed = |text: &str| (text.as_bytes().to_vec(), true);
    let built = |text: &str| (text.as_bytes().to_vec(), false);
    assert_eq!(
        seen.arguments,
        [
            (borrowed("a"), borrowed("plain")),
            (built("folded"), borrowed("w"))
        ]
    );
    assert_eq!(
        seen.files,
        [
            SeenFile {
                name: borrowed("f"),
                filename: borrowed("x.png"),
                star: None,
                content: b"PNG".to_vec(),
            },
            SeenFile {
                name: built("q\"q"),
                filename: built("a\"b"),
                star: Some(built("c d")),
                content: Vec::new(),
            },
        ]
    );
    let lines: Vec<bool> = seen.headers.iter().map(|(_, line)| line.1).collect();
    // Only the folded line is built.
    assert_eq!(lines, [true, true, true, true, false]);
}

#[test]
fn the_copies_of_part_names_are_limited_without_a_body_limit() {
    // Each header line is reported with the name: 1024 lines make 1 MiB.
    let name = "n".repeat(1024);
    for (lines, result) in [(1024, Ok(())), (1025, Err(Error::NoFilesLimit))] {
        let mut headers = format!("Content-Disposition: form-data; name=\"{name}\"");
        for number in 1..lines {
            headers.push_str(&format!("\r\nX-{number}: v"));
        }
        let body = part(&headers, "v") + END;
        let (seen, got) = run(CT, &body, &open());
        let over = result.is_err();
        assert_eq!(got, result, "{lines}");
        assert_eq!(seen.headers.len(), 1024, "{lines}");
        let flags = if over { &[Flag::InboundData][..] } else { &[] };
        assert_eq!(seen.flags, flags, "{lines}");
        assert_eq!(seen.arguments.len(), 1, "{lines}");
    }
}

#[test]
fn a_blank_before_other_text_in_the_parameter_name_is_flagged() {
    let body = part(CD, "v") + END;
    let why = "Invalid boundary in C-T (parameter name).";
    let content_type = "multipart/form-data; boundary x=XyZ";
    let flags = [MultipartStrict, Flag::BoundaryWhitespace];
    refused(content_type, &body, why, &flags);
    // No blank before the other text.
    let content_type = "multipart/form-data; boundaryx =XyZ";
    refused(content_type, &body, why, &[MultipartStrict]);
}

#[test]
fn a_missing_last_boundary_reports_the_file_name_but_no_header_of_its_part() {
    // The part with the error is not complete: its file name was read, its header
    // lines are reported only when the part ends.
    let header = format!("{CD}; filename=\"f\"\r\nK: 1");
    let body = part(&header, "data");
    let (seen, result) = run(CT, &body, &open());
    assert_eq!(result, Err(Error::Multipart("Final boundary missing.")));
    let names: Vec<&[u8]> = seen.filenames.iter().map(|n| &n.0[..]).collect();
    assert_eq!(names, [&b"f"[..]]);
    assert_eq!((seen.headers, seen.files), (vec![], vec![]));
    assert_eq!(seen.arguments, []);
}
