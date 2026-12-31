// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The body parsers against the results of libmodsecurity 3.0.19, and the tests
//! of the reader and the comparison. A test that needs a parser is ignored until
//! the parser is there.

mod body_support;

use std::io::Write;

use body_support::adapters::{self, Adapter, NotImplemented, PENDING, TYPES};
use body_support::compare::{self, Known, compare, judge, known_list, pairs, parse_pieces};
use body_support::vectors::{self, Vector, field, load};
use body_support::{Input, Limits, Outcome, XmlIntoArgs};

fn run(kind: &str, adapter: Adapter) {
    let result = compare::run(kind, &load(kind), &known_list(), |v| {
        parse_pieces(adapter, v, &[&v.body])
    });
    if let Err(failures) = result {
        panic!("{failures}");
    }
}

#[test]
fn form_vectors() {
    run("form", adapters::form);
}

#[test]
fn json_vectors() {
    run("json", adapters::json);
}

#[test]
fn multipart_vectors() {
    run("multipart", adapters::multipart);
}

#[test]
fn xml_vectors() {
    run("xml", adapters::xml);
}

/// An adapter that got a parser must leave `PENDING`, so its tests are not left
/// ignored without notice. How many cases wait is said in every run.
#[test]
fn pending_adapters_are_the_listed_ones() {
    let waiting: Vec<String> = TYPES
        .iter()
        .filter(|(kind, ..)| PENDING.contains(kind))
        .map(|(kind, count, _)| format!("{kind} {count}"))
        .collect();
    let cases: usize = TYPES
        .iter()
        .filter(|(kind, ..)| PENDING.contains(kind))
        .map(|&(_, count, _)| count)
        .sum();
    // Written past the capture of the test runner, so that a passing run shows it.
    writeln!(
        std::io::stderr(),
        "body vectors: {cases} cases wait for a parser and are not run ({})",
        waiting.join(", ")
    )
    .expect("stderr");
    for (kind, _, adapter) in TYPES {
        let input = Input {
            content_type: None,
            chunks: &[],
            limits: Limits::default(),
        };
        assert_eq!(
            adapter(&input).is_err(),
            PENDING.contains(&kind),
            "{kind}: bring PENDING and the ignore lines up to date"
        );
    }
}

#[test]
fn every_vector_is_read() {
    for (kind, count, _) in TYPES {
        assert_eq!(load(kind).len(), count, "{kind}.tv");
    }
}

#[test]
fn every_known_difference_names_a_case() {
    let known = known_list();
    assert_eq!(known.len(), 50);
    for entry in known {
        let kind = entry.file.strip_suffix(".tv").expect("a .tv file");
        assert!(
            load(kind).iter().any(|v| v.name == entry.case),
            "{}: no case {:?}",
            entry.file,
            entry.case
        );
        assert!(!entry.reason.is_empty());
    }
}

#[test]
fn fields() {
    assert_eq!(field("-"), Ok(Vec::new()));
    assert_eq!(field("00ff"), Ok(vec![0, 255]));
    assert_eq!(field("6162*3,63"), Ok(b"abababc".to_vec()));
    assert_eq!(field("61*0,62"), Ok(b"b".to_vec()));
    assert_eq!(field("61*16777216").map(|f| f.len()), Ok(1 << 24));
    for bad in [
        "",
        "6",
        "6g",
        "6A",
        "61,",
        ",61",
        "*3",
        "61*",
        "61*x",
        "61*+1",
        "61*-1",
        "61*3*3",
        "-,61",
        "61*16777217",
        "61,61*16777216",
        "6162*18446744073709551615",
        "61*99999999999999999999",
    ] {
        assert!(field(bad).is_err(), "{bad:?} was read");
    }
}

#[test]
fn a_line() {
    let text = "# head\n# one\n- - 61 st:403 g:62:- flag:LF_LINE:31 err:31 asize:3132 x:- xa:63\n";
    let cases = vectors::parse(text).expect("a good file");
    let [case] = &cases[..] else {
        panic!("one case")
    };
    assert_eq!(case.name, "one");
    assert_eq!(case.content_type, None);
    assert_eq!(case.body, b"a");
    let expected = Outcome {
        status: Some(403),
        args: pairs(&[("b", "")]),
        flags: vec![("LF_LINE".into(), b"1".to_vec())],
        error: true,
        args_combined_size: Some(12),
        xml_text: vec![Vec::new()],
        xml_attrs: vec![b"c".to_vec()],
        ..Outcome::default()
    };
    assert_eq!(case.expected, expected);
}

#[test]
fn malformed_lines_are_errors() {
    for line in [
        "- - - err:30",                // no name
        "# n\n",                       // only a name: fine, but see below
        "# n\n- -",                    // two fields
        "# n\n- - 6 err:30",           // odd body
        "# n\n- - -",                  // no err
        "# n\n- - - err:32",           // not 0 or 1
        "# n\n- - - err:30 err:30",    // twice
        "# n\n- - - err:30 g:61",      // no value
        "# n\n- - - err:30 g:61:62:6", // a field more
        "# n\n- - - err:30 what:61",   // unknown tag
        "# n\n- - - err:30 st:x",      // not a number
        "# n\n- - - err:30  proc:61",  // two spaces
        "# n\n53656320 - - err:30",    // half a directive
        "# n\n- - - err:30\n# n\n- - - err:30",
    ] {
        let parsed = vectors::parse(line);
        if line == "# n\n" {
            assert!(parsed.is_ok_and(|c| c.is_empty()));
        } else {
            assert!(parsed.is_err(), "{line:?} was read");
        }
    }
}

#[test]
fn directives() {
    let limits = vectors::limits(
        b"SecRequestBodyLimit 1\nSecRequestBodyNoFilesLimit 2\nSecRequestBodyJsonDepthLimit 3\n\
          SecArgumentsLimit 4\nSecUploadFileLimit 5\nSecRequestBodyLimitAction ProcessPartial\n\
          SecParseXmlIntoArgs OnlyArgs\n",
    );
    let expected = Limits {
        body: 1,
        no_files: 2,
        json_depth: 3,
        arguments: 4,
        upload_files: 5,
        process_partial: true,
        xml_into_args: XmlIntoArgs::OnlyArgs,
    };
    assert_eq!(limits, Ok(expected));
    assert!(vectors::limits(b"SecRuleEngine On\n").is_err());
    assert!(vectors::limits(b"SecArgumentsLimit many\n").is_err());
}

#[test]
fn malformed_known_differences_are_errors() {
    for line in [
        "a.tv | c | error | -",
        "a.tv | c | - | - | why",
        "a.tv | c | errors | - | why",
        "a.tv | c | error | - | ",
        "a.tv | c | error | - | why\na.tv | c | error | - | why",
    ] {
        assert!(compare::known(line).is_err(), "{line:?} was read");
    }
}

#[test]
fn comparison_ignores_what_it_should() {
    let expected = Outcome {
        args: pairs(&[("a", "1"), ("b", "2")]),
        error_msg: b"XML parsing error: one text".to_vec(),
        ..Outcome::default()
    };
    let got = Outcome {
        args: pairs(&[("b", "2"), ("a", "1")]),
        error_msg: b"XML parsing error: another".to_vec(),
        ..Outcome::default()
    };
    assert!(compare(&expected, &got).is_empty());
}

#[test]
fn comparison_keeps_duplicates_and_document_order() {
    let expected = Outcome {
        args: pairs(&[("a", "1"), ("a", "1")]),
        xml_text: vec![b"x".to_vec(), b"y".to_vec()],
        ..Outcome::default()
    };
    let got = Outcome {
        args: pairs(&[("a", "1")]),
        xml_text: vec![b"y".to_vec(), b"x".to_vec()],
        ..Outcome::default()
    };
    let differences = compare(&expected, &got);
    let fields: Vec<&str> = differences.iter().map(|d| d.field).collect();
    assert_eq!(fields, ["args", "xml_text"]);
    assert_eq!(
        differences[0].text,
        "only expected: 1 [\"a\"=\"1\"]; only got: 0 []"
    );
}

/// The fake parser: it gives what the reference gave for the case of this name.
fn replay(reference: &[Vector]) -> impl Fn(&Vector) -> Result<Outcome, NotImplemented> {
    |vector| {
        let found = reference.iter().find(|v| v.name == vector.name);
        Ok(found.expect("the same case").expected.clone())
    }
}

/// One changed byte of a result in a copy of a vector file is seen.
#[test]
fn a_changed_vector_is_noticed() {
    let text = vectors::read("json.tv");
    let real = vectors::parse(&text).expect("json.tv");
    assert_eq!(compare::run("json", &real, &[], replay(&real)), Ok(()));
    // The value of the first argument of the first case: "1" becomes "3".
    let changed = text.replacen(":31 ", ":33 ", 1);
    assert_ne!(changed, text);
    let copy = vectors::parse(&changed).expect("still well formed");
    let failures = compare::run("json", &copy, &[], replay(&real)).expect_err("a difference");
    assert_eq!(failures.lines().count(), 1, "{failures}");
    assert!(
        failures.contains("\"ordinary\": args: only expected: 1"),
        "{failures}"
    );
}

/// What the engine should give where it must differ: the reference result, plus
/// the change the entry asks for.
fn differing(reference: &Outcome, entry: &Known) -> Outcome {
    let mut out = reference.clone();
    for field in &entry.must {
        match field.as_str() {
            "flags" => out.flags.push(("ARGUMENTS_LIMIT".into(), b"1".to_vec())),
            "error" => out.error = !out.error,
            "error_msg" => out.error_msg.insert(0, b'?'),
            "args" => out.args.push((b"?".to_vec(), b"?".to_vec())),
            "args_combined_size" => {
                out.args_combined_size = Some(out.args_combined_size.map_or(0, |n| n + 1));
            }
            "xml_text" => out.xml_text.push(b"?".to_vec()),
            "xml_attrs" => out.xml_attrs.push(b"?".to_vec()),
            other => panic!("no fake for {other}"),
        }
    }
    out
}

/// A listed case that does not differ fails, one that differs as listed passes,
/// and a difference in another field still fails.
#[test]
fn known_differences_cannot_go_stale() {
    let known = known_list();
    for entry in &known {
        let kind = entry.file.strip_suffix(".tv").expect("a .tv file");
        let cases = load(kind);
        let case = cases.iter().find(|v| v.name == entry.case).expect("a case");
        let stale = judge(&case.expected, &case.expected, Some(entry));
        assert_eq!(stale.len(), entry.must.len(), "{stale:?}");
        let listed = |line: &String| line.ends_with("but does not differ");
        assert!(stale.iter().all(listed), "{stale:?}");
        let mut got = differing(&case.expected, entry);
        assert_eq!(
            judge(&case.expected, &got, Some(entry)),
            Vec::<String>::new()
        );
        assert_eq!(judge(&case.expected, &got, None).len(), entry.must.len());
        got.url_error = !got.url_error;
        assert_eq!(judge(&case.expected, &got, Some(entry)).len(), 1);
    }
}

#[test]
fn a_file_with_a_stale_or_unknown_entry_fails() {
    let cases = load("form");
    let known = known_list();
    let failures = compare::run("form", &cases, &known, replay(&cases)).expect_err("stale");
    assert_eq!(failures.lines().count(), 2, "{failures}");
    assert!(
        failures.contains("\"argument limit over\": flags: listed"),
        "{failures}"
    );
    let wrong = compare::known("form.tv | no such case | error | - | why").expect("an entry");
    let failures = compare::run("form", &cases, &wrong, replay(&cases)).expect_err("unknown");
    assert!(failures.contains("names no case"), "{failures}");
}
