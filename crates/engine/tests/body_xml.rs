// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The XML body parser: what the vectors of libmodsecurity 3.0.19 do not show.

mod body_support;

use waf_engine::body::xml::MAX_DEPTH;
use waf_engine::body::{self, Bytes, Error, File, Flag, Limits, Processor, Sink};

/// A value, and whether it is borrowed from the body.
type Text = (Vec<u8>, bool);

#[derive(Debug, Default, PartialEq, Eq)]
struct Seen {
    text: Option<Text>,
    attributes: Vec<Text>,
    flags: Vec<Flag>,
    error: Option<Error>,
}

struct Collect<'b> {
    body: &'b [u8],
    seen: Seen,
}

impl<'b> Collect<'b> {
    /// Also checks that what is said to be borrowed is in the body.
    fn owned(&self, bytes: Bytes<'b, '_>) -> Text {
        let borrowed = matches!(bytes, Bytes::Body(_));
        assert_eq!(bytes.range_in(self.body).is_some(), borrowed, "{bytes:?}");
        (bytes.to_vec(), borrowed)
    }
}

impl<'b> Sink<'b> for Collect<'b> {
    fn argument(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
        panic!("an argument");
    }
    fn file(&mut self, _: File<'b, '_>) {
        panic!("a file");
    }
    fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
        panic!("a file name");
    }
    fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
        panic!("a part header");
    }
    fn xml_text(&mut self, text: Bytes<'b, '_>) {
        let text = self.owned(text);
        assert_eq!(self.seen.text.replace(text), None, "text given twice");
    }
    fn xml_attribute(&mut self, value: Bytes<'b, '_>) {
        assert_eq!(self.seen.text, None, "an attribute after the text");
        let value = self.owned(value);
        self.seen.attributes.push(value);
    }
    fn flag(&mut self, flag: Flag) {
        assert!(!self.seen.flags.contains(&flag), "{flag:?} twice");
        self.seen.flags.push(flag);
    }
}

fn read_with(body: &[u8], limits: Limits) -> Seen {
    let mut collect = Collect {
        body,
        seen: Seen::default(),
    };
    let result = body::parse(Processor::Xml, b"text/xml", body, &limits, &mut collect);
    collect.seen.error = result.err();
    collect.seen
}

fn read(body: impl AsRef<[u8]>) -> Seen {
    read_with(body.as_ref(), Limits::default())
}

fn borrowed(text: &str) -> Text {
    (text.into(), true)
}

fn built(text: &str) -> Text {
    (text.into(), false)
}

/// The text of a document that is read without an error or a flag.
fn good(body: impl AsRef<[u8]>) -> String {
    let body = body.as_ref();
    let seen = read(body);
    let shown = body.escape_ascii().to_string();
    assert_eq!((seen.error, seen.flags), (None, vec![]), "{shown}");
    String::from_utf8(seen.text.expect("a root").0).expect("UTF-8")
}

/// A document that is malformed: the error, and no flag.
fn malformed(body: impl AsRef<[u8]>) -> Seen {
    let body = body.as_ref();
    let seen = read(body);
    let shown = body.escape_ascii().to_string();
    let error = Error::Xml("Failed to parse document.");
    assert_eq!(seen.error, Some(error), "{shown}");
    assert_eq!(seen.flags, [], "{shown}");
    seen
}

/// A document with an encoding that is not accepted.
fn encoding_refused(body: impl AsRef<[u8]>, name: &str) {
    let seen = read(body);
    let error = Error::Xml("Unsupported character encoding.");
    assert_eq!(seen.error, Some(error), "{name}");
    assert_eq!(seen.flags, [Flag::XmlEncoding], "{name}");
    assert_eq!((seen.text, seen.attributes), (None, vec![]), "{name}");
}

fn declared(encoding: &str, rest: &[u8]) -> Vec<u8> {
    let mut body = format!("<?xml version=\"1.0\" encoding=\"{encoding}\"?>").into_bytes();
    body.extend_from_slice(rest);
    body
}

#[test]
fn declarations_and_names_follow_xml_syntax() {
    for body in [
        "<?xml version='1.0' standalone='maybe'?><a/>",
        "<?xml version='1.0' standalone=yes?><a/>",
        "<!DOCTYPE a PUBLIC 'invalid[identifier' 'notes.dtd'><a/>",
        "<a>&#xZZ;</a>",
    ] {
        malformed(body);
    }
    for name in ["λ", "日", "字", "한", "\u{10000}"] {
        assert_eq!(good(format!("<{name}>notes</{name}>")), "notes", "{name}");
    }
    assert_eq!(good("<a\u{301}>notes</a\u{301}>"), "notes");
}

#[test]
fn decoded_text_reports_an_invalid_character_after_ordinary_text() {
    let seen = malformed(declared("latin1", b"<a>note \xe9\x01</a>"));
    assert_eq!(seen.text, Some(built("note é")));
    assert_eq!(
        good(declared("CP1258", b"<a>ordinary text</a>")),
        "ordinary text"
    );
}

#[test]
fn an_incomplete_character_before_a_patched_character_keeps_the_prefix() {
    let seen = malformed(declared("EUC-JP", b"<a>notes\xa4 \xa1\xc1</a>"));
    assert_eq!(seen.text, Some(built("notes")));
}

#[test]
fn non_ascii_text_without_combining_marks_stays_as_decoded() {
    let seen = read(declared("CP1258", b"<a>ca\x66\xe9</a>"));
    assert_eq!(seen.error, None);
    assert_eq!(seen.flags, []);
    assert_eq!(seen.text, Some(built("café")));
}

#[test]
fn processing_instruction_data_needs_a_space() {
    assert_eq!(good("<?notes draft?><a>notes</a>"), "notes");
    assert_eq!(malformed("<?notes!draft?><a>notes</a>").text, None);
}

#[test]
fn an_entity_reference_name_cannot_have_a_space() {
    let seen = read("<!DOCTYPE a SYSTEM 'notes.dtd'><a>notes &first second;</a>");
    assert_eq!(seen.error, Some(Error::Xml("Failed to parse document.")));
    assert_eq!(seen.flags, [Flag::XmlExternalDtd]);
    assert_eq!(seen.text, Some(borrowed("notes ")));
}

#[test]
fn a_sink_can_ignore_xml_values_and_still_receive_limit_flags() {
    #[derive(Default)]
    struct Flags(Vec<Flag>);

    impl<'b> Sink<'b> for Flags {
        fn argument(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
            panic!("an argument");
        }
        fn file(&mut self, _: File<'b, '_>) {
            panic!("a file");
        }
        fn filename(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
            panic!("a file name");
        }
        fn part_header(&mut self, _: Bytes<'b, '_>, _: Bytes<'b, '_>) {
            panic!("a part header");
        }
        fn flag(&mut self, flag: Flag) {
            self.0.push(flag);
        }
    }

    let mut flags = Flags::default();
    let body = b"<a label='notes'>draft<b page='1'/></a>";
    let limits = Limits {
        xml_attributes: 1,
        ..Limits::default()
    };
    let result = body::parse(Processor::Xml, b"text/xml", body, &limits, &mut flags);
    assert_eq!(result, Err(Error::Xml("Too many attributes.")));
    assert_eq!(flags.0, [Flag::XmlAttributesLimit]);
}

#[test]
fn values_are_borrowed_where_they_are_not_built() {
    let seen = read(r#"<a x="v"><b>hello</b></a>"#);
    assert_eq!(seen.text, Some(borrowed("hello")));
    assert_eq!(seen.attributes, [borrowed("v")]);
    assert_eq!(read("<a><![CDATA[<x>]]></a>").text, Some(borrowed("<x>")));
    assert_eq!(read("<a/>").text, Some(built("")));
    for (body, text) in [
        ("<a>a<b/>c</a>", "ac"),
        ("<a>x&amp;</a>", "x&"),
        ("<a>1\r\n2\r3</a>", "1\n2\n3"),
    ] {
        assert_eq!(read(body).text, Some(built(text)), "{body}");
    }
    let seen = read("<a p='x&lt;y' q=\"1\n2\r\n3\t4\r5\" r='&#65;&#x42;'/>");
    assert_eq!(
        seen.attributes,
        [built("x<y"), built("1 2 3 4 5"), built("AB")]
    );
    // A decoded document is not a part of the body, unless it is all ASCII.
    let seen = read(declared("latin1", b"<a b='c'>d</a>"));
    assert_eq!(seen.text, Some(borrowed("d")));
    assert_eq!(seen.attributes, [borrowed("c")]);
    let seen = read(declared("latin1", b"<a b='c'>\xe9</a>"));
    assert_eq!(seen.text, Some(built("\u{e9}")));
    assert_eq!(seen.attributes, [built("c")]);
}

fn nested(n: usize) -> String {
    "<a>".repeat(n) + "t" + &"</a>".repeat(n)
}

#[test]
fn the_depth_limit_is_at_its_edge() {
    let too_deep = |seen: Seen| {
        assert_eq!(seen.flags, [Flag::DepthLimit]);
        assert_eq!(
            seen.error,
            Some(Error::Xml("Elements are nested too deep."))
        );
    };
    let limits = Limits {
        depth: 3,
        ..Limits::default()
    };
    assert_eq!(read_with(nested(3).as_bytes(), limits).error, None);
    too_deep(read_with(nested(4).as_bytes(), limits));
    // An empty element is as deep as one with an end tag.
    assert_eq!(read_with(b"<a><a><a/></a></a>", limits).error, None);
    too_deep(read_with(b"<a><a><a><a/></a></a></a>", limits));
    let open = Limits {
        depth: usize::MAX,
        ..Limits::default()
    };
    assert_eq!(read_with(nested(MAX_DEPTH).as_bytes(), open).error, None);
    too_deep(read_with(nested(MAX_DEPTH + 1).as_bytes(), open));
    assert_eq!(MAX_DEPTH, 256);
}

#[test]
fn the_attribute_limit_is_at_its_edge() {
    let limits = Limits {
        xml_attributes: 3,
        ..Limits::default()
    };
    // Namespace declarations do not count.
    let body = br#"<a p="1" q="2"><b r="3" xmlns="u" xmlns:n="u"/></a>"#;
    let seen = read_with(body, limits);
    assert_eq!((seen.error, seen.attributes.len()), (None, 3));
    let body = br#"<a p="1" q="2">t<b r="3"/><b s="4"/>u</a>"#;
    let seen = read_with(body, limits);
    assert_eq!(seen.flags, [Flag::XmlAttributesLimit]);
    assert_eq!(seen.error, Some(Error::Xml("Too many attributes.")));
    let given = [borrowed("1"), borrowed("2"), borrowed("3")];
    assert_eq!(seen.attributes, given);
    assert_eq!(seen.text, Some(borrowed("t")));
}

#[test]
fn the_rest_of_a_tag_over_the_attribute_limit_is_not_read() {
    let limits = Limits {
        xml_attributes: 3,
        ..Limits::default()
    };
    // What follows the first attribute over the limit is not looked at.
    let seen = read_with(br#"<a p="1" q="2" r="3" s="4" junk/>"#, limits);
    assert_eq!(seen.flags, [Flag::XmlAttributesLimit]);
    assert_eq!(seen.error, Some(Error::Xml("Too many attributes.")));
    let given = [borrowed("1"), borrowed("2"), borrowed("3")];
    assert_eq!(seen.attributes, given);
}

fn built_limit(body: &[u8], built: usize) -> Seen {
    let limits = Limits {
        built,
        ..Limits::default()
    };
    let seen = read_with(body, limits);
    if seen.error.is_some() {
        assert_eq!(seen.error, Some(Error::BuiltLimit));
        assert_eq!(seen.flags, [Flag::BuiltLimit]);
    } else {
        assert_eq!(seen.flags, []);
    }
    seen
}

#[test]
fn the_built_limit_is_at_its_edge() {
    // What is borrowed costs nothing.
    let seen = built_limit(b"<a b='v'>hello</a>", 0);
    assert_eq!((seen.error, seen.text), (None, Some(borrowed("hello"))));

    let attribute = b"<a b='x&amp;y'/>";
    assert_eq!(built_limit(attribute, 3).attributes, [built("x&y")]);
    let seen = built_limit(attribute, 2);
    assert!(seen.error.is_some());
    assert_eq!(seen.attributes, []);

    // Two runs: the first is charged when it is copied.
    let runs = b"<a>ab<b/>cd</a>";
    let seen = built_limit(runs, 4);
    assert_eq!((seen.error, seen.text), (None, Some(built("abcd"))));
    let seen = built_limit(runs, 3);
    assert!(seen.error.is_some());
    assert_eq!(seen.text, Some(built("abc")));
    // Without room for one more byte the first run stays borrowed.
    for limit in [0, 2] {
        let seen = built_limit(runs, limit);
        assert!(seen.error.is_some(), "{limit}");
        assert_eq!(seen.text, Some(borrowed("ab")), "{limit}");
    }

    // A first run that is decoded is charged once, when it comes.
    let decoded = declared("latin1", b"<a>\xe9</a>");
    assert_eq!(built_limit(&decoded, 2).text, Some(built("\u{e9}")));
    let decoded = declared("latin1", b"<a>\xe9ab</a>");
    let seen = built_limit(&decoded, 3);
    assert!(seen.error.is_some());
    assert_eq!(seen.text, Some(built("\u{e9}a")));
    // The values are bytes: the cut can be inside a character.
    let seen = built_limit(&decoded, 1);
    assert!(seen.error.is_some());
    assert_eq!(seen.text, Some((vec![0xc3], false)));
    let joined = declared("latin1", b"<a>\xe9<b/>z</a>");
    assert_eq!(built_limit(&joined, 3).text, Some(built("\u{e9}z")));
    assert!(built_limit(&joined, 2).error.is_some());

    // One budget for the attributes and the text.
    let both = b"<a b='&amp;&amp;'>x&amp;</a>";
    assert_eq!(built_limit(both, 4).error, None);
    assert!(built_limit(both, 3).error.is_some());
}

#[test]
fn an_internal_dtd_is_refused_also_when_it_is_cut_off() {
    for body in [
        "<!DOCTYPE a [",
        "<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>",
        "<!DOCTYPE a [<!ENTITY x \"]>",
        "<!DOCTYPE a[]><a b='c'>t</a>",
        "<!DOCTYPE a SYSTEM \"x\" [",
        "<!DOCTYPE a PUBLIC \"p\" \"x\" []><a/>",
    ] {
        let seen = read(body);
        assert_eq!(seen.flags, [Flag::XmlInternalDtd], "{body}");
        let error = Error::Xml("DTD internal subset is not allowed.");
        assert_eq!(seen.error, Some(error), "{body}");
        assert_eq!((seen.text, seen.attributes), (None, vec![]), "{body}");
    }
    // A bracket in a quoted text is not a subset.
    let seen = read("<!DOCTYPE a SYSTEM \"[x]\"><a/>");
    assert_eq!((seen.error, seen.flags), (None, vec![Flag::XmlExternalDtd]));
}

#[test]
fn an_entity_of_an_external_dtd_is_left_out_and_flagged() {
    let body = |standalone: &str| {
        format!(
            "<?xml version=\"1.0\" standalone=\"{standalone}\"?>\
             <!DOCTYPE a SYSTEM \"x\"><a b='3&n;4'>1&n;2</a>"
        )
    };
    let seen = read(body("no"));
    assert_eq!(seen.error, None);
    assert_eq!(seen.flags, [Flag::XmlExternalDtd]);
    assert_eq!(seen.text, Some(built("12")));
    assert_eq!(seen.attributes, [built("34")]);
    // A document that says it stands alone has no other entities.
    let seen = read(body("yes"));
    assert_eq!(seen.error, Some(Error::Xml("Failed to parse document.")));
    assert_eq!(seen.flags, [Flag::XmlExternalDtd]);
    malformed("<a>&n;</a>");
    malformed("<!DOCTYPE a><a>&n;</a>");
}

#[test]
fn encodings_of_one_and_two_bytes() {
    let text = |encoding: &str, bytes: &[u8]| {
        let rest = [b"<a>", bytes, b"</a>"].concat();
        good(declared(encoding, &rest))
    };
    assert_eq!(text("ISO-8859-1", b"\xe9\x85"), "\u{e9}\u{85}");
    assert_eq!(text("windows-1252", b"\x93"), "\u{201c}");
    assert_eq!(text("EUC-KR", b"\xc7\xd1x"), "\u{d55c}x");
    assert_eq!(text("GB2312", b"\xd6\xd0"), "\u{4e2d}");
    assert_eq!(text("EUC-JP", b"\xa4\xa2\x8e\xb1"), "\u{3042}\u{ff71}");

    // An ASCII second byte could hide a `<` from a backend that reads bytes.
    for (encoding, bytes) in [
        ("GB2312", &b"<a>1\xd6P</a>"[..]),
        ("EUC-KR", b"<a>1\xc7<b/></a>"),
        ("US-ASCII", b"<a>1\xe9</a>"),
        ("EUC-JP", b"<a>1\xa4</a>"),
    ] {
        let seen = malformed(declared(encoding, bytes));
        let text = seen.text.expect("a root").0;
        assert_eq!(text, b"1", "{encoding}");
    }
}

/// libmodsecurity 3.0.19 reads these bytes by another table than the usual one of the
/// encoding.
#[test]
fn bytes_that_tables_read_differently() {
    for (encoding, bytes, expected) in [
        ("ISO-8859-9", &b"\x80\x9f\xd0"[..], "\u{80}\u{9f}\u{11e}"),
        ("LATIN5", b"\x85\xfd", "\u{85}\u{131}"),
        ("CP1254", b"\x80\xd0", "\u{20ac}\u{11e}"),
        ("ISO-8859-11", b"\x85\xa1\x91", "\u{85}\u{e01}\u{91}"),
        ("WINDOWS-874", b"\x85", "\u{2026}"),
        ("KOI8-U", b"\xa4\xae\xbe", "\u{454}\u{255d}\u{256c}"),
        (
            "EUC-JP",
            b"\xa1\xc1\xa1\xc2\xa1\xdd\xa1\xf1\xa1\xf2\xa2\xcc",
            "\u{301c}\u{2016}\u{2212}\u{a2}\u{a3}\u{ac}",
        ),
        // The same two bytes, but not at the start of a character.
        ("EUC-JP", b"\xa4\xa1\xc1\xa1", "\u{3041}\u{7e4a}"),
        ("EUC-JP", b"\x8f\xa2\xb7", "\u{ff5e}"),
        ("GB2312", b"\xa1\xa4\xa1\xaa", "\u{30fb}\u{2015}"),
        ("EUC-KR", b"x\xa2\xe8\xa2\xe7", "x\u{327e}\u{ae}"),
    ] {
        let rest = [b"<a>", bytes, b"</a>"].concat();
        assert_eq!(good(declared(encoding, &rest)), expected, "{encoding}");
    }
}

/// Wider tables have a character there: GBK, and the windows table of EUC-JP.
#[test]
fn pairs_that_the_encoding_does_not_have_are_refused() {
    let refused = |encoding: &str, pair: [u8; 2]| {
        let rest = [&b"<a>1"[..], &pair, b"</a>"].concat();
        let seen = read_with(&declared(encoding, &rest), Limits::default());
        let error = seen.error.is_some();
        if error {
            assert_eq!(seen.text, Some(built("1")), "{encoding} {pair:x?}");
        }
        error
    };
    // The first and the last pair of each run of GB 2312, and their neighbours.
    for (lead, runs) in [
        (0xa1, &[(0xa1, 0xfe)][..]),
        (0xa2, &[(0xb1, 0xe2), (0xe5, 0xee), (0xf1, 0xfc)]),
        (0xa3, &[(0xa1, 0xfe)]),
        (0xa4, &[(0xa1, 0xf3)]),
        (0xa5, &[(0xa1, 0xf6)]),
        (0xa6, &[(0xa1, 0xb8), (0xc1, 0xd8)]),
        (0xa7, &[(0xa1, 0xc1), (0xd1, 0xf1)]),
        (0xa8, &[(0xa1, 0xba), (0xc5, 0xe9)]),
        (0xa9, &[(0xa4, 0xef)]),
        (0xaa, &[]),
        (0xaf, &[]),
        (0xb0, &[(0xa1, 0xfe)]),
        (0xd6, &[(0xa1, 0xfe)]),
        (0xd7, &[(0xa1, 0xf9)]),
        (0xd8, &[(0xa1, 0xfe)]),
        (0xf7, &[(0xa1, 0xfe)]),
        (0xf8, &[]),
        (0xfe, &[]),
    ] {
        for second in 0xa1..=0xfe {
            let has = runs.iter().any(|&(a, z)| (a..=z).contains(&second));
            assert_eq!(
                refused("GB2312", [lead, second]),
                !has,
                "{lead:x} {second:x}"
            );
        }
    }
    for lead in [0xad, 0xf9, 0xfa, 0xfb, 0xfc] {
        assert!(
            (0xa1..=0xfe).all(|second| refused("EUC-JP", [lead, second])),
            "{lead:x}"
        );
    }
    assert!(!refused("EUC-JP", [0xf4, 0xa6]));
}

/// With no hyphen after `ISO`, the converter of libmodsecurity 3.0.19 reads these names
/// as ISO-8859-1. The bytes 0xa4 and 0xbd are others in their own tables.
/// The versions of libxml2 read these names differently, so no one reading is safe.
#[test]
fn names_that_libxml2_reads_by_its_version_are_refused() {
    for name in ["ISO8859-10", "ISO8859-13", "iso8859-14", "Iso8859-15"] {
        // Also a document of ASCII only, which all tables read the same.
        for rest in [&b"<a>\xa4\xbd</a>"[..], b"<a>t</a>"] {
            encoding_refused(declared(name, rest), name);
        }
    }
    // Their other names, and part 16, are read by their own tables.
    for (name, expected) in [
        ("ISO-8859-10", "\u{12a}\u{2015}"),
        ("ISO_8859-15", "\u{20ac}\u{153}"),
        ("ISO885915", "\u{20ac}\u{153}"),
        ("LATIN9", "\u{20ac}\u{153}"),
        ("ISO8859-16", "\u{20ac}\u{153}"),
    ] {
        let body = declared(name, b"<a>\xa4\xbd</a>");
        assert_eq!(good(body), expected, "{name}");
    }
}

/// libmodsecurity 3.0.19 makes one character of a letter and the mark after it.
#[test]
fn marks_are_composed_as_by_3_0_19() {
    for (encoding, bytes, expected) in [
        ("WINDOWS-1258", &b"A\xcc."[..], "\u{c0}."),
        ("CP1258", b"\xea\xec\xd3\xde", "\u{1ebf}\u{1e4c}"),
        // Once: the second mark stays.
        ("cp1258", b"A\xcc\xcc", "\u{c0}\u{300}"),
        ("CP1258", b"O\xec\xde", "\u{d3}\u{303}"),
        // Nothing to compose with.
        ("CP1258", b"\xccb\xcc", "\u{300}b\u{300}"),
        ("CP1258", b"A&#x300;", "A\u{300}"),
        ("WINDOWS-1255", b"\xe0\xc7", "\u{fb2e}"),
        // The first and the last mark of the table.
        ("CP1255", b"\xe9\xc4", "\u{fb1d}"),
        ("CP1255", b"\xf9\xd2", "\u{fb2b}"),
        // Hebrew letters take a second mark, in both orders.
        ("CP1255", b"\xf9\xcc\xd1", "\u{fb2c}"),
        ("CP1255", b"\xf9\xd2\xcc", "\u{fb2d}"),
        ("CP1255", b"\xe0\xc7\xc7", "\u{fb2e}\u{5b7}"),
        ("CP1255", b"a\xc7\xe0", "a\u{5b7}\u{5d0}"),
    ] {
        let rest = [b"<a>", bytes, b"</a>"].concat();
        assert_eq!(
            good(declared(encoding, &rest)),
            expected,
            "{encoding} {bytes:x?}"
        );
    }
    // Also in names and attribute values, as all of the document is converted first.
    let seen = read(declared("CP1258", b"<e\xec k='e\xf2'></e\xec>"));
    assert_eq!((seen.error, seen.flags), (None, vec![]));
    assert_eq!(seen.attributes, [built("\u{1eb9}")]);
}

#[test]
fn only_the_names_of_3_0_19_are_encodings() {
    for name in [
        "utf8",
        "Utf-8",
        "ascii",
        "US-ASCII",
        "iso8859-1",
        "ISO_8859-1",
        "ISO-LATIN-1",
        "latin1",
        "ISO88592",
        "ISO8859-16",
        "ISO_8859-10",
        "latin10",
        "LATIN-9",
        "cp874",
        "Windows-1258",
        "tis620",
        "koi8r",
        "eucjp",
        "EUC-CN",
    ] {
        assert_eq!(good(declared(name, b"<a>t</a>")), "t", "{name}");
    }
    for name in [
        "U-T-F-8",
        "UTF_8",
        "latin-1",
        "LATIN-2",
        "ISOLATIN1",
        "WINDOWS1252",
        "CP-1252",
        "ISO_8859-11",
        "ISO_8859-13",
        "ISO-8859-12",
        "ISO-8859-01",
        "ISO-8859-17",
        "ISO-88592",
        "koi_8r",
        "EUC_JP",
        "TIS_620",
        "LATIN11",
        "1abc",
        "",
    ] {
        let seen = read(declared(name, b"<a>t</a>"));
        assert_eq!(seen.flags, [Flag::XmlEncoding], "{name}");
        assert_eq!(seen.text, None, "{name}");
    }
}

/// With a byte order mark, only UTF-8 may be declared: some versions of libxml2 read by
/// the mark and some by the name.
#[test]
fn a_byte_order_mark_allows_only_utf8_as_the_name() {
    let marked = |name: &str, rest: &str| {
        let mut body = b"\xef\xbb\xbf".to_vec();
        body.extend(declared(name, rest.as_bytes()));
        body
    };
    for name in ["UTF-8", "utf-8", "UTF8", "Utf8"] {
        let body = marked(name, "<a b='\u{e9}'>\u{e9}</a>");
        let seen = read(&body);
        assert_eq!((seen.error, seen.flags), (None, vec![]), "{name}");
        let e = [("\u{e9}".into(), true)];
        assert_eq!(seen.attributes, e, "{name}");
        assert_eq!(seen.text, Some(e[0].clone()), "{name}");
    }
    assert_eq!(good(b"\xef\xbb\xbf<?xml version=\"1.0\"?><a>t</a>"), "t");
    for name in [
        "latin1",
        "windows-1252",
        "US-ASCII",
        "UTF-16",
        "UTF_8",
        "nope",
        "a.b-c_",
    ] {
        encoding_refused(marked(name, "<a>t</a>"), name);
    }
    // Not the form of a name.
    for name in ["1abc", "_a", "a b", "a:b", ""] {
        malformed(marked(name, "<a/>"));
    }
}

/// Values are searched in blocks: what is looked for is found at each place.
#[test]
fn a_value_is_read_the_same_at_any_length() {
    for n in [0, 1, 15, 16, 17, 63, 79, 80, 81, 143, 144, 145, 300] {
        let (v, w) = ("v".repeat(n), "w".repeat(n));
        let seen = read(format!("<a b='{v}&amp;{w}\t{v}&#x20ac;{w}\r\n'/>"));
        let expected = built(&format!("{v}&{w} {v}\u{20ac}{w} "));
        assert_eq!((seen.error, seen.flags), (None, vec![]), "{n}");
        assert_eq!(seen.attributes, [expected], "{n}");
        malformed(format!("<a b='{v}<{w}'/>"));
        malformed(format!("<a b='{v}&{w}'/>"));
        malformed(format!("<a>{v}\u{1}{w}</a>"));
    }
    for reference in [
        "&#0;",
        "&#1;",
        "&#xfffe;",
        "&#xffff;",
        "&#xd800;",
        "&#x110000;",
    ] {
        malformed(format!("<a>{reference}</a>"));
        malformed(format!("<a b='{reference}'/>"));
    }
    assert_eq!(good("<a>&#9;&#10;&#13;&#x10ffff;</a>"), "\t\n\r\u{10ffff}");
}

#[test]
fn a_name_is_not_there_twice() {
    for count in [2, 8, 9, 40] {
        let attributes: String = (0..count - 1).map(|i| format!(" a{i}='v'")).collect();
        good(format!("<a{attributes} b='v'/>"));
        malformed(format!("<a{attributes} a0='v'/>"));
    }
    malformed("<a xmlns:p='u' xmlns:p='v'/>");
    malformed("<a b='1'c='2'/>");
    // Names are compared as written, not by their namespace.
    good("<a xmlns:p='u' xmlns:q='u' p:k='1' q:k='2'/>");
}

/// Hand probes of 3.0.19.
#[test]
fn what_3_0_19_does_with_odd_documents() {
    let seen = read(
        "<a xmlns:='v1' xmlns:1a='v2' xmlns:b:c='v3' xmlns::d='v4' xmlns:e='' :f='v5' \
         xmlnsx='v6'/>",
    );
    let values: Vec<&[u8]> = seen.attributes.iter().map(|a| a.0.as_slice()).collect();
    assert_eq!(values, [b"v1", b"v2", b"v3", b"v4", b"v5", b"v6"]);
    malformed("<?XML x?><a>1</a>");
    malformed("<?xml-a x?><?xMl?><a>1</a>");
    assert_eq!(good("<?a:b x?><a>1</a>"), "1");
    let seen = read("<a b=\"1\r2\">1\r2\r\r\n<![CDATA[\r\r\n]]></a>");
    assert_eq!(seen.attributes, [built("1 2")]);
    assert_eq!(seen.text, Some(built("1\n2\n\n\n\n")));
    // 3.0.19 gives no text here.
    assert_eq!(malformed("<a>12]]>3</a>").text, Some(borrowed("12")));
    assert_eq!(good("<a xml:id='1'><b xml:id='x'/><b xml:id='x'/></a>"), "");
    malformed(b"\xef\xbb\xbf\xef\xbb\xbf<a>1</a>");
}
