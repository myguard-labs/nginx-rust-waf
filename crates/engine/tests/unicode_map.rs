// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `SecUnicodeMapFile`: the map file, broken ones included, and `t:urlDecodeUni` with it.
//! The results of rules are in `vectors/transaction`.

use waf_engine::program::Program;
use waf_engine::request::Head;
use waf_engine::seclang::{Limits, Loaded, MemoryLoader, Source, Support, load};
use waf_engine::transaction::{Engine, Event, Limits as RunLimits, Transaction};
use waf_engine::transform::{MAX_FILE, Transformation, UnicodeMap};

const MAP: &str = "20127 (US-ASCII)\n2019:27 ff21:42\n";

fn rules(text: &str, map: &str) -> Result<Loaded, String> {
    let first = Source {
        name: "conf/main.conf".into(),
        bytes: text.as_bytes().into(),
    };
    // Next to the file that names it, as the data of `@pmFromFile`.
    let files: MemoryLoader = [("conf/unicode.mapping", map)].into_iter().collect();
    load(first, &files, &Support::crs(), &Limits::default()).map_err(|error| error.to_string())
}

fn error(text: &str, map: &str) -> String {
    match rules(text, map) {
        Ok(_) => panic!("loaded: {text}"),
        Err(error) => error,
    }
}

#[test]
fn a_request_is_decoded_with_the_map() {
    let rule = r#"SecRule ARGS "@streq '" "id:1,phase:1,pass,log,t:none,t:urlDecodeUni""#;
    for (directive, matches) in [
        ("SecUnicodeMapFile unicode.mapping 20127\n", true),
        ("SECUNICODEMAPFILE \"unicode.mapping\" 20127\n", true),
        ("", false),
    ] {
        let loaded = rules(&format!("{directive}{rule}"), MAP).unwrap();
        assert!(loaded.report.skips.is_empty(), "{:?}", loaded.report.skips);
        assert_eq!(
            loaded.report.counts.sec_unicode_map_file,
            usize::from(matches)
        );
        let engine = Engine::new(Program::new(loaded.rules), RunLimits::default());
        let head = Head {
            method: b"GET",
            target: b"/?a=%u2019",
            protocol: b"HTTP/1.1",
            remote_addr: b"192.0.2.1",
            unique_id: b"id",
        };
        let mut transaction = Transaction::new(engine.into(), &head, std::iter::empty());
        transaction.request_headers();
        let mut events = transaction.events().iter();
        let reported = events.any(|event| matches!(event, Event::Rule(rule) if rule.id == 1));
        assert_eq!(reported, matches, "{directive}");
    }
}

#[test]
fn the_rule_set_holds_one_map_and_counts_its_memory() {
    let without = rules("SecMarker a", MAP).unwrap().rules;
    assert!(without.unicode_map.is_none());
    let twice = "SecMarker a\nSecUnicodeMapFile unicode.mapping 20127\n\
                 SecUnicodeMapFile unicode.mapping 20127";
    let with = rules(twice, MAP).unwrap().rules;
    let map = with.unicode_map.as_deref().expect("a map");
    assert_eq!(map.get(0x2019), Some(b'\''));
    assert_eq!(map.get(0x2018), None);
    assert!(with.heap_size() >= without.heap_size() + (1 << 17));
}

#[test]
fn a_broken_directive_or_file_is_an_error_with_its_place() {
    for (directive, map, reason) in [
        ("unicode.mapping 20127", "", "not in the file"),
        ("unicode.mapping 1", MAP, "not in the file"),
        (
            "unicode.mapping 20127",
            "20127 (no entries)\n",
            "not in the file",
        ),
        (
            "unicode.mapping 20127",
            "20127\n2019:27\n2019\n20127\nx:y",
            "",
        ),
        (
            "unicode.mapping 20127",
            "20127\n\n2019:27 20:\n",
            "line 3: not an entry",
        ),
        ("unicode.mapping 20127", "20127 :27", "line 1: not an entry"),
        ("unicode.mapping 20127", "20127 2019:100", "not an entry"),
        ("unicode.mapping 20127", "20127 12019:27", "not an entry"),
        ("unicode.mapping 20127", "20127 2019:-1", "not an entry"),
        ("unicode.mapping 20127", "20127 2019:27:27", "not an entry"),
        ("missing 20127", MAP, "cannot read missing: not found"),
        (
            "unicode.mapping 0",
            MAP,
            "code page is not a number above 0",
        ),
        (
            "unicode.mapping +1",
            MAP,
            "code page is not a number above 0",
        ),
        (
            "unicode.mapping 99999999999999999999",
            MAP,
            "code page is not",
        ),
        ("unicode.mapping", MAP, "a code page was expected"),
        ("", MAP, "a file name was expected"),
        ("unicode.mapping 20127 1", MAP, "unexpected text"),
    ] {
        let text = format!("SecMarker a\nSecUnicodeMapFile {directive}");
        // The one row without a reason: what follows the page is not read.
        if reason.is_empty() {
            rules(&text, map).unwrap();
            continue;
        }
        let found = error(&text, map);
        assert!(found.contains(reason), "{directive} {map:?}: {found}");
        assert!(
            found.contains("conf/main.conf") && found.contains('2'),
            "{found}"
        );
    }
}

#[test]
fn hostile_map_files_stay_within_their_limits() {
    let parse = |file: &[u8]| UnicodeMap::entries(file, 20127);
    // One line, no end of line.
    let mut long = b"20127".to_vec();
    long.extend(b" 0041:42".repeat(1 << 16));
    assert_eq!(parse(&long).map(|entries| entries.len()), Ok(1 << 16));
    long.extend_from_slice(b" 0041:42");
    assert!(
        parse(&long)
            .unwrap_err()
            .contains("more than 65536 entries")
    );

    let mut large = b"20127 0041:42 end ".to_vec();
    large.resize(MAX_FILE, b'x');
    assert_eq!(parse(&large), Ok(vec![(0x41, 0x42)]));
    large.push(b'x');
    assert!(parse(&large).unwrap_err().contains("larger than"));

    // Numbers that fit no integer are no page, and no end of the search.
    let mut huge = vec![b'9'; 100_000];
    assert!(parse(&huge).is_err());
    huge.extend_from_slice(b" 20127 ffff:ff 0000:00");
    let map = UnicodeMap::parse(&huge, 20127).unwrap();
    assert_eq!((map.get(0xffff), map.get(0)), (Some(0xff), Some(0)));

    for file in [&b""[..], b"\0", b"\xff:\xff", b"20127", b"20127 0041:"] {
        assert!(parse(file).is_err(), "{file:?}");
    }
}

#[test]
fn only_url_decode_uni_reads_the_map() {
    let map = UnicodeMap::parse(MAP.as_bytes(), 20127).unwrap();
    let input = b"%u2019%uff21%uff22%u20+%41";
    for transformation in Transformation::ALL {
        let mut with = Vec::new();
        let changed = transformation.apply_mapped(input, &mut with, Some(&map));
        if transformation == Transformation::UrlDecodeUni {
            assert!(changed);
            assert_eq!(with, b"'BB%u20 A");
            assert_eq!(*transformation.apply(input), *b"\x19AB%u20 A");
        } else {
            let mut plain = Vec::new();
            assert_eq!(changed, transformation.apply_into(input, &mut plain));
            assert_eq!(with, plain, "{}", transformation.name());
        }
    }
}
