// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `@detectSQLi` and `@detectXSS` against the library they use: what is not inspected
//! is always reported, and a value that is skipped would not have matched.

use libinjectionrs::sqli::sqli_data;
use libinjectionrs::{SqliFlags, SqliState, XssDetector};
use waf_engine::operators::{Captures, Facts, Operator, Options, Outcome};

fn compile(name: &str) -> Operator {
    Operator::compile(name, b"", &[], Options::default()).expect(name)
}

/// The library on the whole value.
fn sqli(value: &[u8]) -> bool {
    SqliState::new(value, SqliFlags::FLAG_NONE).detect()
}

fn xss(value: &[u8]) -> bool {
    XssDetector::new().detect(value).is_injection()
}

const ATTACKS: [&[u8]; 5] = [
    b"1' OR '1'='1",
    b"1 UNION SELECT user, password FROM users--",
    b"'; DROP TABLE x;--",
    b"1 AND SLEEP(5)",
    b"\" or \"\"=\"",
];

/// Repeated without a space these take quadratic time in the library, or nearly.
const PADDING: [&[u8]; 6] = [b"DIV.", b"a.", b"IN`", b"x.", b".", b"MD5.\xc3\xa9."];

#[test]
fn an_attack_behind_padding_is_found_or_reported() {
    let operator = compile("detectSQLi");
    let (mut hidden, mut found) = (0, 0);
    for attack in ATTACKS {
        assert!(sqli(attack));
        for unit in PADDING {
            for len in [40, 200, 300, 500, 2000, 100_000] {
                let padding = unit.repeat(len / unit.len());
                for value in [
                    [&padding, attack].concat(),
                    [&padding, &b" "[..], attack].concat(),
                    [attack, &b" "[..], &padding].concat(),
                    [&b"'"[..], &padding, &b"'"[..], attack].concat(),
                    [&b"/*"[..], &padding, &b"*/"[..], attack].concat(),
                    [&b"1 "[..], &padding, &b" "[..], attack].concat(),
                ] {
                    let Outcome {
                        matched,
                        incomplete,
                    } = operator.call(&value, None);
                    // The library can only take long if it was not run on all of it.
                    if !incomplete {
                        assert_eq!(matched, sqli(&value), "{}", value.escape_ascii());
                    } else if !matched && value.len() <= 3000 && sqli(&value) {
                        hidden += 1;
                    }
                    found += usize::from(matched);
                }
            }
        }
    }
    // Without the flag these would have been missed in silence.
    assert!(hidden >= 10, "{hidden}");
    assert!(found >= 100, "{found}");
}

#[test]
fn an_attack_before_the_padding_is_found() {
    let operator = compile("detectSQLi");
    for attack in ATTACKS {
        let value = [attack, &b" "[..], &b"DIV.".repeat(50_000)].concat();
        let want = Outcome {
            matched: true,
            incomplete: true,
        };
        assert_eq!(operator.call(&value, None), want);
    }
}

#[test]
fn ordinary_long_values_are_inspected_as_a_whole() {
    let operator = compile("detectSQLi");
    let base64 = b"QWxhZGRpbjpvcGVuIHNlc2FtZQ".repeat(40_000);
    let part = &base64[..20_000];
    let values = [
        [part, b".", part, b".", part].concat(),
        b"www.shop.example.com,".repeat(20_000),
        b"It is late. The `code` ends here. ".repeat(10_000),
        b"org.example.shop.basket.items.Item$1.price(a.b.c);\n".repeat(5_000),
        b"1.3.6.1.4.1.311.21.8 ".repeat(5_000),
        [&b"a"[..], &b".".repeat(300)].concat(),
        base64,
    ];
    for value in values {
        for value in [value.clone(), [&b"1' OR '1'='1' -- "[..], &value].concat()] {
            let outcome = operator.call(&value, None);
            let head = value[..30].escape_ascii();
            assert!(!outcome.incomplete, "{head}");
            assert_eq!(outcome.matched, sqli(&value), "{head}");
        }
    }
}

#[test]
fn captures_the_fingerprint_or_the_value() {
    let mut captures = Captures::new();
    for (name, value, want) in [
        ("detectSQLi", &b"1' OR '1'='1"[..], &b"s&sos"[..]),
        ("detectXSS", b"<script>a", b"<script>a"),
    ] {
        let operator = compile(name);
        assert!(operator.call(value, Some(&mut captures)).matched);
        assert_eq!((captures.len(), captures.get(value, 0)), (1, Some(want)));
        assert!(!operator.call(b"a b", Some(&mut captures)).matched);
        assert!(captures.is_empty());
    }
}

/// Letters, digits and "_" only: numbers in every form, then a keyword.
#[test]
fn a_word_without_other_bytes_is_never_sqli() {
    let operator = compile("detectSQLi");
    let numbers = [
        "", "0", "0x", "0x1", "0b", "0b1", "0b12d", "0b12e", "1e", "1e5", "0b12e5", "1d", "1f",
        "n", "_",
    ];
    let words = sqli_data::SQL_KEYWORDS.iter().map(|k| k.word);
    let words: Vec<&str> = words
        .filter(|w| w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .collect();
    assert!(words.len() > 500, "{}", words.len());
    let mut with_space = 0;
    for first in numbers {
        for second in numbers {
            for word in &words {
                let value = format!("{first}{second}{word}");
                assert!(!operator.may_match(&Facts::of(value.as_bytes())), "{value}");
                assert!(!sqli(value.as_bytes()), "{value}");
                with_space += usize::from(sqli(format!("{first} {word} 1").as_bytes()));
            }
        }
    }
    assert!(with_space > 0);
}

#[test]
fn a_value_without_a_tag_or_attribute_is_never_xss() {
    let operator = compile("detectXSS");
    let parts = [
        "",
        "<",
        "=",
        ">",
        "/",
        "!",
        "!--",
        "--",
        "?",
        "%",
        "`",
        "'",
        "\"",
        " ",
        "\0",
        "script",
        "svg",
        "a",
        "href",
        "onload",
        "style",
        "xmlns",
        "javascript:",
        "&#x6a;",
        "[if",
        "xml",
        "import",
        "doctype",
        "![CDATA[",
        "]]",
    ];
    let mut matched = 0;
    for a in parts {
        for b in parts {
            for c in parts {
                for d in ["", "=", ">", " ", "x"] {
                    let value = [a, b, c, d].concat();
                    let found = xss(value.as_bytes());
                    matched += usize::from(found);
                    let may_match = operator.may_match(&Facts::of(value.as_bytes()));
                    assert_eq!(may_match, value.contains(['<', '=']), "{value}");
                    assert!(may_match || !found, "{value}");
                }
            }
        }
    }
    assert!(matched > 100, "{matched}");
}
