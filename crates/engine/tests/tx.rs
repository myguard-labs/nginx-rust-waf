// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The TX store and macros, on their own: the rules are loaded, and their `setvar`
//! and captures are done one after the other. `vectors/tx/tx.tv` has what
//! libmodsecurity 3.0.19 holds in TX afterwards.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt::Write as _;
use std::ops::Range;

use waf_engine::operators::{Captures, Operator, Options};
use waf_engine::seclang::{Effect, Limits, MemoryLoader, RuleSet, Source, Support, Var, load};
use waf_engine::tx::{Tx, Variables};

/// Counts the allocations of the thread.
struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call is passed on to the system allocator as it came.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        // SAFETY: the caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: `pointer` came from `System` with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The header x-a and the bytes that captures can point into.
#[derive(Default)]
struct Request {
    header: Vec<u8>,
    kept: Vec<u8>,
}

impl Variables for Request {
    fn first(&self, var: Var, key: Option<&[u8]>) -> Option<&[u8]> {
        let header = var == Var::RequestHeaders && key == Some(b"x-a");
        header.then_some(&*self.header)
    }

    fn kept(&self, place: Range<usize>) -> &[u8] {
        &self.kept[place]
    }
}

/// One rule for every `setvar`, in the order given.
fn rules(setvars: &[&str]) -> RuleSet {
    let mut text = String::new();
    for (number, setvar) in setvars.iter().enumerate() {
        // Quoted as the generator of the vectors quotes it.
        let quote = if setvar.starts_with('!') || !setvar.contains('=') {
            ""
        } else {
            "'"
        };
        let id = number + 1;
        writeln!(
            text,
            "SecAction \"id:{id},phase:1,pass,nolog,setvar:{quote}{setvar}{quote}\""
        )
        .unwrap();
    }
    let first = Source {
        name: "tx.conf".into(),
        bytes: text.into_bytes().into(),
    };
    let loaded = load(
        first,
        &MemoryLoader::new(),
        &Support::crs(),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(loaded.report.skips, []);
    assert_eq!(loaded.rules.links.len(), setvars.len());
    loaded.rules
}

fn apply(tx: &mut Tx, rules: &RuleSet, link: usize, vars: &dyn Variables) {
    for &effect in rules.effects.get(rules.links[link].effects) {
        let Effect::SetVar { name, value } = effect else {
            panic!("{effect:?}");
        };
        tx.set_var(rules, name, value, vars);
    }
}

/// Runs the `setvar`s on an empty store.
fn run(setvars: &[&str], vars: &dyn Variables) -> Tx {
    let rules = rules(setvars);
    let mut tx = Tx::default();
    for link in 0..setvars.len() {
        apply(&mut tx, &rules, link, vars);
    }
    tx
}

fn capture(tx: &mut Tx, pattern: &str, value: &[u8], kept: Option<usize>) {
    let rx = Operator::compile("rx", pattern.as_bytes(), &[], Options::default()).unwrap();
    let mut captures = Captures::new();
    if rx.call(value, Some(&mut captures)).matched {
        tx.capture(&captures, value, kept);
    }
}

#[test]
fn the_vectors_of_libmodsecurity() {
    let vectors = include_str!("vectors/tx/tx.tv");
    let mut cases = 0;
    let mut probes = 0;
    for case in vectors.split("\ncase\n").skip(1) {
        let mut request = Request::default();
        let mut steps = Vec::new();
        let mut expected = Vec::new();
        for line in case.lines() {
            let (kind, rest) = line.split_once(' ').unwrap();
            match kind {
                "head" => request.header = rest.as_bytes().to_vec(),
                "var" | "rx" => steps.push((kind, rest)),
                "is" => {
                    let (name, value) = rest.split_once(' ').unwrap();
                    let value = value.strip_prefix('[').unwrap().strip_suffix(']').unwrap();
                    expected.push((name, Some(value)));
                }
                "no" => expected.push((rest, None)),
                _ => panic!("{line}"),
            }
        }
        let setvars: Vec<&str> = steps
            .iter()
            .filter_map(|&(kind, rest)| (kind == "var").then_some(rest))
            .collect();
        let rules = rules(&setvars);
        // Captures are kept as places in the header for one case and copied for the
        // next: both must read the same.
        request.kept = [b"..", &*request.header].concat();
        let kept = (cases % 2 == 0).then_some(2);
        let mut tx = Tx::default();
        let mut link = 0;
        for &(kind, rest) in &steps {
            if kind == "var" {
                apply(&mut tx, &rules, link, &request);
                link += 1;
            } else {
                capture(&mut tx, rest, &request.header, kept);
            }
        }
        for (name, value) in expected {
            let ours = tx.get(name.as_bytes(), &request);
            assert_eq!(
                ours.map(String::from_utf8_lossy),
                value.map(Into::into),
                "TX:{name} after {steps:?} with {:?}",
                String::from_utf8_lossy(&request.header)
            );
            probes += 1;
        }
        assert!(!tx.limit_hit());
        cases += 1;
    }
    assert_eq!((cases, probes), (267, 2937));
}

/// Where libmodsecurity is undefined: the sum of two "int" stops at the ends.
#[test]
fn a_sum_that_does_not_fit_stops_at_the_end() {
    let vars = Request::default();
    let tx = run(
        &[
            "tx.a=2147483647",
            "tx.a=+1",
            // "=-n" is a difference.
            "tx.b=-2147483647",
            "tx.b=-2",
            "tx.c=-2147483647",
            "tx.c=+-2",
            "tx.d=2147483647",
            "tx.d=--2147483647",
        ],
        &vars,
    );
    assert_eq!(tx.get(b"a", &vars), Some(&b"2147483647"[..]));
    assert_eq!(tx.get(b"b", &vars), Some(&b"-2147483648"[..]));
    assert_eq!(tx.get(b"c", &vars), Some(&b"-2147483648"[..]));
    assert_eq!(tx.get(b"d", &vars), Some(&b"2147483647"[..]));
}

#[test]
fn names_compare_without_case_and_keep_their_first_form() {
    let vars = Request::default();
    let mut tx = Tx::default();
    tx.set(b"Name", b"1");
    tx.set(b"other", b"2");
    tx.set(b"NAME", b"3");
    tx.add(b"nAmE", 4, &vars);
    tx.set(b"", b"empty name");
    let all: Vec<_> = tx.iter(&vars).collect();
    assert_eq!(
        all,
        [
            (&b"Name"[..], &b"7"[..]),
            (b"other", b"2"),
            (b"", b"empty name")
        ]
    );
    tx.unset(b"name");
    tx.unset(b"never set");
    assert_eq!(tx.get(b"name", &vars), None);
    assert_eq!(tx.iter(&vars).count(), 2);
}

#[test]
fn a_direct_subtract_goes_down() {
    let vars = Request::default();
    let mut tx = Tx::default();
    tx.subtract(b"a", 3, &vars);
    tx.subtract(b"a", -1, &vars);
    assert_eq!(tx.get(b"a", &vars), Some(&b"-2"[..]));
    tx.subtract(b"a", i32::MAX, &vars);
    assert_eq!(tx.get(b"a", &vars), Some(&b"-2147483648"[..]));
}

/// `%{tx}` is the first variable that was stored and is still set.
#[test]
fn a_macro_of_tx_without_a_name_is_the_first_variable() {
    let vars = Request::default();
    let setvars = [
        "tx.b=[%{tx}]",
        "tx.a=1",
        "tx.b=[%{tx}]",
        "!tx.b",
        "tx.c=[%{tx}]",
    ];
    let tx = run(&setvars, &vars);
    assert_eq!(tx.get(b"b", &vars), None);
    assert_eq!(tx.get(b"c", &vars), Some(&b"[1]"[..]));
    let tx = run(&setvars[..3], &vars);
    assert_eq!(tx.get(b"b", &vars), Some(&b"[[]]"[..]));
}

/// A macro in a value from the client is text.
#[test]
fn a_value_is_not_expanded_again() {
    let vars = Request {
        header: b"%{tx.a}".to_vec(),
        ..Request::default()
    };
    let tx = run(
        &[
            "tx.a=1",
            "tx.b=%{REQUEST_HEADERS.x-a}",
            "tx.c=%{tx.b}.",
            "tx.%{tx.b}=2",
        ],
        &vars,
    );
    assert_eq!(tx.get(b"b", &vars), Some(&b"%{tx.a}"[..]));
    assert_eq!(tx.get(b"c", &vars), Some(&b"%{tx.a}."[..]));
    assert_eq!(tx.get(b"%{tx.a}", &vars), Some(&b"2"[..]));
}

#[test]
fn many_names_are_all_found() {
    let vars = Request::default();
    let mut tx = Tx::default();
    let name = |i: usize| format!("{}name_{i}", "x".repeat(i % 70)).into_bytes();
    for i in 0..1000 {
        tx.set(&name(i), i.to_string().as_bytes());
    }
    for i in 0..1000 {
        let upper = name(i).to_ascii_uppercase();
        assert_eq!(tx.get(&upper, &vars), Some(i.to_string().as_bytes()));
    }
}

#[test]
fn a_text_of_one_piece_is_not_copied() {
    let vars = Request {
        header: b"from the request".to_vec(),
        ..Request::default()
    };
    let rules = rules(&[
        "tx.a=%{REQUEST_HEADERS.x-a}",
        "tx.a=%{tx.b}",
        "tx.a=plain",
        "tx.a=a %{tx.b} and %{tx.none}.",
    ]);
    let mut tx = Tx::default();
    tx.set(b"b", b"stored");
    let mut buffer = b"left over".to_vec();
    let mut texts = Vec::new();
    for link in &rules.links {
        let effect = rules.effects.get(link.effects)[0];
        let Effect::SetVar {
            value: waf_engine::seclang::Assign::Set(text),
            ..
        } = effect
        else {
            panic!("{effect:?}");
        };
        let out = tx.expand(&rules, text, &vars, &mut buffer).to_vec();
        texts.push((out, buffer == b"left over"));
    }
    assert_eq!(
        texts,
        [
            (b"from the request".to_vec(), true),
            (b"stored".to_vec(), true),
            (b"plain".to_vec(), true),
            (b"a stored and .".to_vec(), false),
        ]
    );
}

#[test]
fn the_limit_leaves_a_write_out_and_says_so() {
    let vars = Request::default();
    let long = [b'v'; 100];
    // Room for two names with their bookkeeping and one long value, no more.
    let mut tx = Tx::new(250);
    tx.set(b"score", b"0");
    tx.set(b"big", &long);
    assert!(!tx.limit_hit());
    tx.set(b"big", &[b'w'; 100]);
    assert!(!tx.limit_hit(), "a value that fits in the same room");
    tx.set(b"big", &[b'x'; 101]);
    assert!(tx.limit_hit());
    assert_eq!(tx.get(b"big", &vars), Some(&[b'w'; 100][..]));
    tx.set(b"another name that does not fit any more", b"1");
    assert_eq!(tx.iter(&vars).count(), 2);
    // A score that is there is still added to.
    tx.add(b"score", 5, &vars);
    tx.add(b"score", 5, &vars);
    assert_eq!(tx.get(b"score", &vars), Some(&b"10"[..]));
}

#[test]
fn a_setvar_over_the_limit_changes_nothing() {
    let vars = Request {
        header: vec![b'h'; 150],
        ..Request::default()
    };
    let rules = rules(&[
        "tx.a=%{REQUEST_HEADERS.x-a}%{REQUEST_HEADERS.x-a}",
        "tx.a=%{REQUEST_HEADERS.x-a}",
        "tx.new=%{REQUEST_HEADERS.x-a}",
        "tx.%{REQUEST_HEADERS.x-a}%{REQUEST_HEADERS.x-a}=1",
        "tx.%{REQUEST_HEADERS.x-a}=+1",
    ]);
    for link in 0..rules.links.len() {
        let mut tx = Tx::new(200);
        tx.set(b"a", b"a value that is longer than most");
        assert!(!tx.limit_hit());
        apply(&mut tx, &rules, link, &vars);
        assert!(tx.limit_hit(), "setvar {link}");
        let all: Vec<_> = tx.iter(&vars).collect();
        assert_eq!(all, [(&b"a"[..], &b"a value that is longer than most"[..])]);
    }
}

#[test]
fn the_limit_is_exact() {
    let fits = |limit| {
        let mut tx = Tx::new(limit);
        tx.set(b"name", &[b'v'; 100]);
        (tx.iter(&Request::default()).count(), tx.limit_hit())
    };
    let smallest = (100..1000).find(|&limit| !fits(limit).1).unwrap();
    assert_eq!(fits(smallest), (1, false));
    assert_eq!(fits(smallest - 1), (0, true));
    // Two of the same size need exactly twice as much. What does not fit takes nothing.
    let two = |limit| {
        let mut tx = Tx::new(limit);
        tx.set(b"big", &[b'v'; 1000]);
        assert!(tx.limit_hit());
        tx.set(b"name", &[b'v'; 100]);
        tx.set(b"more", &[b'v'; 100]);
        tx.iter(&Request::default()).count()
    };
    assert_eq!((two(2 * smallest), two(2 * smallest - 1)), (2, 1));
    // The name, the value and the bookkeeping, which is small.
    assert!((104..=168).contains(&smallest), "{smallest}");
}

#[test]
fn a_built_text_is_cut_at_the_limit() {
    let vars = Request {
        header: vec![b'h'; 600],
        ..Request::default()
    };
    let rules = rules(&["tx.a=%{REQUEST_HEADERS.x-a}%{REQUEST_HEADERS.x-a}"]);
    let effect = rules.effects.get(rules.links[0].effects)[0];
    let Effect::SetVar {
        value: waf_engine::seclang::Assign::Set(text),
        ..
    } = effect
    else {
        panic!("{effect:?}");
    };
    let mut buffer = Vec::new();
    let tx = Tx::new(1200);
    assert_eq!(tx.expand(&rules, text, &vars, &mut buffer).len(), 1200);
    assert!(!tx.limit_hit(), "it fits exactly");
    let tx = Tx::new(1000);
    assert_eq!(tx.expand(&rules, text, &vars, &mut buffer).len(), 1000);
    assert!(tx.limit_hit());
}

/// An amount that is cut could be another number, so nothing is added then.
#[test]
fn a_number_that_is_cut_changes_nothing() {
    let rules = rules(&[
        "tx.a=+%{REQUEST_HEADERS.x-a}12",
        "tx.a=-%{REQUEST_HEADERS.x-a}12",
        "tx.new=+%{REQUEST_HEADERS.x-a}12",
        "tx.a=+%{REQUEST_HEADERS.x-a}-12",
    ]);
    let after = |link, spaces| {
        let vars = Request {
            header: vec![b' '; spaces],
            ..Request::default()
        };
        let mut tx = Tx::new(200);
        tx.set(b"a", b"5");
        apply(&mut tx, &rules, link, &vars);
        let value = tx.get(b"a", &vars).unwrap().to_vec();
        (value, tx.iter(&vars).count(), tx.limit_hit())
    };
    assert_eq!(after(0, 198), (b"17".to_vec(), 1, false));
    assert_eq!(after(1, 198), (b"-7".to_vec(), 1, false));
    assert_eq!(after(3, 197), (b"-7".to_vec(), 1, false));
    for link in 0..4 {
        assert_eq!(after(link, 199), (b"5".to_vec(), 1, true));
    }
}

#[test]
fn a_long_capture_of_kept_bytes_is_read_from_them() {
    let mut request = Request {
        kept: b"head: ".to_vec(),
        ..Request::default()
    };
    let value = [&[b'a'; 40][..], b"-bb"].concat();
    request.kept.extend_from_slice(&value);
    let mut tx = Tx::default();
    capture(&mut tx, "(a+)-(b+)", &value, Some(6));
    assert_eq!(tx.get(b"1", &request), Some(&[b'a'; 40][..]));
    assert_eq!(tx.get(b"2", &request), Some(&b"bb"[..]));
    // Only the long ones point into the kept bytes: they change with them.
    request.kept.fill(b'z');
    assert_eq!(tx.get(b"1", &request), Some(&[b'z'; 40][..]));
    assert_eq!(tx.get(b"2", &request), Some(&b"bb"[..]));
}

/// @detectSQLi captures its fingerprint, which is not a part of the value.
#[test]
fn a_captured_text_is_stored() {
    let vars = Request::default();
    let sqli = Operator::compile("detectSQLi", b"", &[], Options::default()).unwrap();
    let mut captures = Captures::new();
    let value = b"1' or '1'='1";
    assert!(sqli.call(value, Some(&mut captures)).matched);
    let mut tx = Tx::default();
    tx.capture(&captures, value, Some(0));
    assert_eq!(tx.get(b"0", &vars), captures.get(value, 0));
    assert!(tx.get(b"0", &vars).is_some_and(|text| !text.is_empty()));
}

#[test]
fn capture_ten_and_up_is_stored() {
    let vars = Request::default();
    let mut tx = Tx::default();
    capture(&mut tx, &"(.)".repeat(12), b"abcdefghijkl", None);
    assert_eq!(tx.get(b"10", &vars), Some(&b"j"[..]));
    assert_eq!(tx.get(b"12", &vars), Some(&b"l"[..]));
    assert_eq!(tx.get(b"13", &vars), None);
}

/// The additions to the scores of the CRS, which it runs for every matching value.
#[test]
fn adding_a_number_to_a_number_does_not_allocate() {
    let vars = Request::default();
    let rules = rules(&[
        "tx.critical_anomaly_score=5",
        "tx.inbound_anomaly_score_pl1=0",
        "tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}",
        "tx.inbound_anomaly_score_pl1=+1",
        "tx.inbound_anomaly_score_pl1=-%{tx.critical_anomaly_score}",
        "tx.count_%{tx.critical_anomaly_score}=+1",
    ]);
    let mut tx = Tx::default();
    for link in [0, 1, 2, 5] {
        apply(&mut tx, &rules, link, &vars);
    }
    let before = ALLOCATIONS.with(Cell::get);
    for _ in 0..520 {
        for link in 2..6 {
            apply(&mut tx, &rules, link, &vars);
        }
    }
    assert_eq!(ALLOCATIONS.with(Cell::get) - before, 0);
    let score = tx.get(b"inbound_anomaly_score_pl1", &vars);
    assert_eq!(score, Some(&b"525"[..]));
    // The count sees an allocation.
    tx.set(b"new", &[b'v'; 10_000]);
    assert!(ALLOCATIONS.with(Cell::get) > before);
}

#[test]
fn a_store_can_move_to_another_thread() {
    fn send<T: Send>() {}
    send::<Tx>();
}

/// The store remembers where the names of the rules are, by their key numbers. The
/// numbers of another rule set must not lead to another variable.
#[test]
fn key_numbers_of_another_rule_set_do_no_harm() {
    let vars = Request::default();
    let first = rules(&["tx.a=1", "tx.b=2"]);
    let second = rules(&["tx.b=+10", "tx.a=+20", "tx.c=%{tx.a}-%{tx.b}"]);
    let mut tx = Tx::default();
    // A number is remembered from the second time on.
    let steps = [(&first, 0), (&first, 1), (&first, 0), (&first, 1)];
    for (rules, link) in steps.into_iter().chain([(&second, 0), (&second, 1)]) {
        apply(&mut tx, rules, link, &vars);
    }
    apply(&mut tx, &second, 2, &vars);
    apply(&mut tx, &first, 0, &vars);
    assert_eq!(tx.get(b"a", &vars), Some(&b"1"[..]));
    assert_eq!(tx.get(b"b", &vars), Some(&b"12"[..]));
    assert_eq!(tx.get(b"c", &vars), Some(&b"21-12"[..]));
}

/// How the text around a macro is read, as libmodsecurity 3.0.19 reads it: `%{}`
/// stands for nothing, a `%` pairs with the byte after it, so `%%{` starts no macro,
/// and a single `%` right after a macro is left out.
#[test]
fn percent_signs_around_a_macro() {
    let vars = Request::default();
    let cases = [
        ("x%{}", "x"),
        ("x%{}y", "xy"),
        ("%{}", ""),
        ("%%{tx.a}", "%%{tx.a}"),
        ("%%%{tx.a}", "%%AA"),
        ("%%%%{tx.a}", "%%%%{tx.a}"),
        ("a%%{tx.a}", "a%%{tx.a}"),
        ("%x%{tx.a}", "%xAA"),
        ("%{tx.a}%", "AA"),
        ("%{tx.a}%z", "AAz"),
        ("%{tx.a}%%{tx.a}", "AAAA"),
        ("%{tx.a}%%", "AA%"),
        ("%{tx.a}%{}%z", "AAz"),
        ("%{}%z", "z"),
        ("%{}%%{tx.a}", "AA"),
        ("50%", "50%"),
    ];
    for (text, expected) in cases {
        let value = format!("tx.b={text}");
        let tx = run(&["tx.a=AA", &value], &vars);
        assert_eq!(tx.get(b"b", &vars), Some(expected.as_bytes()), "{text}");
    }
    // The same in the name of a variable and in a number.
    let tx = run(&["tx.k%{}=1", "tx.n=+%{}5", "tx.m=-%{}5"], &vars);
    assert_eq!(tx.get(b"k", &vars), Some(&b"1"[..]));
    assert_eq!(tx.get(b"n", &vars), Some(&b"5"[..]));
    assert_eq!(tx.get(b"m", &vars), Some(&b"-5"[..]));
}
