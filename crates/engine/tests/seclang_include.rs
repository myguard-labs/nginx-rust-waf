// Copyright (C) 2027 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

use waf_engine::seclang::{Error, Limits, Loaded, MemoryLoader, Source, Support, load};

fn run(text: &str, files: &MemoryLoader, limits: &Limits) -> Result<Loaded, Error> {
    let first = Source {
        name: "main.conf".into(),
        bytes: text.as_bytes().into(),
    };
    load(first, files, &Support::crs(), limits)
}

#[test]
fn includes_keep_file_and_rule_order() {
    let files: MemoryLoader = [
        ("rule files/b.conf", "SecAction \"id:10,phase:2,pass\"\n"),
        (
            "rule files/a.conf",
            "SecAction \"id:90,phase:2,pass\"\niNcLuDe nested/extra.conf",
        ),
        (
            "rule files/nested/extra.conf",
            "SecAction \"id:60,phase:2,pass\"\n",
        ),
    ]
    .into_iter()
    .collect();
    let loaded = run(
        "SecAction \"id:40,phase:2,pass\"\r\n\
         INCLUDE \"rule files/*.conf\"\r\n\
         SecAction \"id:30,phase:2,pass\"\r\n",
        &files,
        &Limits::default(),
    )
    .expect("valid includes");
    let names: Vec<_> = loaded.rules.files.iter().map(AsRef::as_ref).collect();
    assert_eq!(
        names,
        [
            "main.conf",
            "rule files/a.conf",
            "rule files/b.conf",
            "rule files/nested/extra.conf",
        ]
    );
    let positions: Vec<_> = loaded
        .rules
        .meta
        .iter()
        .map(|meta| (meta.id, names[meta.file as usize], meta.line))
        .collect();
    assert_eq!(
        positions,
        [
            (40, "main.conf", 1),
            (90, "rule files/a.conf", 1),
            (60, "rule files/nested/extra.conf", 1),
            (10, "rule files/b.conf", 1),
            (30, "main.conf", 3),
        ]
    );
}

#[test]
fn included_file_reports_trailing_input_on_the_continued_line() {
    let files: MemoryLoader = [
        (
            "more.conf",
            "# comment\r\nInclude \"leaf.conf\" \\\r\n  extra\r\n",
        ),
        ("leaf.conf", ""),
    ]
    .into_iter()
    .collect();
    let error = run("Include more.conf\n", &files, &Limits::default()).expect_err("trailing input");
    assert_eq!(
        error.to_string(),
        "more.conf:3: unexpected text after the directive"
    );
}

#[test]
fn includes_respect_depth_and_file_limits() {
    let files: MemoryLoader = [
        ("more.conf", "# comment\nInclude leaf.conf\n"),
        ("leaf.conf", ""),
    ]
    .into_iter()
    .collect();
    let text = "Include more.conf\n";
    let limits = Limits {
        depth: 2,
        files: 3,
        ..Limits::default()
    };
    let loaded = run(text, &files, &limits).expect("exactly at both limits");
    assert_eq!(loaded.report.counts.files, 3);

    let error = run(text, &files, &Limits { depth: 1, ..limits }).expect_err("too deep");
    assert_eq!(error.to_string(), "more.conf:2: more than 1 nested files");

    let error = run(text, &files, &Limits { files: 2, ..limits }).expect_err("too many files");
    assert_eq!(
        error.to_string(),
        "more.conf:2: cannot include leaf.conf: more than 2 files"
    );
}
