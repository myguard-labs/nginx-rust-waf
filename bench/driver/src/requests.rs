// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The request set: the six ordinary ones are files, the hostile ones are built
//! here so that their sizes are visible and no large file is stored.

use std::fmt::Write;

const BROWSER: &str = "Host: shop.example\n\
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0\n\
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\n";

const COOKIE_BYTES: usize = 32 * 1024;
const MULTIPART_FIELDS: usize = 10_000;
const JSON_BYTES: usize = 131 * 1024;
const JSON_KEY_BYTES: usize = 64 * 1024;
const MATCHING_ARGS: usize = 5_000;
const XML_BYTES: usize = 130 * 1024;

fn get(extra: &str) -> Vec<u8> {
    format!("GET /products\n{BROWSER}{extra}\n\n").into_bytes()
}

fn post(content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "POST /api/cart\n{BROWSER}Content-Type: {content_type}\nContent-Length: {}\n\n{body}",
        body.len()
    )
    .into_bytes()
}

/// 32 KB of `a;` cookies.
fn cookies() -> Vec<u8> {
    get(&format!("Cookie: {}", "a;".repeat(COOKIE_BYTES / 2)))
}

fn multipart() -> Vec<u8> {
    let mut body = String::new();
    for i in 0..MULTIPART_FIELDS {
        let _ = write!(
            body,
            "--b\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv\r\n"
        );
    }
    body.push_str("--b--\r\n");
    post("multipart/form-data; boundary=b", &body)
}

/// Many values under one long parent key: each argument name repeats the key.
fn json_long_key() -> Vec<u8> {
    let mut body = format!("{{\"{}\":[1", "k".repeat(JSON_KEY_BYTES));
    while body.len() + 4 <= JSON_BYTES {
        body.push_str(",1");
    }
    body.push_str("]}");
    post("application/json", &body)
}

/// One rule family matching in every argument.
fn many_matches() -> Vec<u8> {
    let body: Vec<String> = (0..MATCHING_ARGS)
        .map(|i| format!("a{i}=%3Cscript%3Ealert(1)%3C%2Fscript%3E"))
        .collect();
    post("application/x-www-form-urlencoded", &body.join("&"))
}

fn xml_many_matches() -> Vec<u8> {
    let element =
        "<i v=\"&lt;script&gt;alert(1)&lt;/script&gt;\">&lt;script&gt;alert(1)&lt;/script&gt;</i>";
    let mut body = String::from("<?xml version=\"1.0\"?><r>");
    while body.len() + element.len() + 4 <= XML_BYTES {
        body.push_str(element);
    }
    body.push_str("</r>");
    post("text/xml", &body)
}

pub const NAMES: [&str; 11] = [
    "1_get_small",
    "2_get_browser",
    "3_form_post",
    "4_json_post",
    "5_json_16k",
    "6_attack_get",
    "h1_cookies",
    "h2_multipart",
    "h3_json_long_key",
    "h4_many_matches",
    "h5_xml_matches",
];

pub fn bytes(name: &str) -> Vec<u8> {
    match name {
        "1_get_small" => include_bytes!("../../requests/1_get_small.req").to_vec(),
        "2_get_browser" => include_bytes!("../../requests/2_get_browser.req").to_vec(),
        "3_form_post" => include_bytes!("../../requests/3_form_post.req").to_vec(),
        "4_json_post" => include_bytes!("../../requests/4_json_post.req").to_vec(),
        "5_json_16k" => include_bytes!("../../requests/5_json_16k.req").to_vec(),
        "6_attack_get" => include_bytes!("../../requests/6_attack_get.req").to_vec(),
        "h1_cookies" => cookies(),
        "h2_multipart" => multipart(),
        "h3_json_long_key" => json_long_key(),
        "h4_many_matches" => many_matches(),
        "h5_xml_matches" => xml_many_matches(),
        _ => unreachable!("unknown request {name}"),
    }
}

#[cfg(test)]
mod tests {
    use bench_harness::Request;

    use super::*;

    #[test]
    fn every_request_parses_and_declares_its_body_length() {
        for name in NAMES {
            let r = Request::parse(&bytes(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
            if let Some(length) = r.header("content-length") {
                assert_eq!(length.parse::<usize>().unwrap(), r.body.len(), "{name}");
            }
        }
    }

    #[test]
    fn hostile_sizes() {
        let r = Request::parse(&cookies()).unwrap();
        assert_eq!(r.header("cookie").unwrap().len(), COOKIE_BYTES);
        let body = Request::parse(&json_long_key()).unwrap().body;
        assert!((JSON_BYTES - 4..=JSON_BYTES).contains(&body.len()));
        assert!(Request::parse(&xml_many_matches()).unwrap().body.len() <= XML_BYTES);
    }
}
