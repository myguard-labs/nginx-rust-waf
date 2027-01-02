// Copyright (C) 2027 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

use waf_engine::seclang::{
    Action, Effect, Limits, Loaded, MemoryLoader, Number, Source, Support, Unsupported, load,
};

fn loaded(text: &str) -> Loaded {
    let mut support = Support::crs();
    support.actions.insert(Action::InitCol);
    load(
        Source {
            name: "main.conf".into(),
            bytes: text.as_bytes().into(),
        },
        &MemoryLoader::new(),
        &support,
        &Limits::default(),
    )
    .expect("valid configuration")
}

#[test]
fn continued_action_value_is_trimmed() {
    let rules = loaded("SecAction \"id:1,phase:2,pass,tag:example\\\r\n,log\"\r\n");
    assert!(rules.report.skips.is_empty());
    assert_eq!(rules.rules.meta[0].id, 1);
    let removed = loaded(
        "SecAction \"id:1,phase:2,pass,tag:example\\\r\n,log\"\r\nSecRuleRemoveByTag example\n",
    );
    assert_eq!(removed.rules.len(), 0);
}

#[test]
fn unsupported_macro_in_tag_and_other_action_is_reported() {
    for action in ["tag:%{GEO.a}", "initcol:%{GEO.a}"] {
        let rules = loaded(&format!("SecAction \"id:7,phase:2,pass,{action}\"\n"));
        assert_eq!(rules.report.skips.len(), 1, "{action}");
        assert_eq!(rules.report.skips[0].reason, Unsupported::Macro, "{action}");
        assert_eq!(rules.report.skips[0].item, "%{GEO.a}", "{action}");
        assert_eq!(rules.report.skips[0].line, 1);
    }
}

#[test]
fn positive_signed_increment_is_preserved() {
    let rules = loaded("SecAction \"id:1,phase:2,pass,setvar:tx.n=++12\"\n");
    assert!(rules.report.skips.is_empty());
    assert!(
        rules
            .rules
            .effects
            .get(rules.rules.links[0].effects)
            .iter()
            .any(|effect| matches!(
                effect,
                Effect::SetVar {
                    value: waf_engine::seclang::Assign::Add(Number::Fixed(12)),
                    ..
                }
            ))
    );
}

#[test]
fn removal_matches_literal_and_unkeyed_macro_text() {
    let rules = loaded(
        "SecAction \"id:1,phase:2,pass,msg:'literal'\"\nSecAction \"id:2,phase:2,pass,msg:'%{REQUEST_URI}'\"\nSecRuleRemoveByMsg literal\nSecRuleRemoveByMsg \"%{REQUEST_URI}\"\nSecRuleRemoveByMsg absent\n",
    );
    assert_eq!(rules.rules.len(), 0);
    assert_eq!(rules.report.skips.len(), 1);
    assert!(rules.report.skips[0].to_string().contains("absent"));
}

#[test]
fn removal_matches_empty_message() {
    let rules = loaded("SecAction \"id:1,phase:2,pass,msg:''\"\nSecRuleRemoveByMsg \"\"\n");
    assert_eq!(rules.rules.len(), 0);
    assert!(rules.report.skips.is_empty());
}
