# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes transaction.tv: what libmodsecurity 3.0.19 does with a rule set and one
request. The format is in crates/engine/tests/vectors/transaction/FORMAT.

Usage: transaction_cases.py REFERENCE_TOOL DIRECTORY
"""
import os
import pathlib
import subprocess
import sys
import tempfile

# The TX variables that the tool prints: a value is read by copying it into one.
SLOTS = ["anomaly_score", "blocking_inbound_anomaly_score",
         "detection_inbound_anomaly_score", "inbound_anomaly_score",
         "inbound_anomaly_score_pl1", "inbound_anomaly_score_pl2",
         "inbound_anomaly_score_pl3", "inbound_anomaly_score_pl4",
         "http_violation_score", "lfi_score", "php_injection_score",
         "rce_score", "rfi_score", "session_fixation_score",
         "sql_injection_score", "xss_score"]

BASE = ["SecRuleEngine On", "SecRequestBodyAccess On"]
FORM = ("Content-Type", "application/x-www-form-urlencoded")
CASES = []


def case(name, rules, uri="/", headers=(), body=None, read=(), ctype=FORM[1], data=()):
    """One case: the rules, a request and the TX variables to read. A body gets a
    Content-Type of ctype, none when that is None. data holds (name, line) pairs:
    the lines of the files that the rules name."""
    method = "GET" if body is None else "POST"
    if body is not None and ctype is not None:
        headers = [("Content-Type", ctype), *headers]
    CASES.append((name, rules, method, uri, list(headers), body or "", list(read), list(data)))


def acts(number, phase, extra):
    head = f"id:{number},phase:{phase},pass,log"
    return f"{head},{extra}" if extra else head


def rule(number, target, operator, extra="", phase=2):
    return f'SecRule {target} "{operator}" "{acts(number, phase, extra)}"'


def link(target, operator, extra="t:none"):
    # 3.0.19 does not load a link without actions when a rule follows it.
    return f'    SecRule {target} "{operator}" "{extra}"'


def action(number, extra="", phase=2):
    # 3.0.19 reports a SecAction only when it has a msg.
    head = acts(number, phase, extra)
    return f'SecAction "{head},msg:\'a\'"'


def chains():
    """Chains of 1 to 5 links: a full match and a failure at each link. Each link
    adds 1 to its own variable, so the values show how far the chain ran."""
    for length in range(1, 6):
        rules = []
        for k in range(1, length + 1):
            extra = [f"setvar:tx.l{k}=+1"]
            if k < length:
                extra.append("chain")
            target = f"REQUEST_HEADERS:x-{k}"
            if k == 1:
                rules.append(rule(1, target, "@streq 1", ",".join(extra)))
            else:
                rules.append(link(target, "@streq 1", ",".join(extra)))
        for fail in range(length + 1):
            headers = [(f"x-{k}", "0" if k == fail else "1") for k in range(1, length + 1)]
            what = "matches" if fail == 0 else f"link {fail} fails"
            case(f"chain of {length}, {what}", rules, headers=headers,
                 read=[f"l{k}" for k in range(1, length + 1)])


def scores():
    case("score once per matching value",
         [rule(1, "ARGS", "@rx .", "setvar:tx.n=+5")], uri="/?a=1&b=2&c=3", read=["n"])
    case("score only for the values that match",
         [rule(1, "ARGS", "@streq x", "setvar:tx.n=+1")], uri="/?a=x&b=y&c=x", read=["n"])
    case("score per value in both links of a chain",
         [rule(1, "ARGS_GET", "@rx .", "setvar:tx.a=+1,chain"),
          link("REQUEST_COOKIES", "@rx .", "setvar:tx.b=+1")],
         uri="/?a=1&b=2", headers=[("Cookie", "c=1; d=2; e=3")], read=["a", "b"])
    case("starter setvar stays when the chain fails, once per value",
         [rule(1, "ARGS", "@rx .", "setvar:tx.a=+1,chain"),
          link("REQUEST_METHOD", "@streq POST", "setvar:tx.b=+1")],
         uri="/?a=1&b=2", read=["a", "b"])
    case("setvar of the links runs first link first",
         [rule(1, "REQUEST_METHOD", "@streq GET", "setvar:tx.o=%{tx.o}a,chain"),
          link("REQUEST_METHOD", "@streq GET", "setvar:tx.o=%{tx.o}b,chain"),
          link("REQUEST_METHOD", "@streq GET", "setvar:tx.o=%{tx.o}c")], read=["o"])
    case("a later link reads what the starter set",
         [rule(1, "REQUEST_METHOD", "@streq GET", "setvar:tx.go=1,chain"),
          link("TX:go", "@eq 1")])


def captures():
    head = "REQUEST_HEADERS:x-a"
    case("capture of a group that took no part keeps the old value",
         [rule(1, head, "@rx (a)(b)", "capture"),
          rule(2, head, "@rx (a)(z)?", "capture")],
         headers=[("x-a", "ab")], read=["0", "1", "2"])
    case("capture of an alternative that took no part",
         [action(1, "setvar:tx.1=old1,setvar:tx.2=old2"),
          rule(2, head, "@rx (x)|(y)", "capture")],
         headers=[("x-a", "y")], read=["0", "1", "2"])
    case("capture of an empty group replaces the old value",
         [action(1, "setvar:tx.1=old"), rule(2, head, "@rx a(x*)b", "capture")],
         headers=[("x-a", "ab")], read=["0", "1"])
    case("failed match keeps the captures",
         [action(1, "setvar:tx.0=old0,setvar:tx.1=old1"),
          rule(2, head, "@rx (z)", "capture")],
         headers=[("x-a", "ab")], read=["0", "1"])
    case("without capture the variables stay",
         [action(1, "setvar:tx.1=old"), rule(2, head, "@rx (a)")],
         headers=[("x-a", "a")], read=["0", "1"])
    case("capture under a negated rx that the operator matched",
         [rule(1, head, "!@rx (a)b", "capture")],
         headers=[("x-a", "ab")], read=["0", "1"])
    case("capture under a negated rx that the operator did not match",
         [action(1, "setvar:tx.0=old"), rule(2, head, "!@rx (z)", "capture")],
         headers=[("x-a", "ab")], read=["0", "1"])
    case("repeated group that can be empty, read by a later rule",
         [rule(1, head, "@rx (a*)+", "capture"), rule(2, "TX:1", "@streq aaa"),
          rule(3, "TX:1", "@rx ^$")],
         headers=[("x-a", "aaa")], read=["0", "1"])
    case("repeated group that can be empty, on no a",
         [rule(1, head, "@rx (a*)+", "capture"), rule(2, "&TX:1", "@eq 1")],
         headers=[("x-a", "b")], read=["0", "1"])
    case("capture is seen by setvar of the same rule",
         [rule(1, head, "@rx k=(\\d+)", "capture,setvar:tx.n=+%{tx.1}")],
         headers=[("x-a", "k=42")], read=["n"])
    case("capture of one link is the target of the next",
         [rule(1, head, "@rx ^(\\w+):", "capture,chain"),
          link("TX:1", "@streq user", "setvar:tx.n=+1")],
         headers=[("x-a", "user:x")], read=["n", "1"])
    case("eleven groups",
         [rule(1, head, "@rx (a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)", "capture")],
         headers=[("x-a", "abcdefghijk")], read=["9", "10", "11"])
    case("capture with pm",
         [rule(1, head, "@pm foo bar", "capture")],
         headers=[("x-a", "xxbarxx")], read=["0", "1"])
    case("capture with streq",
         [rule(1, head, "@streq abc", "capture")],
         headers=[("x-a", "abc")], read=["0"])


def multi_match():
    head = "REQUEST_HEADERS:x-a"
    count = "setvar:tx.n=+1"
    for name, value, pattern, transforms in [
            ("original and lowercased both match", "AbC", "(?i)abc", "t:lowercase"),
            ("only the lowercased value matches", "AbC", "^abc", "t:lowercase"),
            ("only the original value matches", "AbC", "AbC", "t:lowercase"),
            ("a step that changes nothing adds no value", "abc", "abc", "t:lowercase"),
            ("two steps that both change", "A B", "(?i)a ?b",
             "t:lowercase,t:removeWhitespace"),
            ("second step changes nothing", "AB", "(?i)ab",
             "t:lowercase,t:removeWhitespace"),
            ("first step changes nothing", "a b", "a ?b",
             "t:lowercase,t:removeWhitespace")]:
        case(f"multiMatch, {name}",
             [rule(1, head, f"@rx {pattern}", f"t:none,{transforms},multiMatch,{count}")],
             headers=[("x-a", value)], read=["n"])
    case("without multiMatch only the last value",
         [rule(1, head, "@rx (?i)abc", f"t:none,t:lowercase,{count}")],
         headers=[("x-a", "AbC")], read=["n"])


def negation():
    case("negated, one of two values matches",
         [rule(1, "ARGS", "!@streq x", "setvar:tx.n=+1")], uri="/?a=x&b=y", read=["n"])
    case("negated, every value equals",
         [rule(1, "ARGS", "!@streq x", "setvar:tx.n=+1")], uri="/?a=x&b=x", read=["n"])
    case("negated on a missing variable does not match",
         [rule(1, "ARGS:none", "!@streq x")], uri="/?a=x")
    case("count of a missing argument",
         [rule(1, "&ARGS:none", "@eq 0"), rule(2, "&ARGS:a", "@eq 0")], uri="/?a=x")
    case("count of all arguments, repeated names too",
         [rule(1, "&ARGS", "@eq 3", "setvar:tx.n=%{MATCHED_VAR}")],
         uri="/?a=1&a=2&b=3", read=["n"])
    case("count of a name ignores case",
         [rule(1, "&ARGS:A", "@eq 2")], uri="/?a=1&A=2")
    case("count of a missing header and a missing TX variable",
         [rule(1, "&REQUEST_HEADERS:x-no", "@eq 0"), rule(2, "&TX:no", "@eq 0")])
    case("count under negation",
         [rule(1, "&ARGS", "!@eq 0")], uri="/?a=1")


def reported():
    case("a SecAction without msg is not reported",
         ['SecAction "id:1,phase:2,pass,log,setvar:tx.n=+1"', action(2)], read=["n"])
    case("a rule without msg is reported", [rule(1, "REQUEST_METHOD", "@unconditionalMatch")])

    def quiet(extra, operator="@contains a", log="nolog"):
        acted = f"id:1,phase:2,pass,{log}" + (f",{extra}" if extra else "")
        return f'SecRule ARGS "{operator}" "{acted}"'

    many = "multiMatch"
    hit, miss = "@contains a", "@contains z"
    for name, rules in [
            ("nolog", [quiet("")]),
            ("log and then nolog", [quiet("", log="log,nolog")]),
            ("nolog and multiMatch", [quiet(many)]),
            ("nolog and multiMatch, two values", [quiet(f"t:lowercase,{many}", "@rx (?i)a")]),
            ("nolog and multiMatch, negated", [quiet(many, "!@contains z")]),
            ("nolog and multiMatch, no match", [quiet(many, miss)]),
            ("nolog chain", [quiet("chain"), link("ARGS", hit)]),
            ("nolog chain, multiMatch in link 1",
             [quiet(f"{many},chain"), link("ARGS", hit)]),
            ("nolog chain, multiMatch in link 2",
             [quiet("chain"), link("ARGS", hit, f"t:none,{many}")]),
            ("nolog chain, multiMatch in link 1, link 2 fails",
             [quiet(f"{many},chain"), link("ARGS", miss)]),
            ("nolog chain, multiMatch in link 2, link 2 fails",
             [quiet("chain"), link("ARGS", miss, f"t:none,{many}")]),
            ("nolog chain, multiMatch in link 2, link 1 fails",
             [quiet("chain", miss), link("ARGS", hit, f"t:none,{many}")])]:
        # The second rule shows that the request came this far.
        case(f"reported: {name}", [*rules, rule(2, "ARGS", hit)], uri="/?q=a&r=Aa")


def targets():
    count = "setvar:tx.n=+1"
    two = "/?a=x&b=x&ab=x"
    for name, target, uri in [
            ("a removed argument", "ARGS|!ARGS:a", two),
            ("a removal in another case", "ARGS|!ARGS:A", two),
            ("a removal before the collection", "!ARGS:a|ARGS", two),
            ("a removal by key regex", "ARGS|!ARGS:/^a/", two),
            ("a removal by key regex ignores case", "ARGS|!ARGS:/^A/", two),
            ("a key regex", "ARGS:/^a/", two),
            ("a key regex ignores case", "ARGS:/^AB$/", two),
            ("a name matches in every case", "ARGS:ab", "/?ab=x&AB=x&Ab=x&b=x"),
            ("a removal of all cases of a name", "ARGS|!ARGS:ab", "/?ab=x&AB=x&b=x"),
            ("a removed argument name", "ARGS_NAMES|!ARGS_NAMES:a", two)]:
        operator = "@rx ." if "NAMES" in target else "@streq x"
        case(f"target: {name}", [rule(1, target, operator, count)], uri=uri, read=["n"])
    case("target: argument names keep their case",
         [rule(1, "ARGS_NAMES", "@streq Ab", count)], uri="/?ab=1&Ab=2", read=["n"])
    case("target: a removed cookie leaves the argument of that name",
         [rule(1, "ARGS|REQUEST_COOKIES|!REQUEST_COOKIES:a", "@streq x", count)],
         uri="/?a=x", headers=[("Cookie", "a=x; b=x")], read=["n"])
    case("target: form arguments join the query",
         [rule(1, "ARGS", "@streq x", count), rule(2, "ARGS_POST", "@streq x"),
          rule(3, "ARGS_GET:p", "@streq x")],
         uri="/?a=x", body="p=x", read=["n"])


def skips():
    hit = "@streq GET"
    jump = rule(1, "REQUEST_METHOD", hit, "skipAfter:END", phase=1)
    after = [rule(3, "REQUEST_METHOD", hit, phase=1), rule(4, "REQUEST_METHOD", hit)]
    case("skipAfter, marker directly after the jump",
         [jump, "SecMarker END", *after])
    case("skipAfter, marker later",
         [jump, rule(2, "REQUEST_METHOD", hit, phase=1), "SecMarker END", *after])
    case("skipAfter, marker missing: rest of the phase, next phase runs",
         [jump, rule(2, "REQUEST_METHOD", hit, phase=1), *after,
          action(5, phase=1), action(6)])
    case("skipAfter, marker before the jump",
         ["SecMarker END", jump, *after])
    case("skipAfter skips only its own phase",
         [jump, rule(2, "REQUEST_METHOD", hit), rule(5, "REQUEST_METHOD", hit, phase=1),
          "SecMarker END", *after])
    case("skipAfter of another phase does not cross into this one",
         [rule(1, "REQUEST_METHOD", hit, "skipAfter:END", phase=2),
          rule(2, "REQUEST_METHOD", hit, phase=1), rule(3, "REQUEST_METHOD", hit),
          "SecMarker END", rule(4, "REQUEST_METHOD", hit)])
    case("skipAfter of a rule that does not match",
         [rule(1, "REQUEST_METHOD", "@streq PUT", "skipAfter:END"),
          rule(2, "REQUEST_METHOD", hit), "SecMarker END"])
    case("skipAfter from a SecAction",
         [action(1, "skipAfter:END"), action(2), "SecMarker END", action(3)])
    chain = [rule(1, "REQUEST_METHOD", hit, "skipAfter:END,chain"),
             link("ARGS:a", "@streq 1")]
    rest = [rule(2, "REQUEST_METHOD", hit), "SecMarker END", action(3)]
    case("skipAfter of a chain that matches", chain + rest, uri="/?a=1")
    case("skipAfter of a chain that fails", chain + rest, uri="/?a=0")
    case("skipAfter takes the first marker of the name",
         [action(1, "skipAfter:END"), action(2), "SecMarker END", action(3),
          "SecMarker END", action(4)])


def matched():
    count = "setvar:tx.n=+1"
    starter = rule(1, "ARGS", "@rx ^x", "chain")
    uri = "/?a=x1&b=x2&c=y"
    case("MATCHED_VARS is the target of the next link",
         [starter, link("MATCHED_VARS", "@rx .", count)], uri=uri, read=["n"])
    case("MATCHED_VARS_NAMES is the target of the next link",
         [starter, link("MATCHED_VARS_NAMES", "@rx ^ARGS:[ab]$", count)], uri=uri, read=["n"])
    case("MATCHED_VAR with one match",
         [rule(1, "ARGS", "@rx ^y", "chain"),
          link("MATCHED_VAR", "@streq y", "setvar:tx.v=%{MATCHED_VAR},"
                                           "setvar:tx.w=%{MATCHED_VAR_NAME}")],
         uri=uri, read=["v", "w"])
    case("MATCHED_VAR in setvar is the value of each match",
         [rule(1, "ARGS", "@rx ^x", "setvar:tx.k_%{MATCHED_VAR}=%{MATCHED_VAR_NAME}")],
         uri=uri, read=["k_x1", "k_x2", "k_y"])
    case("MATCHED_VAR holds the transformed value",
         [rule(1, "ARGS:a", "@streq ab", "t:lowercase,chain"),
          link("MATCHED_VAR", "@streq ab", count),
          rule(2, "ARGS:a", "@streq ab", "t:lowercase,setvar:tx.v=%{MATCHED_VAR}")],
         uri="/?a=AB", read=["n", "v"])
    case("MATCHED_VARS grows with each link",
         [starter, link("REQUEST_METHOD", "@streq GET", "chain"),
          link("MATCHED_VARS", "@rx .", count)], uri=uri, read=["n"])
    case("MATCHED_VARS of the next link is not extended while it is read",
         [rule(1, "ARGS", "@rx ^x", "chain"),
          link("MATCHED_VARS", "@rx .", "chain"),
          link("MATCHED_VARS", "@rx .", count)], uri="/?a=x1", read=["n"])
    case("MATCHED_VARS is cleared after the rule",
         [rule(1, "ARGS", "@rx ^x"), rule(2, "&MATCHED_VARS", "@eq 0"),
          rule(3, "&MATCHED_VAR", "@eq 0")], uri=uri)
    case("MATCHED_VARS is cleared after a chain that fails",
         [rule(1, "ARGS", "@rx ^x", "chain"), link("REQUEST_METHOD", "@streq PUT"),
          rule(2, "&MATCHED_VARS", "@eq 0")], uri=uri)


def tx():
    case("tx: a change between two rules is seen",
         [action(1, "setvar:tx.a=1"), rule(2, "TX:a", "@streq 1"),
          action(3, "setvar:tx.a=2"), rule(4, "TX:a", "@streq 1"),
          rule(5, "TX:a", "@streq 2")])
    case("tx: a change between phases is seen",
         [rule(1, "TX:a", "@streq 1", phase=2), action(2, "setvar:tx.a=1", phase=1)])
    case("tx: names ignore case",
         [action(1, "setvar:tx.Name=+1,setvar:tx.NAME=+1"), rule(2, "TX:name", "@eq 2")],
         read=["name"])
    case("tx: a name made from a value",
         [rule(1, "ARGS", "@rx ^\\d", "setvar:tx.k_%{MATCHED_VAR}=+1"),
          rule(2, "&TX:/^k_/", "@eq 2")],
         uri="/?a=1&b=2&c=1", read=["k_1", "k_2"])
    case("tx: a key regex as target",
         [action(1, "setvar:tx.p_a=1,setvar:tx.P_b=1,setvar:tx.q=1"),
          rule(2, "TX:/^p_/", "@eq 1", "setvar:tx.n=+1")], read=["n"])
    case("tx: a removed name of a key regex",
         [action(1, "setvar:tx.p_a=1,setvar:tx.p_b=1"),
          rule(2, "TX:/^p_/|!TX:p_a", "@eq 1", "setvar:tx.n=+1")], read=["n"])
    case("tx: a key regex that sees a variable set just before",
         [rule(1, "TX:/^p_/", "@eq 1", "setvar:tx.n=+1"), action(2, "setvar:tx.p_late=1"),
          rule(3, "TX:/^p_/", "@eq 1", "setvar:tx.m=+1")], read=["n", "m"])
    case("tx: unset removes the variable",
         [action(1, "setvar:tx.a=1"), action(2, "setvar:!tx.a"),
          rule(3, "&TX:a", "@eq 0")], read=["a"])
    case("tx: a macro as operator argument",
         [action(1, "setvar:tx.want=%{REQUEST_HEADERS.x-a}"),
          rule(2, "ARGS:a", "@streq %{tx.want}")],
         uri="/?a=hello", headers=[("x-a", "hello")])
    case("tx: a number from a variable as operator argument",
         [action(1, "setvar:tx.max=3"), rule(2, "&ARGS", "@gt %{tx.max}")],
         uri="/?a=1&b=2&c=3&d=4")


def removals():
    hit = "@streq GET"

    def by(ctl, issuer_extra="", target="REQUEST_METHOD"):
        return rule(1, target, hit, f"ctl:{ctl}{issuer_extra}", phase=1)

    second = rule(2, "REQUEST_METHOD", hit, "tag:t-a", phase=1)
    third = rule(3, "REQUEST_METHOD", hit, "tag:t-b")
    plain = action(4, "tag:t-a", phase=1)
    case("ctl ruleRemoveById", [by("ruleRemoveById=2"), second, third])
    case("ctl ruleRemoveById of a range", [by("ruleRemoveById=2-3"), second, third])
    case("ctl ruleRemoveById reaches the next phase",
         [by("ruleRemoveById=3"), second, third])
    case("ctl ruleRemoveById of a rule that already ran",
         [rule(2, "REQUEST_METHOD", hit, phase=1), by("ruleRemoveById=2"), third])
    case("ctl ruleRemoveByTag", [by("ruleRemoveByTag=t-a"), second, third])
    case("ctl ruleRemoveById of a SecAction",
         [action(1, "ctl:ruleRemoveById=4", phase=1), plain, third])
    case("ctl ruleRemoveById of a SecAction, from a rule",
         [by("ruleRemoveById=4"), plain, third])
    case("ctl ruleRemoveByTag of a SecAction", [by("ruleRemoveByTag=t-a"), plain, third])
    case("ctl from a SecAction removes a rule",
         [action(1, "ctl:ruleRemoveById=2", phase=1), second, third])
    case("ctl of a chain that fails does not run",
         [rule(1, "REQUEST_METHOD", hit, "ctl:ruleRemoveById=2,chain", phase=1),
          link("ARGS:a", "@streq 1"), second])
    case("ctl of a later link runs when the chain matches",
         [rule(1, "REQUEST_METHOD", hit, "chain", phase=1),
          link("ARGS:a", "@streq 1", "ctl:ruleRemoveById=2"), second], uri="/?a=1")
    case("ctl of a matched link does not run when a later link fails",
         [rule(1, "REQUEST_METHOD", hit, "chain", phase=1),
          link("REQUEST_METHOD", hit, "ctl:ruleRemoveById=2,chain"),
          link("ARGS:a", "@streq 1"), second])
    case("ctl ruleRemoveById removes a whole chain",
         [by("ruleRemoveById=2"),
          rule(2, "REQUEST_METHOD", hit, "setvar:tx.a=+1,chain", phase=1),
          link("REQUEST_METHOD", hit, "setvar:tx.b=+1")], read=["a", "b"])

    uri = "/?a=x&b=x"
    count = "setvar:tx.n=+1"
    victim = rule(2, "ARGS", "@streq x", f"tag:t-a,{count}")
    other = rule(3, "ARGS", "@streq x", "setvar:tx.m=+1")
    for name, ctl in [
            ("ruleRemoveTargetById", "ruleRemoveTargetById=2;ARGS:a"),
            ("ruleRemoveTargetById, key in another case", "ruleRemoveTargetById=2;ARGS:A"),
            ("ruleRemoveTargetById of a collection", "ruleRemoveTargetById=2;ARGS"),
            ("ruleRemoveTargetById, variable in another case", "ruleRemoveTargetById=2;args:a"),
            ("ruleRemoveTargetByTag", "ruleRemoveTargetByTag=t-a;ARGS:a"),
            ("ruleRemoveTargetById of another collection", "ruleRemoveTargetById=2;ARGS_GET:a")]:
        case(f"ctl {name}", [by(ctl), victim, other], uri=uri, read=["n", "m"])
    case("ctl ruleRemoveTargetById leaves the argument for a cookie removal",
         [by("ruleRemoveTargetById=2;REQUEST_COOKIES:a"),
          rule(2, "ARGS|REQUEST_COOKIES", "@streq x", count)],
         uri="/?a=x", headers=[("Cookie", "a=x")], read=["n"])
    case("ctl ruleRemoveTargetById in a link of a chain",
         [by("ruleRemoveTargetById=2;ARGS:a"),
          rule(2, "ARGS", "@streq x", "setvar:tx.n=+1,chain"),
          link("ARGS", "@streq x", "setvar:tx.m=+1")], uri=uri, read=["n", "m"])
    case("ctl ruleRemoveTargetByTag of a SecAction changes nothing",
         [by("ruleRemoveTargetByTag=t-a;ARGS:a"), plain, third])


def counts():
    """Counts together with a removed target. tx.n is the count that was inspected,
    tx.t how many of them there were."""
    uri = "/?a=x&b=x&a=y"
    seen = "setvar:'tx.n=%{MATCHED_VAR}',setvar:tx.t=+1"

    def one(name, target, *more):
        case(f"count: {name}", [*more, rule(2, target, "@ge 0", f"tag:t-a,{seen}")],
             uri=uri, read=["n", "t"])

    def removed(target):
        return rule(1, "REQUEST_METHOD", "@streq GET",
                    f"ctl:ruleRemoveTargetById=2;{target}", phase=1)

    one("a collection", "&ARGS")
    one("a collection without an argument", "&ARGS|!ARGS:a")
    one("a collection without a key regex", "&ARGS|!ARGS:/^a/")
    one("a collection without itself", "&ARGS|!ARGS")
    one("an argument without itself", "&ARGS:a|!ARGS:a")
    one("an argument without the collection", "&ARGS:a|!ARGS")
    one("a collection, ctl removes an argument", "&ARGS", removed("ARGS:a"))
    one("a collection, ctl removes it", "&ARGS", removed("ARGS"))
    one("an argument, ctl removes it", "&ARGS:a", removed("ARGS:a"))
    one("an argument, ctl removes it in another case", "&ARGS:a", removed("ARGS:A"))
    one("an argument, ctl removes the collection", "&ARGS:a", removed("ARGS"))
    one("an argument, ctl removes another", "&ARGS:a", removed("ARGS:b"))


def peek(number, target, variable):
    """A rule that copies the single value of target into tx.variable."""
    return rule(number, target, "@unconditionalMatch",
                f"setvar:'tx.{variable}=%{{MATCHED_VAR}}'")


def facts(body, *extra):
    """What the body left behind: error, processor, raw body, sizes and counts.
    A raw body with line ends does not fit on a vector line: it is only counted."""
    raw = "&REQUEST_BODY" if "\r" in body else "REQUEST_BODY"
    targets = [("REQBODY_ERROR", "err"), ("REQBODY_PROCESSOR", "proc"),
               (raw, "body"), ("REQUEST_BODY_LENGTH", "len"),
               ("&ARGS_POST", "post"), ("&FILES", "nf"),
               ("FILES_COMBINED_SIZE", "size"), *extra]
    rules = [peek(100 + i, t, v) for i, (t, v) in enumerate(targets)]
    return rules, [v for _, v in targets]


def multipart(*parts, end=True):
    """A body with boundary B from (disposition parameters, content, more headers)."""
    out = ""
    for params, content, *more in parts:
        out += f"--B\r\nContent-Disposition: form-data; {params}\r\n"
        out += "".join(f"{h}\r\n" for h in more)
        out += f"\r\n{content}\r\n"
    return out + ("--B--\r\n" if end else "")


def bodies():
    mp = "multipart/form-data; boundary=B"
    json = "application/json"
    text = "text/plain"

    def one(name, body, ctype, *extra, more=()):
        rules, read = facts(body, *extra)
        case(f"body: {name}", [*more, *rules], body=body, ctype=ctype, read=read)

    form = "a=1&b=x+y%21&a=2"
    one("form", form, FORM[1], ("ARGS_POST:b", "b"), ("&ARGS_POST:a", "na"))
    one("form, empty", "", FORM[1])
    one("form, content type with a charset", "a=1", FORM[1] + "; charset=utf-8",
        ("ARGS_POST:a", "a"))
    one("form, bad escape", "a=%zz", FORM[1], ("ARGS_POST:a", "a"))
    one("no content type", "a=1", None)
    one("no content type, empty", "", None)
    one("unknown content type", "a=1", text)

    two = multipart(('name="f1"; filename="a.txt"', "hello"),
                    ('name="f2"; filename="b.bin"', "world!!"),
                    ('name="p"', "v"))
    rules, read = facts(two, ("ARGS_POST:p", "p"), ("FILES:f1", "f1"), ("FILES:f2", "f2"),
                        ("FILES_NAMES:f1", "n1"), ("FILES_NAMES:f2", "n2"))
    case("body: multipart, two files", rules, body=two, ctype=mp, read=read)
    case("body: multipart, part headers",
         [rule(1, "MULTIPART_PART_HEADERS", "@rx .", "setvar:tx.n=+1"),
          rule(2, "MULTIPART_PART_HEADERS:f1", "@rx ^Content-Type: a/b$",
               "setvar:tx.t=+1"),
          rule(3, "MULTIPART_PART_HEADERS:f1", "@beginsWith Content-Disposition:")],
         body=multipart(('name="f1"; filename="a.txt"', "x", "Content-Type: a/b"),
                        ('name="p"', "v")),
         ctype=mp, read=["n", "t"])
    for name, params in [
            ("filename* that differs", 'filename="a.txt"; filename*=UTF-8\'\'b.php'),
            ("filename* that is the same", 'filename="a.txt"; filename*=UTF-8\'\'a.txt'),
            ("filename* alone", "filename*=UTF-8''a%20b.php")]:
        body = multipart((f'name="f"; {params}', "data"))
        rules, read = facts(body, ("&FILES:f", "n"), ("FILES_NAMES:f", "nm"))
        for i, value in enumerate(["a.txt", "b.php", "a b.php"]):
            rules.append(rule(200 + i, "FILES", f"@streq {value}", f"setvar:tx.f{i}=+1"))
            read.append(f"f{i}")
        case(f"body: multipart, {name}", rules, body=body, ctype=mp, read=read)
    one("multipart, empty", "", mp, ("MULTIPART_UNMATCHED_BOUNDARY", "ub"))
    one("multipart, no parts", "--B--\r\n", mp, ("MULTIPART_UNMATCHED_BOUNDARY", "ub"))
    one("multipart, unmatched boundary",
        multipart(('name="p"', "v\r\n--C"), ('name="q"', "w")), mp,
        ("MULTIPART_UNMATCHED_BOUNDARY", "ub"), ("&ARGS_POST:q", "q"))
    one("multipart, no final boundary", multipart(('name="p"', "v"), end=False), mp,
        ("MULTIPART_UNMATCHED_BOUNDARY", "ub"))
    one("multipart, no boundary in the content type", multipart(('name="p"', "v")),
        "multipart/form-data")

    doc = '{"a":"x","b":[1,true,null],"c":{"d":""}}'
    # JSON values are in ARGS, not in ARGS_POST, and only after ctl chose JSON.
    values = [("&ARGS", "all"), ("ARGS:json.a", "a"), ("ARGS:json.c.d", "d"),
              ("&ARGS:json.b.array_0", "b0")]
    one("json", doc, json, *values)
    one("json, empty", "", json)
    one("json, broken", '{"a":"x",', json, ("ARGS:json.a", "a"))
    one("json, not json", "a=1", json)

    # 3.0.19 has no ctl value for multipart: such a rule does not load.
    def forced(kind):
        return rule(9, "REQUEST_METHOD", "@streq POST",
                    f"ctl:requestBodyProcessor={kind}", phase=1)

    one("ctl json on a json body", doc, json, *values, more=[forced("JSON")])
    one("ctl json on a text body", doc, text, *values, more=[forced("JSON")])
    one("ctl json on a form body", '{"a":"x"}', FORM[1], ("ARGS:json.a", "a"),
        ("&ARGS_POST:json.a", "pa"), more=[forced("JSON")])
    one("ctl json on an empty body", "", text, more=[forced("JSON")])
    one("ctl json on a broken body", '{"a":"x",', text, ("&ARGS", "all"),
        more=[forced("JSON")])
    one("ctl urlencoded on a text body", "a=1", text, ("ARGS_POST:a", "a"),
        more=[forced("URLENCODED")])
    one("ctl urlencoded on a json body", "a=1", json, ("ARGS_POST:a", "a"),
        more=[forced("URLENCODED")])
    one("ctl urlencoded without a content type", "a=1", None, ("ARGS_POST:a", "a"),
        more=[forced("URLENCODED")])

    # Two rules that choose: does the last one win?
    def twice(first, last):
        return [forced(first), forced(last).replace("id:9,", "id:10,")]

    args = [("&ARGS", "all"), ("&ARGS_POST", "np")]
    short = '{"a":"x"}'
    one("ctl json, then urlencoded, on a form", "a=1", FORM[1], *args,
        more=twice("JSON", "URLENCODED"))
    one("ctl json, then urlencoded, on a json document", short, FORM[1], *args,
        more=twice("JSON", "URLENCODED"))
    one("ctl json, then urlencoded, on a text body", "a=1", text, *args,
        more=twice("JSON", "URLENCODED"))
    one("ctl urlencoded, then json", short, FORM[1], *args,
        more=twice("URLENCODED", "JSON"))
    one("ctl xml, then urlencoded, on a form", "a=1", FORM[1], *args,
        more=twice("XML", "URLENCODED"))
    one("ctl xml, then urlencoded, on an xml document", "<r>x</r>", FORM[1], *args,
        ("&XML:/*", "nx"), more=twice("XML", "URLENCODED"))
    one("ctl json, then xml", "<r>x</r>", FORM[1], *args, ("&XML:/*", "nx"),
        more=twice("JSON", "XML"))
    one("ctl xml, then json", short, FORM[1], *args, ("&XML:/*", "nx"),
        more=twice("XML", "JSON"))


def matched_names():
    name = "setvar:'tx.n=%{MATCHED_VAR_NAME}'"
    seen = "setvar:'tx.v=%{MATCHED_VAR}'"
    both = f"{name},{seen}"
    query = "/?Ab=1&c=2"
    for what, target in [("all arguments", "&ARGS"), ("an argument", "&ARGS:Ab"),
                         ("an argument in another case", "&ARGS:aB"),
                         ("a missing argument", "&ARGS:No"),
                         ("a header", "&REQUEST_HEADERS:X-Ab"),
                         ("a TX key", "&TX:MyKey")]:
        case(f"name of a count of {what}",
             [action(1, "setvar:tx.MyKey=1"), rule(2, target, "@ge 0", both)],
             uri=query, headers=[("x-ab", "1")], read=["n", "v"])
    for what, target in [("as written", "TX:MyKey"), ("in another case", "TX:mykey"),
                         ("found by a key regex", "TX:/^my/")]:
        case(f"name of a TX key with capitals, {what}",
             [action(1, "setvar:tx.MyKey=Val"), rule(2, target, "@streq Val", both)],
             read=["n", "v"])
    seen = "setvar:'tx.n=%{MATCHED_VAR_NAME}',setvar:'tx.v=%{MATCHED_VAR}'"
    for what, sets in [
            ("set twice", ["tx.MyKey=1", "tx.mYkEY=2"]),
            ("added to", ["tx.MyKey=1", "tx.MYKEY=+1"]),
            ("removed and set again", ["tx.MyKey=1", "!tx.mykey", "tx.MYkey=2"]),
            ("removed and added again", ["tx.MyKey=1", "!tx.mykey", "tx.MYkey=+2"]),
            ("set by a macro, then as written", ["tx.%{REQUEST_HEADERS.x-ab}=1", "tx.ABC=2"])]:
        case(f"two spellings of a TX name, {what}",
             [*[action(i, f"setvar:{s}") for i, s in enumerate(sets, 1)],
              rule(8, "TX:/^[ma][yb]/", "@rx .", seen)],
             headers=[("x-ab", "aBc")], read=["n", "v"])


def xml_bodies():
    # What the XML parser gives is in vectors/body; here is what rules do with it.
    choose = rule(9, "REQUEST_METHOD", "@streq POST",
                  "ctl:requestBodyProcessor=XML", phase=1)
    seen = "setvar:'tx.%s=%%{MATCHED_VAR_NAME} %%{MATCHED_VAR}'"
    doc = '<r a="evil1" b="ok"><c d="evil2">evil3</c>more</r>'
    hit = "@contains evil"

    def one(name, body, rules, read):
        case(f"xml: {name}", [choose, *rules], body=body, ctype="text/xml", read=read)

    one("text and attributes", doc,
        [rule(1, "XML:/*", hit, f"setvar:tx.n=+1,{seen % 't'}"),
         rule(2, "XML://@*", hit, "setvar:tx.m=+1"),
         rule(3, "XML://@*", "@streq evil1", seen % "f"),
         rule(4, "ARGS", "@rx .")], ["n", "t", "m", "f"])
    both = rule(1, "XML:/*|XML://@*", hit, "tag:t-a,setvar:tx.n=+1")
    after = rule(2, "XML:/*|XML://@*", hit, "setvar:tx.m=+1")
    for what, path in [("text", "XML:/*"), ("attributes", "XML://@*")]:
        for form, rules in [
                ("in the rule", [rule(1, f"XML:/*|XML://@*|!{path}", hit, "setvar:tx.n=+1")]),
                ("by SecRuleUpdateTargetById", [both, f'SecRuleUpdateTargetById 1 "!{path}"']),
                ("by SecRuleUpdateTargetByTag",
                 [both, f'SecRuleUpdateTargetByTag t-a "!{path}"']),
                ("by ctl:ruleRemoveTargetById",
                 [action(8, f"ctl:ruleRemoveTargetById=1;{path}", phase=1), both]),
                ("by ctl:ruleRemoveTargetByTag",
                 [action(8, f"ctl:ruleRemoveTargetByTag=t-a;{path}", phase=1), both])]:
            one(f"{what} left out {form}", doc, [*rules, after], ["n", "m"])
    state = [peek(100, "REQBODY_ERROR", "err"), peek(101, "REQBODY_PROCESSOR", "proc"),
             peek(102, "&XML:/*", "nt"), peek(103, "&XML://@*", "na"),
             rule(1, "XML:/*", hit, "setvar:tx.t=+1"),
             rule(2, "XML://@*", hit, "setvar:tx.a=+1")]
    read = ["err", "proc", "nt", "na", "t", "a"]
    for name, body in [
            ("whole document", doc), ("empty body", ""), ("not xml", "evil"),
            ("broken document", '<r a="evil1"><c>evil2</r>'),
            ("internal DTD", '<!DOCTYPE r [<!ENTITY e "evil1">]><r a="evil2">&e;</r>')]:
        one(name, body, state, read)


def unicode_maps():
    """SecUnicodeMapFile and t:urlDecodeUni. Every case has one rule per expectation;
    the ids tell which values were as written."""
    pages = [
        "99 (before)", "0041:5a 1250:41 0043:5a",
        "20127 (US-ASCII)", "00a0:20 00ab:3c 2019:27 2018:27 ff07:27",
        "ff21:42 0041:61 00A1:4A", "00a2:41 00a2:42 3002:2c",
        "", "1251  (ANSI - Cyrillic)", "2019:41",
        "20127 (again)", "2019:42",
    ]
    data = [("map.txt", line) for line in pages]
    values = [("mapped", "%u2019", "'"), ("upper U", "%U2018", "'"),
              ("upper hex", "%u00AB", "<"), ("mapped full width", "%uff07", "'"),
              ("mapped over full width", "%uff21", "B"), ("mapped ASCII", "%u0041", "a"),
              ("upper hex in the map", "%u00a1", "J"), ("last entry wins", "%u00a2", "B"),
              ("preset", "%uff61", "."), ("preset replaced", "%u3002", ","),
              ("no entry", "%u0142", "B"), ("no entry, full width", "%uff5a", "z"),
              ("plain percent", "%2541", "%41"), ("percent in a value", "%u20zz", "%u20zz"),
              ("short", "%u00", "%u00"), ("plus", "a+%u00a0b", "a  b")]
    def load(page):
        return f"SecUnicodeMapFile map.txt {page}"
    def decoded(number, expected):
        return rule(number, "ARGS:a", f"@streq {expected}", "t:none,t:urlDecodeUni")
    for name, value, expected in values:
        # The argument is encoded once more: the parser of the query takes that off.
        uri = "/?a=" + value.replace("%", "%25").replace("+", "%2B")
        case(f"unicode map, {name}", [load(20127), decoded(1, expected)], uri=uri, data=data)
    euro = "/?a=%25u2019"
    case("no unicode map, low byte", [rule(1, "ARGS:a", "@rx ^\\x19$", "t:none,t:urlDecodeUni")],
         uri=euro)
    case("unicode map, rule before the directive",
         [decoded(1, "'"), load(20127)], uri=euro, data=data)
    case("unicode map, the last directive wins",
         [load(20127), load(1251), decoded(1, "A"), decoded(2, "'")], uri=euro, data=data)
    case("unicode map, a page starts at a code with its number",
         [load(1250), decoded(1, "Z")], uri="/?a=%25u0043", data=data)
    case("unicode map, nothing before that code is read",
         [load(1250), decoded(1, "Z")], uri="/?a=%25u0041", data=data)
    case("unicode map, other transformations do not read it",
         [load(20127), rule(1, "ARGS:a", "@streq '", "t:none,t:jsDecode")],
         uri="/?a=%5Cu2019", data=data)


def engine_switch():
    """ctl:ruleEngine. Logging (and so every probe) is off too once the engine is
    off, so these cases compare the reported ids only."""
    hit = "@streq GET"

    def switch(number, value, phase=1, extra=""):
        more = f",{extra}" if extra else ""
        return rule(number, "REQUEST_METHOD", "@unconditionalMatch",
                    f"ctl:ruleEngine={value}{more}", phase=phase)

    def later(number, phase):
        return rule(number, "REQUEST_METHOD", "@unconditionalMatch", phase=phase)

    rest = [later(2, 1), action(3, phase=1), later(4, 2), action(5, phase=2)]
    for value in ["On", "Off", "DetectionOnly", "off", "OFF", "detectiononly"]:
        case(f"ruleEngine={value} in phase 1", [switch(1, value), *rest])
    case("ruleEngine=Off in phase 2", [later(1, 1), switch(2, "Off", 2), later(3, 2),
                                       action(4)])
    case("ruleEngine=Off from a SecAction",
         [action(1, "ctl:ruleEngine=Off", phase=1), *rest])
    case("ruleEngine=Off, then On in phase 1",
         [switch(1, "Off"), switch(6, "On"), *rest])
    case("ruleEngine=Off, then DetectionOnly in phase 1",
         [switch(1, "Off"), switch(6, "DetectionOnly"), *rest])
    case("ruleEngine=Off in a chain that matches",
         [rule(1, "REQUEST_METHOD", "@unconditionalMatch", "chain,ctl:ruleEngine=Off",
               phase=1),
          link("ARGS:a", "@streq 1"), *rest], uri="/?a=1")
    case("ruleEngine=Off in the last link of a chain that matches",
         [rule(1, "REQUEST_METHOD", "@unconditionalMatch", "chain", phase=1),
          link("ARGS:a", "@streq 1", "ctl:ruleEngine=Off"), *rest], uri="/?a=1")
    case("ruleEngine=Off in a chain that fails",
         [rule(1, "REQUEST_METHOD", "@unconditionalMatch", "chain,ctl:ruleEngine=Off",
               phase=1),
          link("ARGS:a", "@streq 1"), *rest], uri="/?a=0")
    case("ruleEngine=Off in a chain, later chain still runs",
         [switch(1, "Off"),
          rule(2, "REQUEST_METHOD", hit, "chain", phase=1), link("ARGS:a", "@streq 1"),
          later(4, 2)], uri="/?a=1")
    case("ruleEngine=Off by one of several values",
         [rule(1, "ARGS", "@streq x", "ctl:ruleEngine=Off", phase=1),
          rule(2, "ARGS", "@streq y", phase=1), later(3, 2)], uri="/?a=x&b=y&c=x")
    case("ruleEngine=Off in phase 1 and a body",
         [switch(1, "Off"), rule(2, "ARGS_POST", "@streq 1"),
          rule(3, "REQBODY_PROCESSOR", "@streq URLENCODED", phase=1), later(4, 2)],
         body="a=1")
    case("ruleEngine=Off with a body that no parser takes",
         [switch(1, "Off"), later(2, 2)], body='{"a":', ctype="application/json")
    case("ruleEngine=Off with skipAfter",
         [rule(1, "REQUEST_METHOD", hit, "ctl:ruleEngine=Off,skipAfter:END", phase=1),
          later(2, 1), "SecMarker END", later(3, 1), later(4, 2)])


def forced_body_variable():
    """ctl:forceRequestBodyVariable: REQUEST_BODY for each body processor, without
    the option and with it in either value."""
    text = "text/plain"
    xml = "<r>x</r>"
    two = multipart(('name="p"', "v"))

    def switch(value, number=20, phase=1):
        return rule(number, "REQUEST_METHOD", "@unconditionalMatch",
                    f"ctl:forceRequestBodyVariable={value}", phase=phase)

    def chooses(kind):
        return rule(9, "REQUEST_METHOD", "@streq POST",
                    f"ctl:requestBodyProcessor={kind}", phase=1)

    for processor, body, ctype, more in [
            ("form", "a=1&b=2", FORM[1], []),
            ("json", '{"a":"x"}', "application/json", [chooses("JSON")]),
            ("xml", xml, "text/xml", [chooses("XML")]),
            ("multipart", two, "multipart/form-data; boundary=B", []),
            ("no processor", "a=1", text, []),
            ("no content type", "a=1", None, []),
            ("empty body", "", text, [])]:
        for value in [None, "On", "Off"]:
            option = [] if value is None else [switch(value)]
            rules, read = facts(body)
            label = "without the option" if value is None else value
            case(f"forceRequestBodyVariable {label}, {processor}",
                 [*more, *option, *rules], body=body, ctype=ctype, read=read)
    rules, read = facts("a=1")
    case("forceRequestBodyVariable on in phase 2, no processor",
         [switch("on", phase=2), *rules], body="a=1", ctype=text, read=read)
    case("forceRequestBodyVariable in a chain",
         [rule(1, "REQUEST_METHOD", "@streq POST", "chain,ctl:forceRequestBodyVariable=On",
               phase=1),
          link("REQUEST_HEADERS:x-a", "@streq 1"), rule(2, "REQUEST_BODY", "@streq a=1")],
         body="a=1", ctype=text, headers=[("x-a", "1")])


def content_types():
    """Two Content-Type headers: which one selects the parser, and which one gives the
    boundary."""
    urlencoded = FORM[1]
    boundary = "multipart/form-data; boundary="
    a, b, other = boundary + "A", boundary + "B", "text/plain"
    # One part under each boundary, so that the values show which one was read.
    body = "".join(
        f'--{end}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'
        f"{value}\r\n--{end}--\r\n" for end, name, value in [("A", "p", "one"), ("B", "q", "two")])
    rules = [rule(1, "REQBODY_PROCESSOR", "@streq MULTIPART"),
             rule(2, "REQBODY_PROCESSOR", "@streq URLENCODED"),
             rule(3, "ARGS_POST:p", "@streq one"),
             rule(4, "ARGS_POST:q", "@streq two"),
             rule(5, "REQBODY_ERROR", "@eq 1"),
             rule(6, "MULTIPART_STRICT_ERROR", "@eq 1"),
             rule(7, "ARGS_POST_NAMES", "@rx .")]
    for name, types in [
            ("form then multipart", [urlencoded, a]),
            ("multipart then form", [a, urlencoded]),
            ("two boundaries", [a, b]),
            ("two boundaries, other order", [b, a]),
            ("multipart then an unknown type", [a, other]),
            ("unknown type then multipart", [other, a]),
            ("form then an unknown type", [urlencoded, other]),
            ("unknown type then form", [other, urlencoded]),
            ("the same multipart twice", [a, a]),
            ("the same form twice", [urlencoded, urlencoded]),
            ("three, the last counts", [a, a, b])]:
        headers = [("Content-Type", value) for value in types]
        for label, sent in [("multipart body", body), ("form body", "q=two&p=one")]:
            case(f"content types: {name}, {label}", rules, headers=headers, body=sent,
                 ctype=None)


def id_ranges():
    """An id range in SecRuleUpdateTargetById and ctl:ruleRemoveTargetById."""
    def four(*numbers):
        return [rule(n, "ARGS", "@streq x") for n in numbers]

    for span, numbers in [("1-2", (1, 2, 3)), ("2-3", (1, 2, 3)), ("2-5", (1, 2, 3, 5)),
                          ("1-2", (2, 3)), ("2-2", (1, 2, 3))]:
        present = ",".join(map(str, numbers))
        case(f"id range: update {span} excludes, rules {present}",
             four(*numbers) + [f'SecRuleUpdateTargetById {span} "!ARGS:a"'], uri="/?a=x")
        case(f"id range: update {span} adds a variable, rules {present}",
             four(*numbers) + [f'SecRuleUpdateTargetById {span} "REQUEST_HEADERS:h"'],
             headers=[("h", "x")])
        case(f"id range: ctl {span} removes, rules {present}",
             [action(9, f"ctl:ruleRemoveTargetById={span};ARGS:a", phase=1), *four(*numbers)],
             uri="/?a=x")


for group in (chains, scores, captures, multi_match, negation, targets, skips,
              matched, tx, removals, counts, reported, bodies, matched_names,
              xml_bodies, unicode_maps, engine_switch, forced_body_variable,
              content_types, id_ranges):
    group()


def probes(read):
    """Rules of phase 5, which no skip of phases 1 and 2 reaches: an id for each
    variable that is set, and a copy of its value."""
    rules = [f'SecRule &TX:{name} "@eq 1" "id:{900000 + i},phase:5,pass,log"'
             for i, name in enumerate(read)]
    rules += [f'SecAction "id:{910000 + i},phase:5,pass,nolog,'
              f"setvar:'tx.{SLOTS[i]}=[%{{tx.{name}}}]'\""
              for i, name in enumerate(read)]
    return rules


def run(tool, rules, request, data=()):
    with tempfile.TemporaryDirectory() as directory:
        for name, line in data:
            with open(os.path.join(directory, name), "a", encoding="ascii") as out:
                out.write(line + "\n")
        conf = os.path.join(directory, "rules.conf")
        with open(conf, "w", encoding="ascii") as out:
            out.write("".join(r + "\n" for r in BASE + rules))
        done = subprocess.run([tool, "request", conf], text=True, input=request + "\n",
                              capture_output=True, check=False)
    if done.returncode:
        sys.exit(f"{done.stdout}{done.stderr}{rules}")
    return done.stdout.rstrip("\n")


def reference(tool, name, rules, method, uri, headers, body, read, data):
    fields = [method, uri, "1.1", body]
    for pair in headers:
        fields += pair
    request = " ".join(f.encode("ascii").hex() or "-" for f in fields)
    for text in rules:
        assert not any(f"tx.{slot}" in text.lower() for slot in SLOTS), name
    out = run(tool, rules + probes(read), request, data)
    ids, values = out.split(" scores=", 1)
    ids = [] if ids == "ids=-" else ids[4:].split(",")
    lines = [f"case {name}"] + [f"data {n} {line}".rstrip() for n, line in data]
    lines += [f"rule {r.strip()}" for r in rules]
    lines.append(f"request {method} {uri} 1.1")
    lines += [f"header {n} {v}" for n, v in headers]
    if "\r" in body or "\n" in body:
        # A multipart body: its line ends are written as the two characters \r\n.
        ends = body.count("\r\n")
        assert "\\" not in body and ends == body.count("\n") == body.count("\r"), name
        lines.append("body-crlf " + body.replace("\r\n", "\\r\\n"))
    elif body:
        lines.append(f"body {body}")
    lines.append(" ".join(["ids"] + [i for i in ids if int(i) < 900000]))
    # A value can hold a comma, so each is found by the name before and after it.
    values = "," + values
    for i, variable in enumerate(read):
        if str(900000 + i) not in ids:
            lines.append(f"no {variable}")
            continue
        start = values.index(f",{SLOTS[i]}:[") + len(SLOTS[i]) + 3
        ends = [values.find(f",{slot}:[", start) for slot in SLOTS[:len(read)]]
        end = min([e for e in ends if e >= 0], default=len(values))
        assert values[end - 1] == "]", out
        assert not set("\r\n") & set(values[start:end - 1]), name
        lines.append(f"is {variable} [{values[start:end - 1]}]")
    return lines


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: transaction_cases.py REFERENCE_TOOL DIRECTORY")
    tool, directory = sys.argv[1], pathlib.Path(sys.argv[2])
    names = [c[0] for c in CASES]
    assert len(set(names)) == len(names), "case names"
    lines = [("# libmodsecurity 3.0.19, rules on one request. Format: FORMAT. "
              "Written by ci/reference/run.sh.")]
    for item in CASES:
        lines += reference(tool, *item)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "transaction.tv").write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"{len(CASES)} transaction cases")


if __name__ == "__main__":
    main()
