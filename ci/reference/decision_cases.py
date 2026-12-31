# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes decision.tv: what libmodsecurity 3.0.19 refuses, and with which status.
The format is in crates/engine/tests/vectors/decision/FORMAT.

Usage: decision_cases.py REFERENCE_TOOL DIRECTORY
"""
import os
import pathlib
import subprocess
import sys
import tempfile

BASE = ["SecRequestBodyAccess On"]
MODES = ["On", "DetectionOnly", "Off"]
CASES = []


def case(name, *rules, modes=MODES, uri="/?a=1", body=None):
    """One case. Each mode puts "SecRuleEngine MODE" before the rules; "-" puts
    nothing there."""
    CASES.append((name, list(rules), modes, uri, body))


def rule(number, extra, phase=2, target="REQUEST_METHOD", operator="@rx ."):
    return f'SecRule {target} "{operator}" "id:{number},phase:{phase},log{"," + extra if extra else ""}"'


def link(extra="t:none"):
    return f'    SecRule REQUEST_METHOD "@rx ." "{extra}"'


def action(number, extra, phase=2):
    return f'SecAction "id:{number},phase:{phase},log,msg:\'a\',{extra}"'


def default(extra, phase=2):
    return f'SecDefaultAction "phase:{phase},log,{extra}"'


# Which phase decides, and what runs after a decision.
P1 = [rule(1, "deny,nolog", 1), rule(2, "pass"), rule(5, "pass", 5)]
case("deny in phase 1", *P1)
case("deny in phase 2", rule(1, "pass", 1), rule(2, "deny"), rule(3, "pass"))
case("deny in phase 1 and 2", rule(1, "deny", 1), rule(2, "deny"))
case("body decided in phase 1", rule(1, "deny", 1, "REQUEST_METHOD", "@streq POST"),
     rule(2, "pass"), body="p=x")
case("body decided in phase 2", rule(1, "pass", 1),
     rule(2, "deny", 2, "ARGS_POST:p", "@streq x"), rule(3, "pass"), body="p=x")
case("body and drop", rule(2, "drop", 2, "REQUEST_BODY", "@rx x"), body="p=x")

# status, deny, drop and the pending answer.
case("status without an action stays for a later deny", rule(1, "status:405", 1), rule(2, "deny"))
case("status with pass is cleared", rule(1, "pass,status:405", 1), rule(2, "deny"))
case("pass clears an earlier status", rule(1, "status:405", 1), rule(2, "pass", 1), rule(3, "deny"))
case("status of the deny rule", rule(1, "deny,status:418"))
case("status 201 with deny", rule(1, "deny,status:201"))
case("status 200 with deny", rule(1, "deny,status:200"))
case("drop", rule(1, "drop"))
case("drop with status", rule(1, "drop,status:418"))
case("status alone refuses nothing", rule(1, "status:405"))

# Only the last disruptive action of a rule counts.
for actions in ("deny,pass", "pass,deny", "deny,allow", "allow,deny",
                "deny,redirect:http://a.example/", "redirect:http://a.example/,deny",
                "redirect:http://a.example/,pass"):
    case(f"last wins: {actions}", rule(1, actions), rule(2, "pass"))
case("pass then deny keeps no url", rule(1, "redirect:http://a.example/,pass", 1), rule(2, "deny"))

# redirect.
for status in (200, 300, 301, 302, 303, 304, 305, 306, 307, 308, 404):
    case(f"redirect with status {status}",
         rule(1, f"status:{status},redirect:http://a.example/x"))
case("redirect without status", rule(1, "redirect:http://a.example/x"))
case("redirect after status of an earlier rule", rule(1, "status:307", 1),
     rule(2, "redirect:http://a.example/x"))
MACRO = "redirect:http://a.example/%{ARGS.a}"
case("redirect with macro", rule(1, MACRO))
case("redirect macro with NUL", rule(1, MACRO), uri="/?a=x%00y")
case("redirect macro with CR LF", rule(1, MACRO), uri="/?a=x%0d%0ay")
case("redirect macro unset", rule(1, MACRO), uri="/")
case("redirect macros of captures and matches",
     rule(1, "capture,setvar:tx.u=%{TX.1},redirect:/%{TX.u}/%{MATCHED_VAR_NAME}", 2, "ARGS:a",
          "@rx (.)"))
case("redirect macro and a later ctl", default("redirect:/%{REQBODY_PROCESSOR}"),
     action(1, "ctl:requestBodyProcessor=XML,block,ctl:requestBodyProcessor=JSON"))
case("redirect from the default with block", default(MACRO), rule(1, "block,deny"))
case("redirect from the default", default(MACRO), rule(1, "block"))
# A status that runs after the redirect stays as it is.
case("redirect from the default, then status", default(MACRO), rule(1, "block,status:404"))
case("redirect from the default in a link, status in the starter", default(MACRO),
     rule(1, "status:404,chain"), link("block"))

# block, and what SecDefaultAction gives.
DENY = default("deny,status:501")
case("block without a default", rule(1, "block"))
case("block takes the default", DENY, rule(1, "block"))
case("block with a pass default", default("pass"), rule(1, "block"))
case("SecAction block", DENY, action(1, "block"))
case("SecAction block without msg and nolog", default("deny"), 'SecAction "id:1,phase:2,nolog,block"')
case("block in a link", DENY, rule(1, "chain"), link("block"))
case("block in the starter", DENY, rule(1, "block,chain"), link())
DENY_P1 = default("deny,status:501", 1)
case("default status on a pass rule", DENY_P1, rule(1, "pass", 1), rule(2, "deny"))
case("default status without an action", DENY_P1, rule(1, "", 1), rule(2, "deny"))
case("default deny without block", DENY, rule(1, ""))
case("block then pass written", DENY, rule(1, "block,pass"))
case("pass then block written", DENY, rule(1, "pass,block"))
case("status before block", DENY, rule(1, "status:405,block"))
case("status after block", DENY, rule(1, "block,status:405"))
for both in ("deny,redirect:http://a.example/", "redirect:http://a.example/,deny",
             "deny,pass", "pass,deny"):
    case(f"default with two: {both}", default(both), rule(1, "block"))
case("only block in the default", default("block"), rule(1, "block"))
for both in ("deny,block", "block,deny", "pass,block"):
    case(f"default {both}, rule with block", default(both), rule(1, "block"))
    case(f"default {both}, rule without", default(both), rule(1, ""))

# A chain runs its links last first.
case("status of starter and link", rule(1, "status:402,chain"), link("status:401"), rule(2, "deny"))
case("deny starter with status, link status", rule(1, "deny,status:401,chain"), link("status:402"))
case("link status before starter deny", rule(1, "deny,chain"), link("status:402"))
case("chain that fails", rule(1, "deny,status:401,chain"),
     '    SecRule REQUEST_METHOD "@streq POST" "status:402"', rule(2, "deny"))
case("deny in a link", rule(1, "chain"), link("deny"))
case("pass in a link", rule(1, "chain"), link("pass"))
case("allow in a link", rule(1, "chain"), link("allow"))

# ctl:ruleEngine before and after a deny.
for mode in MODES:
    ctl = f"ctl:ruleEngine={mode}"
    case(f"{mode} by ctl, deny later", rule(1, f"pass,{ctl}", 1), rule(2, "deny"), rule(3, "pass"),
         rule(5, "pass", 5))
    case(f"{mode} by ctl, deny later in the phase", rule(1, f"pass,{ctl}"), rule(2, "pass"),
         rule(3, "deny"))
    case(f"{mode} by ctl after a deny", rule(1, "deny", 1), rule(2, f"pass,{ctl}"))
    case(f"{mode} by ctl then deny in the rule", rule(1, f"{ctl},deny"), rule(2, "pass"))
    case(f"deny then {mode} by ctl in the rule", rule(1, f"deny,{ctl}"), rule(2, "pass"))
    case(f"{mode} by ctl and block", default("deny"), rule(1, f"block,{ctl}"), rule(2, "pass"))
    case(f"{mode} by ctl then block", default("deny"), rule(1, f"{ctl},block"), rule(2, "pass"))
case("status set in DetectionOnly stays", rule(1, "status:405", 1),
     rule(2, "ctl:ruleEngine=On", 1), rule(3, "deny"), modes=["DetectionOnly"])

# allow, its three scopes.
for allow in ("allow", "allow:phase", "allow:request"):
    for phase in (1, 2):
        case(f"{allow} in phase {phase}", rule(1, allow, phase), rule(2, "pass", phase),
             rule(3, "deny"), rule(5, "pass", 5))
    case(f"{allow} from the default", default(allow, 1), rule(1, "block", 1),
         rule(2, "pass", 1), rule(3, "deny"), rule(5, "pass", 5))
    case(f"{allow} default without block", default(allow, 1), rule(1, "", 1),
         rule(2, "pass", 1), rule(3, "deny"))
    case(f"{allow} on a chain", rule(1, f"{allow},chain", 1), link(), rule(2, "pass", 1),
         rule(3, "deny"))
    case(f"{allow} on a chain that fails", rule(1, f"{allow},chain", 1),
         '    SecRule REQUEST_METHOD "@streq POST" "t:none"', rule(2, "pass", 1), rule(3, "deny"))
    case(f"{allow} with skipAfter", rule(1, f"{allow},skipAfter:END", 1), rule(2, "pass", 1),
         "SecMarker END", rule(3, "pass", 1), rule(4, "deny"))
    case(f"{allow} keeps the status", rule(1, "status:405", 1), rule(2, allow, 1), rule(3, "deny"))
case("skipAfter ends with its phase", rule(1, "pass,skipAfter:END", 1), rule(2, "deny", 1),
     rule(3, "deny"), "SecMarker END")
case("allow:other", rule(1, "allow:other"))
for given, own in (("allow", "allow:phase"), ("allow:phase", "allow"), ("allow", "pass"),
                   ("deny", "allow")):
    case(f"{given} from the default, then {own}", default(given, 1), rule(1, "block," + own, 1),
         rule(2, "pass", 1), rule(3, "pass"))
case("disruptive action in a link and in the starter", rule(1, "pass,chain"), link("block,deny"))

# SecRuleEngine itself.
DENY1 = rule(1, "deny")
for name, lines in (("not set", []), ("lower case", ["SecRuleEngine on"]),
                    ("upper case", ["SecRuleEngine DETECTIONONLY"]),
                    ("quoted", ['SecRuleEngine "On"']),
                    ("last is On", ["SecRuleEngine Off", "SecRuleEngine On"]),
                    ("last is Off", ["SecRuleEngine On", "SecRuleEngine Off"]),
                    ("after the rule", [DENY1, "SecRuleEngine On"])):
    case(f"SecRuleEngine {name}", *lines, *([] if name == "after the rule" else [DENY1]),
         modes=["-"])


def run(tool, rules, request):
    """The tool's answer line, or None when the rules do not load."""
    with tempfile.TemporaryDirectory() as directory:
        conf = os.path.join(directory, "rules.conf")
        with open(conf, "w", encoding="ascii") as out:
            out.write("".join(r + "\n" for r in rules))
        done = subprocess.run([tool, "decision", conf], text=True, input=request + "\n",
                              capture_output=True, check=False)
    if done.returncode == 2 and done.stderr.startswith("rules: "):
        return None
    if done.returncode:
        sys.exit(f"{done.stdout}{done.stderr}{rules}")
    return done.stdout.rstrip("\n")


def answer(tool, mode, rules, request):
    engine = [] if mode == "-" else [f"SecRuleEngine {mode}"]
    out = run(tool, BASE + engine + rules, request)
    if out is None:
        return f"run {mode} load-error"
    ids, rest = out.split(" decision=", 1)
    decision = rest.split(" scores=", 1)[0]
    ids = [] if ids == "ids=-" else ids[4:].split(",")
    assert "?" not in decision, (rules, out)
    return " ".join(["run", mode, "ids", *ids, "decision", decision])


def reference(tool, name, rules, modes, uri, body):
    method = "GET" if body is None else "POST"
    fields = [method, uri, "1.1", body or ""]
    lines = [f"case {name}"] + [f"rule {r.strip()}" for r in rules]
    lines.append(f"request {method} {uri} 1.1")
    if body is not None:
        fields += ["Content-Type", "application/x-www-form-urlencoded"]
        lines += ["header Content-Type application/x-www-form-urlencoded", f"body {body}"]
    request = " ".join(f.encode("ascii").hex() or "-" for f in fields)
    return lines + [answer(tool, mode, rules, request) for mode in modes]


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: decision_cases.py REFERENCE_TOOL DIRECTORY")
    tool, directory = sys.argv[1], pathlib.Path(sys.argv[2])
    names = [c[0] for c in CASES]
    assert len(set(names)) == len(names), "case names"
    lines = [("# libmodsecurity 3.0.19, what is refused. Format: FORMAT. "
              "Written by ci/reference/run.sh.")]
    for item in CASES:
        lines += reference(tool, *item)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "decision.tv").write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"{len(CASES)} decision cases")


main()
