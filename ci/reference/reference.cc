// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause
//
// Reference tool on libmodsecurity 3.0.19: one case per input line, one result
// line per case, flushed. The field encoding is described in
// crates/engine/tests/vectors/FORMAT.
//
//   reference case           lines "t NAME IN" and "o NAME ARG DATA IN"
//   reference request RULES  lines "METHOD URI VERSION BODY [HEADER VALUE]..."
//   reference decision RULES the same lines; also tells what a rule decided
//
// A transformation runs through a parsed rule, an operator through the class the
// library exports, a request through the public transaction interface.

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <typeinfo>
#include <vector>

#include <unistd.h>

#include <fstream>

#include "modsecurity/modsecurity.h"
#include "modsecurity/rule_message.h"
#include "modsecurity/rule_with_actions.h"
#include "modsecurity/rules.h"
#include "modsecurity/rules_set.h"
#include "modsecurity/transaction.h"
#include "src/operators/operator.h"

using modsecurity::ModSecurity;
using modsecurity::RuleMessage;
using modsecurity::RulesSet;
using modsecurity::RuleWithActions;
using modsecurity::Transaction;
using modsecurity::operators::Operator;

namespace {

const char kVersion[] = "ModSecurity v3.0.19 ";

// The library instantiates something for any name, so names are checked here.
const std::set<std::string> kOperators = {
    "beginsWith", "contains", "containsWord", "detectSQLi", "detectXSS",
    "endsWith", "eq", "ge", "gt", "ipMatch", "le", "lt", "pm", "pmFromFile",
    "rx", "streq", "strmatch", "unconditionalMatch", "validateByteRange",
    "validateUrlEncoding", "validateUtf8Encoding", "verifyCC", "within"};

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    throw std::runtime_error("bad hex digit");
}

// "-" is empty; else chunks "HEX" or "HEX*COUNT" joined by ",".
std::string decode(const std::string &field) {
    std::string out;
    if (field == "-") return out;
    size_t pos = 0;
    while (pos <= field.size()) {
        size_t end = field.find(',', pos);
        if (end == std::string::npos) end = field.size();
        std::string chunk = field.substr(pos, end - pos);
        unsigned long count = 1;
        size_t star = chunk.find('*');
        if (star != std::string::npos) {
            const std::string digits = chunk.substr(star + 1);
            if (digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos) {
                throw std::runtime_error("bad count");
            }
            count = std::stoul(digits);
            chunk.resize(star);
        }
        if (chunk.empty() || chunk.size() % 2 != 0 || count > (1UL << 24)
            || out.size() + count * (chunk.size() / 2) > (1UL << 24)) {
            throw std::runtime_error("bad field");
        }
        std::string bytes;
        for (size_t i = 0; i < chunk.size(); i += 2) {
            bytes.push_back(static_cast<char>(
                hex_digit(chunk[i]) * 16 + hex_digit(chunk[i + 1])));
        }
        for (unsigned long i = 0; i < count; i++) out += bytes;
        pos = end + 1;
    }
    return out;
}

void hex_append(std::string *out, const std::string &in, size_t from, size_t len) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = from; i < from + len; i++) {
        unsigned char c = static_cast<unsigned char>(in[i]);
        out->push_back(digits[c >> 4]);
        out->push_back(digits[c & 15]);
    }
}

// Repetitions of at least 32 bytes with a period of 1 to 24 are written once.
std::string encode(const std::string &in) {
    if (in.empty()) return "-";
    std::string out;
    size_t literal = 0;
    auto flush = [&](size_t upto) {
        if (upto == literal) return;
        if (!out.empty()) out.push_back(',');
        hex_append(&out, in, literal, upto - literal);
    };
    size_t i = 0;
    while (i < in.size()) {
        size_t period = 0;
        size_t count = 0;
        for (size_t p = 1; p <= 24 && !period; p++) {
            size_t n = i + p;
            while (n < in.size() && in[n] == in[n - p]) n++;
            if (n - i >= 32 && n - i >= 2 * p) {
                period = p;
                count = (n - i) / p;
            }
        }
        if (!period) {
            i++;
            continue;
        }
        flush(i);
        if (!out.empty()) out.push_back(',');
        hex_append(&out, in, i, period);
        out += "*" + std::to_string(count);
        i += period * count;
        literal = i;
    }
    flush(in.size());
    return out;
}

std::vector<std::string> fields(const std::string &line) {
    std::vector<std::string> out;
    std::istringstream in(line);
    std::string word;
    while (in >> word) out.push_back(word);
    return out;
}

class Engine {
 public:
    Engine() {
        if (ms_.whoAmI().compare(0, std::strlen(kVersion), kVersion) != 0) {
            throw std::runtime_error("libmodsecurity 3.0.19 is required, found "
                + ms_.whoAmI());
        }
    }
    ModSecurity ms_;
};

// One parsed rule, built the way the engine builds every rule.
class Rule {
 public:
    explicit Rule(const std::string &actions) {
        const std::string text = "SecRule TX:unused \"@unconditionalMatch\" "
            "\"id:1,phase:1,pass," + actions + "\"";
        if (rules_.load(text.c_str()) < 0) {
            throw std::runtime_error(rules_.getParserError());
        }
        for (int phase = 0; phase < 7 && !rule_; phase++) {
            modsecurity::Rules *list = rules_.m_rulesSetPhases.at(phase);
            if (list->size() > 0) {
                rule_ = dynamic_cast<RuleWithActions *>(list->at(0).get());
            }
        }
        if (!rule_) throw std::runtime_error("no rule parsed");
    }

    RulesSet rules_;
    RuleWithActions *rule_ = nullptr;
};

class Cases {
 public:
    explicit Cases(Engine *engine) : engine_(engine) {
        // An operator stores captures only for a rule that has "capture".
        if (!capture_.rule_->hasCaptureAction()) {
            throw std::runtime_error("no capture rule");
        }
        char dir[] = "/tmp/reference.XXXXXX";
        if (!mkdtemp(dir)) throw std::runtime_error("mkdtemp failed");
        dir_ = dir;
    }

    ~Cases() {
        for (const auto &file : files_) unlink(file.c_str());
        rmdir(dir_.c_str());
    }

    // Through the rule parser: Transformation::instantiate does not know the
    // rule names cmdLine and compressWhitespace and returns a no-op for them.
    std::string transformation(const std::string &name, const std::string &in_field) {
        auto &rule = transformations_[name];
        if (!rule) {
            if (name.find_first_not_of("abcdefghijklmnopqrstuvwxyz"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != std::string::npos) {
                throw std::runtime_error("unknown transformation " + name);
            }
            rule = std::make_unique<Rule>("t:none,t:" + name);
        }
        Transaction trans(&engine_->ms_, &rule->rules_, nullptr);
        modsecurity::TransformationResults results;
        rule->rule_->executeTransformations(&trans, decode(in_field), results);
        return in_field + " " + encode(results.back().first);
    }

    std::string op(const std::string &name, const std::string &arg_field,
        const std::string &data_field, const std::string &in_field) {
        Operator *compiled = compile(name, decode(arg_field), decode(data_field));
        Transaction trans(&engine_->ms_, &capture_.rules_, nullptr);
        RuleMessage message(*capture_.rule_, trans);
        const std::string input = decode(in_field);
        bool match = compiled->evaluate(&trans, capture_.rule_, input, message);
        std::string out = arg_field + " " + data_field + " " + in_field
            + (match ? " 1" : " 0");
        std::vector<std::unique_ptr<std::string>> captures;
        size_t last = 0;
        for (int i = 0; i < 100; i++) {
            captures.push_back(
                trans.m_collections.m_tx_collection->resolveFirst(std::to_string(i)));
            if (captures.back()) last = captures.size();
        }
        for (size_t i = 0; i < last; i++) {
            out += " " + (captures[i] ? encode(*captures[i]) : std::string("!"));
        }
        return out;
    }

 private:
    Operator *compile(const std::string &name, const std::string &arg,
        const std::string &data) {
        auto key = std::make_tuple(name, arg, data);
        auto found = operators_.find(key);
        if (found != operators_.end()) return found->second.get();
        if (!kOperators.count(name)) {
            throw std::runtime_error("unknown operator " + name);
        }
        std::string config = dir_ + "/rules.conf";
        if (name == "pmFromFile") {
            // The argument is the name of the data file next to the rules.
            if (arg.empty() || arg.find_first_of("/ .") == 0
                || arg.find_first_of("/ ") != std::string::npos) {
                throw std::runtime_error("bad data file name");
            }
            std::string path = dir_ + "/" + arg;
            std::ofstream file(path, std::ios::binary | std::ios::trunc);
            file << data;
            if (!file.flush()) throw std::runtime_error("cannot write data");
            files_.insert(path);
        }
        std::unique_ptr<Operator> made(Operator::instantiate(name, arg));
        std::string error;
        if (!made->init(config, &error)) {
            throw std::runtime_error("operator init: " + error);
        }
        return operators_.emplace(key, std::move(made)).first->second.get();
    }

    Engine *engine_;
    Rule capture_{"capture"};
    std::string dir_;
    std::set<std::string> files_;
    std::map<std::string, std::unique_ptr<Rule>> transformations_;
    std::map<std::tuple<std::string, std::string, std::string>,
        std::unique_ptr<Operator>> operators_;
};

// The messages are read from the transaction; without a callback the library
// writes them to standard error.
void ignore_message(void *, const void *) {}

// Empty, or "PHASE:STATUS:RULE:URL" when a rule wants to block: the server then stops,
// only logging follows. The rule is in the log text also when it has "nolog".
std::string decision(Transaction *trans, int phase) {
    modsecurity::ModSecurityIntervention it;
    modsecurity::intervention::clean(&it);
    if (!trans->intervention(&it)) return "";
    const std::string log = it.log ? it.log : "";
    const std::string mark = "[id \"";
    const size_t start = log.find(mark);
    const std::string id = start == std::string::npos ? "?"
        : log.substr(start + mark.size(), log.find('"', start + mark.size())
            - start - mark.size());
    const std::string out = std::to_string(phase) + ":" + std::to_string(it.status)
        + ":" + id + ":" + (it.url ? encode(it.url) : "!");
    modsecurity::intervention::free(&it);
    return out;
}

// The TX variables that CRS adds scores to.
const char *const kScores[] = {
    "anomaly_score", "blocking_inbound_anomaly_score",
    "detection_inbound_anomaly_score", "inbound_anomaly_score",
    "inbound_anomaly_score_pl1", "inbound_anomaly_score_pl2",
    "inbound_anomaly_score_pl3", "inbound_anomaly_score_pl4",
    "http_violation_score", "lfi_score", "php_injection_score", "rce_score",
    "rfi_score", "session_fixation_score", "sql_injection_score", "xss_score"};

// Phases 1 and 2 until a rule blocks, then logging. Ids are those of rules that
// logged, the blocking one too, in order.
std::string request(Engine *engine, RulesSet *rules,
    const std::vector<std::string> &f, bool with_decision) {
    if (f.size() < 4 || f.size() % 2 != 0) {
        throw std::runtime_error("want METHOD URI VERSION BODY [HEADER VALUE]...");
    }
    Transaction trans(&engine->ms_, rules, nullptr);
    const std::string method = decode(f[0]);
    const std::string uri = decode(f[1]);
    const std::string version = decode(f[2]);  // "1.1", without "HTTP/"
    const std::string body = decode(f[3]);
    // The library takes these three as C strings.
    if (method.find('\0') != std::string::npos
        || uri.find('\0') != std::string::npos
        || version.find('\0') != std::string::npos) {
        throw std::runtime_error("NUL in method, URI or version");
    }
    trans.processConnection("127.0.0.1", 40000, "127.0.0.1", 80);
    trans.processURI(uri.c_str(), method.c_str(), version.c_str());
    for (size_t i = 4; i < f.size(); i += 2) {
        const std::string name = decode(f[i]);
        const std::string value = decode(f[i + 1]);
        trans.addRequestHeader(
            reinterpret_cast<const unsigned char *>(name.data()), name.size(),
            reinterpret_cast<const unsigned char *>(value.data()), value.size());
    }
    trans.processRequestHeaders();
    std::string decided = decision(&trans, 1);
    if (decided.empty()) {
        trans.appendRequestBody(
            reinterpret_cast<const unsigned char *>(body.data()), body.size());
        trans.processRequestBody();
        decided = decision(&trans, 2);
    }
    trans.processLogging();

    std::vector<int64_t> ids;
    for (const RuleMessage &message : trans.m_rulesMessages) {
        const int64_t id = message.m_rule.m_ruleId;
        if (std::find(ids.begin(), ids.end(), id) == ids.end()) ids.push_back(id);
    }
    std::string out = "ids=";
    for (size_t i = 0; i < ids.size(); i++) {
        out += (i ? "," : "") + std::to_string(ids[i]);
    }
    if (ids.empty()) out += "-";
    std::string scores;
    for (const char *name : kScores) {
        auto value = trans.m_collections.m_tx_collection->resolveFirst(name);
        if (value) {
            scores += (scores.empty() ? "" : ",") + std::string(name) + ":" + *value;
        }
    }
    if (with_decision) out += " decision=" + (decided.empty() ? "-" : decided);
    return out + " scores=" + (scores.empty() ? "-" : scores);
}

}  // namespace

int main(int argc, char **argv) {
    const std::string mode = argc > 1 ? argv[1] : "";
    if (!((mode == "case" && argc == 2) || ((mode == "request" || mode == "decision") && argc == 3))) {
        std::cerr << "usage: reference case | reference request RULES"
            " | reference decision RULES\n";
        return 2;
    }
    int failed = 0;
    try {
        Engine engine;
        engine.ms_.setServerLogCb(ignore_message, modsecurity::RuleMessageLogProperty);
        std::unique_ptr<Cases> cases;
        RulesSet rules;
        if (mode == "case") {
            cases = std::make_unique<Cases>(&engine);
        } else if (rules.loadFromUri(argv[2]) < 0) {
            std::cerr << "rules: " << rules.getParserError() << "\n";
            return 2;
        }
        std::string line;
        while (std::getline(std::cin, line)) {
            std::vector<std::string> f = fields(line);
            if (f.empty() || f[0][0] == '#') continue;
            std::string out;
            try {
                if (mode != "case") {
                    out = request(&engine, &rules, f, mode == "decision");
                } else if (f[0] == "t" && f.size() == 3) {
                    out = cases->transformation(f[1], f[2]);
                } else if (f[0] == "o" && f.size() == 5) {
                    out = cases->op(f[1], f[2], f[3], f[4]);
                } else {
                    throw std::runtime_error("bad case line");
                }
            } catch (const std::exception &e) {
                out = std::string("error ") + e.what();
                failed = 1;
            }
            std::cout << out << std::endl;
        }
    } catch (const std::exception &e) {
        std::cerr << e.what() << "\n";
        return 2;
    }
    return failed;
}
