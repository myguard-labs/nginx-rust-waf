// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause
//
// Request reference tool on libmodsecurity 3.0.19: the variables of a request
// in phases 1 and 2. One case per line on stdin:
//   "CONF BODY METHOD URI VERSION [NAME VALUE]..."
// Every field is "-" (empty) or hex. The result line is the case, then " |", then
// "tag:value" for a variable with one value and "tag:name:value" for each value of
// a collection, sorted.

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "modsecurity/modsecurity.h"
#include "modsecurity/rules_set.h"
#include "modsecurity/transaction.h"
#include "modsecurity/anchored_set_variable.h"

using modsecurity::ModSecurity;
using modsecurity::RulesSet;
using modsecurity::Transaction;
using modsecurity::VariableValue;

namespace {

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    throw std::runtime_error("bad hex digit");
}

std::string decode(const std::string &field) {
    std::string out;
    if (field == "-") return out;
    if (field.size() % 2 != 0) throw std::runtime_error("bad field");
    for (size_t i = 0; i < field.size(); i += 2) {
        out.push_back(static_cast<char>(hex_digit(field[i]) * 16 + hex_digit(field[i + 1])));
    }
    return out;
}

std::string encode(const std::string &in) {
    if (in.empty()) return "-";
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (char byte : in) {
        unsigned char c = static_cast<unsigned char>(byte);
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 15]);
    }
    return out;
}

// Order in a libmodsecurity collection is hash order: sort by name, then value.
template <typename Set>
void emit(std::string *out, const char *tag, Set &set) {
    std::vector<const VariableValue *> list;
    set.resolve(&list);
    std::vector<std::pair<std::string, std::string>> pairs;
    for (const VariableValue *v : list) {
        pairs.emplace_back(v->getKey(), v->getValue());
        delete v;
    }
    std::sort(pairs.begin(), pairs.end());
    for (const auto &p : pairs) {
        *out += std::string(" ") + tag + ":" + encode(p.first) + ":" + encode(p.second);
    }
}

void one(std::string *out, const char *tag, const std::string &value) {
    *out += std::string(" ") + tag + ":" + encode(value);
}

struct Case {
    std::string body, method, uri, version;
    std::vector<std::pair<std::string, std::string>> headers;
};

std::string run(ModSecurity *ms, RulesSet *rules, const Case &c) {
    Transaction t(ms, rules, "unique-1", nullptr);
    t.processConnection("192.0.2.7", 40000, "127.0.0.1", 80);
    t.processURI(c.uri.c_str(), c.method.c_str(), c.version.c_str());
    for (const auto &h : c.headers) {
        t.addRequestHeader(h.first, h.second);
    }
    t.processRequestHeaders();
    // Set by the Content-Type header; phase 2 may change it.
    const std::string processor = t.m_variableReqbodyProcessor.m_value;
    t.appendRequestBody(reinterpret_cast<const unsigned char *>(c.body.data()), c.body.size());
    t.processRequestBody();

    std::string out;
    one(&out, "line", t.m_variableRequestLine.m_value);
    one(&out, "meth", t.m_variableRequestMethod.m_value);
    one(&out, "ver", t.m_variableRequestProtocol.m_value);
    one(&out, "uri", t.m_variableRequestURI.m_value);
    one(&out, "raw", t.m_variableRequestURIRaw.m_value);
    one(&out, "file", t.m_variableRequestFilename.m_value);
    one(&out, "base", t.m_variableRequestBasename.m_value);
    one(&out, "qs", t.m_variableQueryString.m_value);
    one(&out, "addr", t.m_variableRemoteAddr.m_value);
    one(&out, "uid", t.m_variableUniqueID.m_value);
    one(&out, "size", t.m_variableARGScombinedSize.m_value);
    one(&out, "proc", processor);
    one(&out, "urlerr", t.m_variableUrlEncodedError.m_value);
    emit(&out, "h", t.m_variableRequestHeaders);
    emit(&out, "hn", t.m_variableRequestHeadersNames);
    emit(&out, "c", t.m_variableRequestCookies);
    emit(&out, "cn", t.m_variableRequestCookiesNames);
    emit(&out, "a", t.m_variableArgs);
    emit(&out, "an", t.m_variableArgsNames);
    emit(&out, "g", t.m_variableArgsGet);
    emit(&out, "gn", t.m_variableArgsGetNames);
    emit(&out, "p", t.m_variableArgsPost);
    emit(&out, "pn", t.m_variableArgsPostNames);
    return out;
}

}  // namespace

int main() {
    ModSecurity ms;
    if (ms.whoAmI().compare(0, 20, "ModSecurity v3.0.19 ") != 0) {
        std::cerr << "libmodsecurity 3.0.19 is required\n";
        return 2;
    }
    std::map<std::string, std::unique_ptr<RulesSet>> sets;
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty() || line[0] == '#') {
            std::cout << line << "\n";
            continue;
        }
        std::istringstream in(line);
        std::vector<std::string> fields;
        for (std::string field; in >> field;) {
            fields.push_back(field);
        }
        if (fields.size() < 5 || fields.size() % 2 == 0) {
            std::cerr << "bad line\n";
            return 2;
        }
        try {
            auto &rules = sets[fields[0]];
            if (!rules) {
                rules = std::make_unique<RulesSet>();
                const std::string text = "SecRuleEngine On\nSecRequestBodyAccess On\n"
                    "SecRequestBodyLimit 13107200\nSecArgumentsLimit 1000\n" + decode(fields[0]);
                if (rules->load(text.c_str()) < 0) {
                    throw std::runtime_error(rules->getParserError());
                }
            }
            Case c{decode(fields[1]), decode(fields[2]), decode(fields[3]), decode(fields[4]), {}};
            for (size_t i = 5; i + 1 < fields.size(); i += 2) {
                c.headers.emplace_back(decode(fields[i]), decode(fields[i + 1]));
            }
            std::cout << line << " |" << run(&ms, rules.get(), c) << "\n";
        } catch (const std::exception &e) {
            std::cerr << "error " << e.what() << "\n";
            return 1;
        }
    }
    return 0;
}
