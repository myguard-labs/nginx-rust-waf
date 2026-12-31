// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause
//
// Body reference tool on libmodsecurity 3.0.19. One case per line on stdin:
// "CONF CTYPE BODY", one result line per case. See FORMAT.

#include <algorithm>
#include <cstdint>
#include <cstring>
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
#include "modsecurity/intervention.h"
#include "modsecurity/anchored_set_variable.h"
#include "src/variables/xml.h"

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


// The parts of modsecurity.conf-recommended that choose and limit the parsers,
// with no rule that blocks. Extra directives of a case come last.
const char kBase[] =
    "SecRuleEngine On\n"
    "SecRequestBodyAccess On\n"
    "SecRule REQUEST_HEADERS:Content-Type \"^(?:application(?:/soap\\+|/)|text/)xml\" "
    "\"id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML\"\n"
    "SecRule REQUEST_HEADERS:Content-Type \"^application/json\" "
    "\"id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON\"\n"
    "SecRequestBodyLimit 13107200\n"
    "SecRequestBodyNoFilesLimit 131072\n"
    "SecRequestBodyLimitAction Reject\n"
    "SecRequestBodyJsonDepthLimit 512\n"
    "SecArgumentsLimit 1000\n";

using Pairs = std::vector<std::pair<std::string, std::string>>;

// Order in a libmodsecurity collection is hash order: sort by name, then value.
void emit(std::string *out, const char *tag, const modsecurity::AnchoredSetVariable &set) {
    std::vector<const VariableValue *> list;
    const_cast<modsecurity::AnchoredSetVariable &>(set).resolve(&list);
    Pairs pairs;
    for (const VariableValue *v : list) {
        pairs.emplace_back(v->getKey(), v->getValue());
        delete v;
    }
    std::sort(pairs.begin(), pairs.end());
    for (const auto &p : pairs) {
        *out += std::string(" ") + tag + ":" + encode(p.first) + ":" + encode(p.second);
    }
}

void emit_xml(std::string *out, const char *tag, Transaction *t, const char *name) {
    modsecurity::variables::XML xml(name);
    std::vector<const VariableValue *> list;
    xml.evaluate(t, nullptr, &list);
    for (const VariableValue *v : list) {   // document order
        *out += std::string(" ") + tag + ":" + encode(v->getValue());
        delete v;
    }
}

std::string run(ModSecurity *ms, RulesSet *rules, const std::string &ctype,
    const std::string &body) {
    Transaction t(ms, rules, nullptr);
    t.processConnection("127.0.0.1", 40000, "127.0.0.1", 80);
    t.processURI("/", "POST", "1.1");
    if (!ctype.empty()) {
        t.addRequestHeader("Content-Type", ctype);
    }
    t.processRequestHeaders();
    t.appendRequestBody(reinterpret_cast<const unsigned char *>(body.data()), body.size());
    std::string out;
    modsecurity::ModSecurityIntervention it;
    modsecurity::intervention::clean(&it);
    if (t.intervention(&it) && it.status != 200) {
        out += " st:" + std::to_string(it.status);
    }
    modsecurity::intervention::free(&it);
    t.processRequestBody();

    emit(&out, "g", t.m_variableArgs);
    emit(&out, "a", t.m_variableArgsPost);
    emit(&out, "f", t.m_variableFiles);
    emit(&out, "n", t.m_variableFilesNames);
    emit(&out, "s", t.m_variableFilesSizes);
    emit(&out, "fn", t.m_variableMultipartFileName);
    emit(&out, "h", t.m_variableMultipartPartHeaders);
    out += " err:" + encode(t.m_variableReqbodyError.m_value);
    if (!t.m_variableReqbodyErrorMsg.m_value.empty()) {
        out += " msg:" + encode(t.m_variableReqbodyErrorMsg.m_value);
    }
    if (!t.m_variableReqbodyProcessor.m_value.empty()) {
        out += " proc:" + encode(t.m_variableReqbodyProcessor.m_value);
    }
    const std::pair<const char *, const std::string *> flags[] = {
        {"STRICT_ERROR", &t.m_variableMultipartStrictError.m_value},
        {"UNMATCHED_BOUNDARY", &t.m_variableMultipartUnmatchedBoundary.m_value},
        {"BOUNDARY_QUOTED", &t.m_variableMultipartBoundaryQuoted.m_value},
        {"BOUNDARY_WHITESPACE", &t.m_variableMultipartBoundaryWhiteSpace.m_value},
        {"DATA_BEFORE", &t.m_variableMultipartDataBefore.m_value},
        {"DATA_AFTER", &t.m_variableMultipartDataAfter.m_value},
        {"DUPLICATE_PART_HEADER", &t.m_variableMultipartDuplicatePartHeader.m_value},
        {"HEADER_FOLDING", &t.m_variableMultipartHeaderFolding.m_value},
        {"LF_LINE", &t.m_variableMultipartLFLine.m_value},
        {"CRLF_LF_LINES", &t.m_variableMultipartCrlfLFLines.m_value},
        {"MISSING_SEMICOLON", &t.m_variableMultipartMissingSemicolon.m_value},
        {"INVALID_QUOTING", &t.m_variableMultipartInvalidQuoting.m_value},
        {"INVALID_PART", &t.m_variableMultipartInvalidPart.m_value},
        {"INVALID_HEADER_FOLDING", &t.m_variableMultipartInvalidHeaderFolding.m_value},
        {"FILE_LIMIT_EXCEEDED", &t.m_variableMultipartFileLimitExceeded.m_value}};
    for (const auto &f : flags) {
        if (!f.second->empty() && *f.second != "0") {
            out += std::string(" flag:") + f.first + ":" + encode(*f.second);
        }
    }
    auto tx = t.m_collections.m_tx_collection->resolveFirst("MSC_MULTIPART_FILENAME_MISMATCH");
    if (tx) out += " flag:MSC_FILENAME_MISMATCH:" + encode(*tx);
    if (t.m_variableUrlEncodedError.m_value == "1") out += " urlerr:31";
    if (t.m_variableInboundDataError.m_value == "1") out += " inerr:31";
    if (!t.m_variableARGScombinedSize.m_value.empty()) {
        out += " asize:" + encode(t.m_variableARGScombinedSize.m_value);
    }
    if (!t.m_variableFilesCombinedSize.m_value.empty()) {
        out += " fsize:" + encode(t.m_variableFilesCombinedSize.m_value);
    }
    emit_xml(&out, "x", &t, "XML:/*");
    emit_xml(&out, "xa", &t, "XML://@*");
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
    int rc = 0;
    while (std::getline(std::cin, line)) {
        if (line.empty() || line[0] == '#') {
            std::cout << line << "\n";
            continue;
        }
        std::istringstream in(line);
        std::string conf, ctype, body;
        if (!(in >> conf >> ctype >> body)) {
            std::cerr << "bad line\n";
            return 2;
        }
        try {
            auto &rules = sets[conf];
            if (!rules) {
                rules = std::make_unique<RulesSet>();
                const std::string text = kBase + decode(conf);
                if (rules->load(text.c_str()) < 0) {
                    throw std::runtime_error(rules->getParserError());
                }
            }
            std::cout << conf << " " << ctype << " " << body
                      << run(&ms, rules.get(), decode(ctype), decode(body)) << std::endl;
        } catch (const std::exception &e) {
            std::cout << "error " << e.what() << std::endl;
            rc = 1;
        }
    }
    return rc;
}
