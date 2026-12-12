#include "analysis/ptn_emitter.h"

#include <iostream>
#include <string_view>

using namespace codedump;

namespace {
int failures = 0;

void check(bool pass, std::string_view message) {
    if (!pass) {
        ++failures;
        std::cerr << "FAIL " << message << '\n';
    }
}

ArgUse pass_to(ida::Address dest, ida::Address site, std::string param) {
    ArgUse use{};
    use.callee_ea = dest;
    use.call_ea = site;
    use.arg_idx = 0;
    use.origin_kind = BaseKind::Param;
    use.origin_name = std::move(param);
    use.confidence = "high";
    return use;
}
}

int main() {
    std::map<ida::Address, FunctionSummary> functions;
    for (int i = 1; i <= 4; ++i) {
        auto &fn = functions[i];
        fn.func_ea = i;
        fn.func_name = "fun" + std::to_string(i);
        fn.params = {"arg"};
        if (i < 4) fn.arg_uses.push_back(pass_to(i + 1, 0x10 * i, "arg"));
    }
    auto &first = functions.at(1);
    auto field = pass_to(2, 0x11, "arg");
    field.member_name = "field";
    field.mode = "&";
    field.cast_txt = "void *";
    field.confidence = "low";
    first.arg_uses.push_back(field);
    auto extra = pass_to(2, 0x12, "arg");
    extra.arg_idx = 1;
    first.arg_uses.push_back(extra);
    auto outside = pass_to(0x123456789ULL, ida::BadAddress, "arg");
    outside.callee_name = "external";
    first.arg_uses.push_back(outside);

    Alias alias{};
    alias.lhs_kind = BaseKind::Local;
    alias.lhs_name = "v1";
    alias.rhs_kind = BaseKind::Param;
    alias.rhs_name = "arg";
    alias.offset = -8;
    alias.mode = "*";
    alias.confidence = "low";
    first.aliases.push_back(alias);
    functions.at(2).aliases.push_back(alias);
    Alias indirect{};
    indirect.lhs_kind = BaseKind::Local;
    indirect.lhs_name = "v2";
    indirect.rhs_kind = BaseKind::Return;
    first.aliases.push_back(indirect);
    first.global_accesses.push_back({0x100000001ULL, "", true, 0x15});
    functions.at(2).global_accesses.push_back({0x3000, "source", false, 0x25});

    PTNEmitter emitter(functions);
    auto code = emitter.per_function_annotations(2);
    auto standalone = emitter.emit_ptn({}, 2);
    auto hints = emitter.per_instruction_hints(2);
    for (const std::string *text : {&code.at(1), &standalone}) {
        check(text->contains("A:L(v1):=P(arg)@[-0x8:?]* {conf=low}"), "signed load and alias confidence");
        check(text->contains("A:L(v2):=R(?)"), "indirect return must not name the caller");
        check(text->contains("E:P(arg).field&:(void *) {conf=low,cs=0x11} -> A(fun2,0)"), "outbound origin");
        check(text->contains("G:F(fun1) -> G(0x100000001)"), "write-only global");
        check(text->contains("-> A(external,0)"), "known external name");
        check(!text->contains("cs=0xFFFFFFFFFFFFFFFF"), "missing call address");
        check(text->contains("A(F2,0) -> A(F3,0)"), "identity forwarding");
        check(!text->contains("A(F2,0) -> A(F3,0) ->"), "depth includes initial hop");
    }
    for (const std::string *text : {&code.at(2), &standalone}) {
        check(text->contains("I:P(arg).field&:(void *) {caller=F1,conf=low,cs=0x11} -> P(arg)"), "inbound origin");
        check(!text->contains("-> P(F2,1)"), "no fictitious variadic parameter");
        check(text->contains("G:G(source) -> F(fun2)"), "read-only global");
    }
    check(hints.at(1).at(0x11).front().contains("P(arg).field&:(void *) {conf=low}"), "assembly origin");
    check(!hints.at(1).contains(ida::BadAddress), "no hint for missing call address");
    check(standalone.find("A:L(v1)") != standalone.rfind("A:L(v1)"), "independent local scopes");
    check(!emitter.emit_ptn({2}, 2).contains("caller=F1"), "no excluded caller in partial dump");
    first.func_name = "quote\"\\\n";
    auto json = emitter.emit_ptn_json({}, 0);
    check(json.contains("quote\\\"\\\\\\u000A"), "JSON string escaping");
    check(json.contains("\"kind\": \"R\""), "JSON return origin");
    check(!json.contains("\"param\": 1"), "JSON excludes variadic slots");
    return failures != 0;
}
