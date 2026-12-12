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
    use.origin.kind = BaseKind::Param;
    use.origin.name = std::move(param);
    use.origin.confidence = "high";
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
    field.origin.steps = {{OriginStep::Member, 0, "field"}, {OriginStep::AddressOf},
                          {OriginStep::Cast, 0, "void *"}};
    field.origin.confidence = "low";
    first.arg_uses.push_back(field);
    auto extra = pass_to(2, 0x12, "arg");
    extra.arg_idx = 1;
    first.arg_uses.push_back(extra);
    auto outside = pass_to(0x123456789ULL, ida::BadAddress, "arg");
    outside.callee_name = "external";
    first.arg_uses.push_back(outside);

    Alias alias{};
    alias.lhs.kind = BaseKind::Local;
    alias.lhs.name = "v1";
    alias.rhs.kind = BaseKind::Param;
    alias.rhs.name = "arg";
    alias.rhs.steps = {{OriginStep::Offset, -8}, {OriginStep::Dereference}};
    alias.rhs.confidence = "low";
    first.aliases.push_back(alias);
    functions.at(2).aliases.push_back(alias);
    Alias indirect{};
    indirect.lhs.kind = BaseKind::Local;
    indirect.lhs.name = "v2";
    indirect.rhs.kind = BaseKind::Return;
    first.aliases.push_back(indirect);
    first.global_accesses.push_back({0x100000001ULL, "", true, 0x15});
    functions.at(2).global_accesses.push_back({0x3000, "source", false, 0x25});

    Origin shift{BaseKind::Derived, "shl", "low",
                 {{BaseKind::Constant, "0x1"}, {BaseKind::Param, "arg"}}};
    first.aliases.push_back({{BaseKind::Local, "bits"}, shift});
    Origin nested{BaseKind::Param, "arg", "high"};
    nested.steps = {{OriginStep::Dereference}, {OriginStep::Cast, 0, "char *"},
                    {OriginStep::Offset, INT64_MIN}, {OriginStep::Dereference}};
    first.aliases.push_back({{BaseKind::Local, "nested"}, nested});
    first.aliases.push_back({{BaseKind::Local, "fn"}, {BaseKind::Function, "fun2", "high"}});
    Origin low{BaseKind::Derived, "LODWORD", "low", {{BaseKind::Local, "parts"}}};
    first.aliases.push_back({low, {BaseKind::Constant, "0x0", "high"}});
    PTNEmitter emitter(functions);
    auto code = emitter.per_function_annotations(2);
    auto standalone = emitter.emit_ptn({}, 2);
    auto hints = emitter.per_instruction_hints(2);
    for (const std::string *text : {&code.at(1), &standalone}) {
        check(text->contains("A:L(v1):=P(arg)@[-0x8:?]* {conf=low}"), "signed load and alias confidence");
        check(text->contains("A:L(bits):=D(shl,C(0x1),P(arg)) {conf=low}"), "computed shift");
        check(text->contains("A:L(nested):=P(arg)*:(char *)@[-0x8000000000000000:?]*"), "step order");
        check(text->contains("A:D(LODWORD,L(parts)):=C(0x0)") && !text->contains("A:L(parts):="),
              "partial assignment keeps its destination");
        check(text->contains("A:L(fn):=F(fun2)"), "function reference");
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
    const std::set<ida::Address> limited{1, 2};
    const auto partial = emitter.emit_ptn({}, 3, &limited);
    check(!partial.contains("A(F3,"), "a chain cannot refer to an omitted function ID");
    check(partial.contains("A(F2,0) -> A(fun3,0)"), "external end of chain uses its name");
    const std::set<ida::Address> last{2, 3};
    auto limited_code = emitter.per_function_annotations(3, &last);
    check(limited_code.size() == 2 && !limited_code.at(2).contains("caller=F1"),
          "inline selection excludes omitted callers");
    check(limited_code.at(3).contains("caller=F2"), "retained caller IDs remain stable");
    check(limited_code.at(2).contains("A(F3,0) -> A(fun4,0)"), "external end of inline chain");
    const std::set<ida::Address> empty;
    check(emitter.per_function_annotations(2, &empty).empty(), "an empty restriction selects no scopes");
    functions.at(2).modified_params.insert("arg");
    check(!emitter.per_function_annotations(2).at(1).contains("A(F2,0) -> A(F3,0)"),
          "a reassigned parameter must not forward its caller's value");
    first.func_name = "quote\"\\\n";
    auto json = emitter.emit_ptn_json({}, 0);
    check(json.contains("\"origin\": \"D(LODWORD,L(parts))\""), "JSON partial destination");
    check(json.contains("quote\\\"\\\\\\u000A"), "JSON string escaping");
    check(json.contains("\"kind\": \"R\""), "JSON return origin");
    check(!json.contains("\"param\": 1"), "JSON excludes variadic slots");
    return failures != 0;
}
