#include "analysis/ctree_analyzer.h"
#include "analysis/ptn_emitter.h"

#include <iostream>

using namespace codedump;

static_assert(literal_bits(0xFFFFFFFFFFFFFF81ULL, 1) == 0x81);
static_assert(literal_bits(0xFFFFFFFFFFFFC000ULL, 2) == 0xC000);
static_assert(literal_bits(0xFFFFFFFFFFFFFFA9ULL, 4) == 0xFFFFFFA9);
static_assert(literal_bits(0xFEDCBA9876543210ULL, 8) == 0xFEDCBA9876543210ULL);
static_assert(literal_bits(UINT64_MAX, 0) == UINT64_MAX);
static_assert(literal_bits(0, 1) == 0);

int main() {
    std::map<ida::Address, FunctionSummary> summaries;
    auto &caller = summaries[0x1000];
    caller.func_ea = 0x1000;
    caller.func_name = "caller";
    auto &callee = summaries[0x2000];
    callee.func_ea = 0x2000;
    callee.func_name = "callee";
    callee.params = {"arg"};

    for (const char *literal : {"0xFFFFFFA9", "0xFFFFFFC9", "0xFFFFFFD0", "0x0", "(float)"}) {
        Alias alias{};
        alias.lhs_kind = BaseKind::Local;
        alias.lhs_name = "v25";
        alias.rhs.kind = BaseKind::Constant;
        alias.rhs.name = literal;
        alias.rhs.confidence = "med";
        caller.aliases.push_back(alias);
    }

    ArgUse arg{};
    arg.call_ea = 0x1010;
    arg.callee_ea = callee.func_ea;
    arg.arg_idx = 0;
    arg.origin.kind = BaseKind::Constant;
    arg.origin.name = "0xFEDCBA9876543210";
    caller.arg_uses.push_back(arg);

    PTNEmitter emitter(summaries);
    const auto code = emitter.per_function_annotations(0);
    const auto ptn = emitter.emit_ptn({}, 0);
    const auto hints = emitter.per_instruction_hints(0);
    bool ok = true;
    auto expect = [&](const std::string &text, const std::string &record) {
        if (!text.contains(record)) {
            std::cerr << "Missing " << record << " in\n" << text << '\n';
            ok = false;
        }
    };
    for (const char *literal : {"0xFFFFFFA9", "0xFFFFFFC9", "0xFFFFFFD0", "0x0", "?"}) {
        const auto record = std::string("A:L(v25):=C(") + literal + ") {conf=med}";
        expect(code.at(caller.func_ea), "// @PTN " + record);
        expect(ptn, record);
    }
    const std::string outbound = "E:C(0xFEDCBA9876543210)";
    const std::string inbound = "I:C(0xFEDCBA9876543210)";
    expect(code.at(caller.func_ea), outbound);
    expect(code.at(callee.func_ea), inbound);
    expect(ptn, outbound);
    expect(ptn, inbound);
    expect(hints.at(caller.func_ea).at(arg.call_ea).at(0), outbound);
    return ok ? 0 : 1;
}
