#pragma once

#include "common/types.h"

#include <ida/decompiler.hpp>

namespace codedump {

// cnumber_t::value sign-extends signed operands to 64 bits. PTN displays
// the original expression bits, independently of any later cast or load.
constexpr std::uint64_t literal_bits(std::uint64_t n, std::uint64_t width_bytes) {
    if (width_bytes == 0 || width_bytes >= sizeof(n)) return n;
    return n & ((std::uint64_t{1} << (8 * width_bytes)) - 1);
}

class CtreeAnalyzer {
public:
    CtreeAnalyzer() = default;

    // Analyze a function's ctree and populate the summary
    bool analyze_function(ida::Address func_ea, FunctionSummary &summary);

    // Resolve alias chains within a function to find ultimate origin
    static AliasChain resolve_alias_chain(
        const std::string &var_name,
        const std::vector<Alias> &aliases,
        int max_depth = 10
    );
};

} // namespace codedump
