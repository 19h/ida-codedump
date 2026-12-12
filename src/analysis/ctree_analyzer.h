#pragma once

#include "common/types.h"

#include <ida/decompiler.hpp>

namespace codedump {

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
