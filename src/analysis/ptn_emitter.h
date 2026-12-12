#pragma once

#include "common/types.h"
#include <map>
#include <vector>
#include <string>
#include <set>
#include <functional>

namespace codedump {

// PTN (Provenance Tracking Notation) generator
class PTNEmitter {
public:
    explicit PTNEmitter(const std::map<ida::Address, FunctionSummary> &summaries);

    // Generate per-function PTN annotations for embedding in code output
    std::map<ida::Address, std::string> per_function_annotations(
        int callee_depth, const std::set<ida::Address> *restrict_eas = nullptr);

    // Generate per-instruction hints for assembly output
    std::map<ida::Address, std::map<ida::Address, std::vector<std::string>>> per_instruction_hints(int callee_depth);

    // Emit full PTN format
    std::string emit_ptn(
        const std::set<ida::Address> &start_eas,
        int callee_depth,
        const std::set<ida::Address> *restrict_eas = nullptr
    );

    // Emit PTN as JSON
    std::string emit_ptn_json(
        const std::set<ida::Address> &start_eas,
        int callee_depth,
        const std::set<ida::Address> *restrict_eas = nullptr
    );

private:
    using Selection = std::set<ida::Address>;
    using Slot = std::pair<ida::Address, int>;
    struct Incoming {
        ida::Address caller;
        const ArgUse *use;
    };
    using IncomingMap = std::map<Slot, std::vector<Incoming>>;
    using ForwardMap = std::map<Slot, std::vector<const ArgUse *>>;
    using Emit = std::function<void(ida::Address, ida::Address, const std::string &)>;

    std::string fid(ida::Address ea) const;
    Selection select(const Selection &start, const Selection *restrict_eas) const;
    IncomingMap incoming(const Selection &targets) const;
    ForwardMap forwarding(const Selection &targets) const;
    std::string callee(const ArgUse &use, bool prefer_id = false) const;
    void emit_chains(const ArgUse &initial, int depth, const ForwardMap &forward,
                     const Selection &targets, const std::string &origin, const Emit &emit, ida::Address caller) const;
    void records(const Selection &targets, int depth, bool hints, const Emit &emit) const;

    const std::map<ida::Address, FunctionSummary> &summaries_;
    std::map<ida::Address, std::string> fid_by_ea_;
};

} // namespace codedump
