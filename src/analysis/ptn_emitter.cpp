#include "ptn_emitter.h"

#include <algorithm>
#include <deque>
#include <format>
#include <sstream>

namespace codedump {
namespace {

std::string hex(ida::Address value) {
    return std::format("0x{:X}", value);
}

std::string origin(const Origin &value) {
    std::string node;
    switch (value.kind) {
        case BaseKind::Local:
        case BaseKind::Param:
        case BaseKind::Global:
        case BaseKind::Function:
        case BaseKind::Return:
            node = std::format("{}({})", base_kind_char(value.kind), value.name.empty() ? "?" : value.name);
            break;
        case BaseKind::Constant:
            node = value.name.starts_with("0x") ? "C(" + value.name + ")" : "C(?)";
            break;
        case BaseKind::Derived:
            node = "D(" + value.name;
            for (const auto &input : value.inputs) node += "," + origin(input);
            node += ")";
            break;
        default:
            node = "U()";
    }
    for (const auto &step : value.steps) {
        switch (step.kind) {
            case OriginStep::Offset: {
                // Negate in unsigned arithmetic, including INT64_MIN.
                const auto n = static_cast<std::uint64_t>(step.offset);
                node += std::format("@[{}{}:?]", step.offset < 0 ? "-" : "", hex(step.offset < 0 ? 0 - n : n));
                break;
            }
            case OriginStep::Member: node += "." + step.text; break;
            case OriginStep::AddressOf: node += "&"; break;
            case OriginStep::Dereference: node += "*"; break;
            case OriginStep::Cast: node += ":(" + step.text + ")"; break;
        }
    }
    return node;
}

std::string metadata(const ArgUse &use, bool hint, const std::string &caller = {}) {
    std::string text = " {";
    if (!caller.empty()) text += "caller=" + caller + ",";
    text += "conf=" + use.origin.confidence;
    if (!hint && use.call_ea != ida::BadAddress) text += ",cs=" + hex(use.call_ea);
    return text + "}";
}

std::string argument(const std::string &name, int idx) {
    return std::format("A({},{})", name, idx);
}

bool valid_call(const ArgUse &use) {
    return use.callee_ea != ida::BadAddress && use.arg_idx >= 0;
}

} // namespace

PTNEmitter::PTNEmitter(const std::map<ida::Address, FunctionSummary> &summaries)
    : summaries_(summaries) {
    for (const auto &[ea, _] : summaries_)
        fid_by_ea_[ea] = "F" + std::to_string(fid_by_ea_.size() + 1);
}

std::string PTNEmitter::fid(ida::Address ea) const {
    auto it = fid_by_ea_.find(ea);
    return it == fid_by_ea_.end() ? hex(ea) : it->second;
}

PTNEmitter::Selection PTNEmitter::select(const Selection &start, const Selection *restrict_eas) const {
    const auto &requested = restrict_eas ? *restrict_eas : start;
    Selection result;
    for (const auto &[ea, _] : summaries_) {
        if ((!restrict_eas && start.empty()) || requested.contains(ea))
            result.insert(ea);
    }
    return result;
}

PTNEmitter::IncomingMap PTNEmitter::incoming(const Selection &targets) const {
    IncomingMap result;
    for (auto caller : targets) {
        for (const auto &use : summaries_.at(caller).arg_uses) {
            if (!valid_call(use) || !targets.contains(use.callee_ea)) continue;
            const auto &params = summaries_.at(use.callee_ea).params;
            // A variadic argument is not an extra formal parameter.
            if (static_cast<size_t>(use.arg_idx) < params.size())
                result[{use.callee_ea, use.arg_idx}].push_back({caller, &use});
        }
    }
    return result;
}

PTNEmitter::ForwardMap PTNEmitter::forwarding(const Selection &targets) const {
    ForwardMap result;
    for (auto ea : targets) {
        const auto &fn = summaries_.at(ea);
        for (const auto &use : fn.arg_uses) {
            if (!valid_call(use) || use.origin.kind != BaseKind::Param || use.origin.name.empty()
                || !use.origin.steps.empty() || use.origin.confidence != "high"
                || fn.modified_params.contains(use.origin.name)) continue;
            auto param = std::find(fn.params.begin(), fn.params.end(), use.origin.name);
            if (param == fn.params.end()
                || std::find(param + 1, fn.params.end(), use.origin.name) != fn.params.end()) continue;
            result[{ea, static_cast<int>(param - fn.params.begin())}].push_back(&use);
        }
    }
    return result;
}

std::string PTNEmitter::callee(const ArgUse &use, bool prefer_id) const {
    auto it = summaries_.find(use.callee_ea);
    if (it != summaries_.end()) {
        if (prefer_id) return fid(use.callee_ea);
        if (!it->second.func_name.empty() && it->second.func_name != "?") return it->second.func_name;
    }
    if (!use.callee_name.empty() && use.callee_name != "?") return use.callee_name;
    return hex(use.callee_ea);
}

void PTNEmitter::emit_chains(const ArgUse &initial, int depth, const ForwardMap &forward,
                             const Selection &targets, const std::string &src, const Emit &emit, ida::Address caller) const {
    struct Path {
        Slot slot;
        int hops;
        std::string text;
    };
    const Slot start{initial.callee_ea, initial.arg_idx};
    if (depth < 2 || !forward.contains(start)) return;
    std::deque<Path> queue;
    queue.push_back({start, 1, "E:" + src + " -> " + argument(fid(initial.callee_ea), initial.arg_idx)});
    std::set<Slot> expanded;
    while (!queue.empty()) {
        auto path = std::move(queue.front());
        queue.pop_front();
        if (path.hops >= depth || !expanded.insert(path.slot).second) continue;
        auto it = forward.find(path.slot);
        if (it == forward.end()) continue;
        for (const auto *next : it->second) {
            const bool in_scope = targets.contains(next->callee_ea);
            auto text = path.text + " -> " + argument(callee(*next, in_scope), next->arg_idx);
            emit(caller, initial.call_ea, text);
            if (in_scope)
                queue.push_back({{next->callee_ea, next->arg_idx}, path.hops + 1, std::move(text)});
        }
    }
}

// One rendering path keeps code, standalone PTN and instruction hints in sync.
// An incoming edge refers to the same argument object as its outgoing edge.
void PTNEmitter::records(const Selection &targets, int depth, bool hints, const Emit &emit) const {
    const auto inbound = hints ? IncomingMap{} : incoming(targets);
    const auto forward = depth > 1 ? forwarding(targets) : ForwardMap{};
    for (auto ea : targets) {
        const auto &fn = summaries_.at(ea);
        if (!hints) {
            emit(ea, ida::BadAddress, "D:" + fid(ea) + "=" + hex(ea) + "," + fn.func_name);
            for (const auto &alias : fn.aliases) {
                emit(ea, ida::BadAddress, std::format("A:{}:={} {{conf={}}}",
                     origin(alias.lhs), origin(alias.rhs), alias.rhs.confidence));
            }
            for (size_t i = 0; i < fn.params.size(); ++i) {
                auto it = inbound.find({ea, static_cast<int>(i)});
                if (it == inbound.end()) continue;
                auto param = fn.params[i].empty() ? fid(ea) + "," + std::to_string(i) : fn.params[i];
                for (const auto &[caller, use] : it->second) {
                    emit(ea, ida::BadAddress, "I:" + origin(use->origin) + metadata(*use, false, fid(caller))
                         + " -> P(" + param + ")");
                }
            }
        }
        for (const auto &use : fn.arg_uses) {
            if (!valid_call(use) || (hints && use.call_ea == ida::BadAddress)) continue;
            auto src = origin(use.origin) + metadata(use, hints);
            emit(ea, use.call_ea, "E:" + src + " -> " + argument(callee(use), use.arg_idx));
            if (use.origin.kind == BaseKind::Local || use.origin.kind == BaseKind::Param)
                emit_chains(use, depth, forward, targets, src, emit, ea);
        }
        for (const auto &ga : fn.global_accesses) {
            if (ga.global_ea == ida::BadAddress || (hints && ga.access_ea == ida::BadAddress)) continue;
            auto global = "G(" + (ga.global_name.empty() ? hex(ga.global_ea) : ga.global_name) + ")";
            auto func = "F(" + (fn.func_name.empty() ? fid(ea) : fn.func_name) + ")";
            emit(ea, ga.access_ea, ga.is_write ? "G:" + func + " -> " + global
                                               : "G:" + global + " -> " + func);
        }
    }
}

std::map<ida::Address, std::string> PTNEmitter::per_function_annotations(
    int callee_depth, const Selection *restrict_eas) {
    std::map<ida::Address, std::string> result;
    records(select({}, restrict_eas), callee_depth, false, [&](auto ea, auto, const auto &line) {
        result[ea] += "// @PTN " + line + "\n";
    });
    return result;
}

std::map<ida::Address, std::map<ida::Address, std::vector<std::string>>>
PTNEmitter::per_instruction_hints(int callee_depth) {
    std::map<ida::Address, std::map<ida::Address, std::vector<std::string>>> hints;
    records(select({}, nullptr), callee_depth, true, [&](auto ea, auto site, const auto &line) {
        hints[ea][site].push_back("@PTN " + line);
    });
    return hints;
}

std::string PTNEmitter::emit_ptn(const Selection &start_eas, int callee_depth, const Selection *restrict_eas) {
    const auto targets = select(start_eas, restrict_eas);
    std::string result = "#PTN v1\n";
    if (targets.size() > 1) {
        result += "D:";
        for (auto ea : targets) {
            if (ea != *targets.begin()) result += ";";
            result += fid(ea) + "=" + hex(ea) + "," + summaries_.at(ea).func_name;
        }
        result += "\n";
    }
    records(targets, callee_depth, false, [&](auto, auto, const auto &line) {
        result += line + "\n";
    });
    return result;
}

namespace {

std::string json_string(const std::string &text) {
    std::string result = "\"";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') result += '\\';
        if (c < 0x20) result += std::format("\\u{:04X}", c);
        else result += c;
    }
    return result + '"';
}

} // namespace

std::string PTNEmitter::emit_ptn_json(const Selection &start_eas, int /*callee_depth*/,
                                       const Selection *restrict_eas) {
    const auto targets = select(start_eas, restrict_eas);
    std::ostringstream ss;
    ss << "{\n  \"version\": \"1\",\n  \"dict\": [";
    bool first = true;
    auto separator = [&] {
        if (!first) ss << ", ";
        first = false;
    };
    for (auto ea : targets) {
        separator();
        ss << "{\"fid\": \"" << fid(ea) << "\", \"ea\": \"" << hex(ea)
           << "\", \"name\": " << json_string(summaries_.at(ea).func_name) << "}";
    }
    ss << "],\n  \"aliases\": [";
    first = true;
    for (auto ea : targets) {
        for (const auto &alias : summaries_.at(ea).aliases) {
            separator();
            ss << "{\"func\": {\"fid\": \"" << fid(ea) << "\"}, "
               << "\"dst\": {\"kind\": \"" << base_kind_char(alias.lhs.kind)
               << "\", \"name\": " << json_string(alias.lhs.name)
               << ", \"origin\": " << json_string(origin(alias.lhs)) << "}, "
               << "\"src\": {\"kind\": \"" << base_kind_char(alias.rhs.kind)
               << "\", \"name\": " << json_string(alias.rhs.name)
               << ", \"origin\": " << json_string(origin(alias.rhs)) << "}}";
        }
    }
    ss << "],\n  \"calls\": [";
    first = true;
    for (auto ea : targets) {
        for (const auto &use : summaries_.at(ea).arg_uses) {
            if (!valid_call(use)) continue;
            separator();
            ss << "{\"caller\": {\"fid\": \"" << fid(ea) << "\"}, \"callee\": {";
            if (targets.contains(use.callee_ea)) ss << "\"fid\": \"" << fid(use.callee_ea) << "\"";
            else ss << "\"ea\": \"" << hex(use.callee_ea) << "\", \"name\": " << json_string(callee(use));
            ss << "}, \"arg_index\": " << use.arg_idx
               << ", \"origin\": " << json_string(origin(use.origin)) << "}";
        }
    }
    ss << "],\n  \"globals\": [";
    first = true;
    for (auto ea : targets) {
        for (const auto &ga : summaries_.at(ea).global_accesses) {
            if (ga.global_ea == ida::BadAddress) continue;
            separator();
            ss << "{\"func\": {\"fid\": \"" << fid(ea) << "\"}, "
               << "\"op\": \"" << (ga.is_write ? "W" : "R") << "\", "
               << "\"global_ea\": \"" << hex(ga.global_ea) << "\", "
               << "\"global_name\": " << json_string(ga.global_name) << "}";
        }
    }
    ss << "],\n  \"inbound\": [";
    first = true;
    for (const auto &[key, entries] : incoming(targets)) {
        for (const auto &entry : entries) {
            separator();
            ss << "{\"to\": {\"fid\": \"" << fid(key.first) << "\", \"param\": " << key.second
               << "}, \"from\": {\"fid\": \"" << fid(entry.caller) << "\"}}";
        }
    }
    ss << "]\n}\n";
    return ss.str();
}

} // namespace codedump
