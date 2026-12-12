#include "ctree_analyzer.h"

#include <ida/decompiler.hpp>
#include <ida/function.hpp>
#include <ida/instruction.hpp>
#include <ida/name.hpp>

#include <bit>
#include <format>
#include <cstdint>

namespace codedump {

namespace {

namespace decomp = ida::decompiler;

std::string function_name_or_unknown(ida::Address ea) {
    ida::Result<std::string> name = ida::function::name_at(ea);
    if (name && !name->empty()) return *name;
    auto symbol = ida::name::get(ea);
    if (symbol && !symbol->empty()) return *symbol;
    return ea == ida::BadAddress ? "?" : std::format("0x{:X}", ea);
}

using Op = decomp::ItemType;
using Expr = decomp::ExpressionView;
using Variables = std::vector<decomp::LocalVariable>;

std::string variable_name(const decomp::LocalVariable &var) {
    return var.name.empty() ? std::format("#{}", var.index) : var.name;
}

struct CallTarget {
    ida::Address ea = ida::BadAddress;
    std::string name;
};

CallTarget call_target(Expr call) {
    auto callee = call.call_callee();
    if (!callee) return {};
    if (callee->type() == Op::ExprHelper)
        return {ida::BadAddress, callee->helper_name().value_or("")};
    if (callee->type() != Op::ExprObject) return {};
    const auto ea = callee->object_address().value_or(ida::BadAddress);
    if (ea == ida::BadAddress) return {};
    return {ea, function_name_or_unknown(ea)};
}

const char *binary_operator(Op op) {
    switch (op) {
        case Op::ExprAdd: case Op::ExprAssignAdd: return "add";
        case Op::ExprSub: case Op::ExprAssignSub: return "sub";
        case Op::ExprMul: case Op::ExprAssignMul: return "mul";
        case Op::ExprDivSigned: case Op::ExprAssignDivSigned: return "sdiv";
        case Op::ExprDivUnsigned: case Op::ExprAssignDivUnsigned: return "udiv";
        case Op::ExprModSigned: case Op::ExprAssignModSigned: return "smod";
        case Op::ExprModUnsigned: case Op::ExprAssignModUnsigned: return "umod";
        case Op::ExprShiftLeft: case Op::ExprAssignShiftLeft: return "shl";
        case Op::ExprShiftRightSigned: case Op::ExprAssignShiftRightSigned: return "ashr";
        case Op::ExprShiftRightUnsigned: case Op::ExprAssignShiftRightUnsigned: return "lshr";
        case Op::ExprBitOr: case Op::ExprAssignBitOr: return "or";
        case Op::ExprBitAnd: case Op::ExprAssignBitAnd: return "and";
        case Op::ExprXor: case Op::ExprAssignXor: return "xor";
        case Op::ExprFloatAdd: return "fadd";
        case Op::ExprFloatSub: return "fsub";
        case Op::ExprFloatMul: return "fmul";
        case Op::ExprFloatDiv: return "fdiv";
        case Op::ExprLogicalAnd: return "land";
        case Op::ExprLogicalOr: return "lor";
        case Op::ExprEqual: return "eq";
        case Op::ExprNotEqual: return "ne";
        case Op::ExprSignedGE: return "sge";
        case Op::ExprSignedLE: return "sle";
        case Op::ExprSignedGT: return "sgt";
        case Op::ExprSignedLT: return "slt";
        case Op::ExprUnsignedGE: return "uge";
        case Op::ExprUnsignedLE: return "ule";
        case Op::ExprUnsignedGT: return "ugt";
        case Op::ExprUnsignedLT: return "ult";
        case Op::ExprIndex: return "index";
        default: return nullptr;
    }
}

// Decode displacements independently of host int width. Keep an expression
// instead of wrapping a byte offset that does not fit the signed PTN slice.
std::optional<std::int64_t> displacement(Expr expr, Expr number, int stride) {
    if (number.type() != Op::ExprNumber || stride <= 0) return {};
    auto raw = number.number_value();
    if (!raw) return {};
    auto n = std::bit_cast<std::int64_t>(*raw);
    // Hex-Rays can print a negative subscript as an unsigned 32-bit
    // literal. Only reinterpret it if the actual memory operand confirms
    // that exact signed byte displacement. Never change a scalar literal.
    if (expr.type() == Op::ExprIndex && *raw > INT32_MAX && *raw <= UINT32_MAX
        && number.type_byte_width().value_or(0) == 4 && expr.address() != ida::BadAddress) {
        const auto candidate = (n - (INT64_C(1) << 32)) * stride;
        if (auto insn = ida::instruction::decode(expr.address())) {
            for (const auto &operand : insn->operands()) {
                // For o_displ the SDK uses op_t::addr, exposed as target_address().
                if (operand.type() == ida::instruction::OperandType::MemoryDisplacement
                    && operand.target_address() == static_cast<ida::Address>(candidate))
                    return candidate;
            }
        }
    }
    if (expr.type() == Op::ExprSub) {
        if (n == INT64_MIN) return {};
        n = -n;
    }
    if (n > INT64_MAX / stride || n < INT64_MIN / stride) return {};
    return n * stride;
}

// Bound each record independently, including unusually deep generated ctrees.
// Unknown subtrees stay visible as U(), never as a literal zero.
class ExpressionOrigins {
public:
    explicit ExpressionOrigins(const Variables &variables) : variables_(variables) {}

    Origin read(Expr expr, bool address = false, int depth = 0) {
        if (depth >= 48 || remaining_ == 0) return {};
        --remaining_;
        const auto op = expr.type();
        auto child = [&](const ida::Result<Expr> &operand, bool as_address = false) {
            return operand ? read(*operand, as_address, depth + 1) : Origin{};
        };
        switch (op) {
            case Op::ExprVariable: {
                const auto idx = expr.variable_index();
                if (!idx || *idx < 0 || static_cast<size_t>(*idx) >= variables_.size()) return {};
                const auto &var = variables_[*idx];
                return {var.is_argument ? BaseKind::Param : BaseKind::Local, variable_name(var), "high"};
            }
            case Op::ExprObject: {
                auto ea = expr.object_address();
                if (!ea || *ea == ida::BadAddress) return {};
                auto name = ida::name::get(*ea).value_or("");
                if (name.empty()) name = std::format("0x{:X}", *ea);
                auto fn = ida::function::at(*ea);
                return {fn && fn->start() == *ea ? BaseKind::Function : BaseKind::Global, name, "high"};
            }
            case Op::ExprNumber: {
                auto n = expr.number_value();
                if (!n) return {BaseKind::Constant, "?", "low"};
                return {BaseKind::Constant, std::format("0x{:X}", *n), "high"};
            }
            case Op::ExprString: return {BaseKind::Constant, "(string)", "low"};
            case Op::ExprFloatNumber: return {BaseKind::Constant, "(float)", "low"};
            case Op::ExprSizeof: return {BaseKind::Constant, "sizeof()", "low"};
            case Op::ExprCall: {
                auto target = call_target(expr);
                if (target.ea == ida::BadAddress && !target.name.empty()) {
                    // HIBYTE, __PAIR64__, rotations etc. are ctree helpers,
                    // not calls returning data from another function.
                    Origin helper{BaseKind::Derived, target.name, "low"};
                    auto count = expr.call_argument_count().value_or(0);
                    for (size_t i = 0; i < count; ++i) {
                        helper.inputs.push_back(child(expr.call_argument(i)));
                        if (remaining_ == 0) {
                            if (i + 1 < count) helper.inputs.emplace_back();
                            break;
                        }
                    }
                    return helper;
                }
                return {BaseKind::Return, target.name, target.name.empty() ? "low" : "high"};
            }
            case Op::ExprAssign:
            case Op::ExprComma:
                return child(expr.right(), address);
            case Op::ExprCast: {
                auto src = child(expr.left(), address || expr.pointed_type_byte_width().has_value());
                src.steps.push_back({OriginStep::Cast, 0, expr.type_declaration().value_or("?")});
                return src;
            }
            case Op::ExprRef:
            case Op::ExprDeref: {
                auto src = child(expr.left(), op == Op::ExprDeref);
                src.steps.push_back({op == Op::ExprRef ? OriginStep::AddressOf : OriginStep::Dereference});
                return src;
            }
            case Op::ExprMemberRef:
            case Op::ExprMemberPtr: {
                auto src = child(expr.left(), op == Op::ExprMemberPtr);
                if (op == Op::ExprMemberPtr) src.steps.push_back({OriginStep::Dereference});
                auto member = expr.member_name();
                auto offset = expr.member_offset();
                if (member && !member->empty()) src.steps.push_back({OriginStep::Member, 0, *member});
                else if (offset) src.steps.push_back({OriginStep::Offset, *offset});
                else return {};
                return src;
            }
            case Op::ExprAdd:
            case Op::ExprSub:
            case Op::ExprIndex: {
                auto x = expr.left();
                auto y = expr.right();
                if (!x || !y) return {};
                if (op == Op::ExprAdd && x->type() == Op::ExprNumber) std::swap(x, y);
                auto width = x->pointed_type_byte_width();
                // p[n] yields the element type even for arrays (not pointers).
                int stride = op == Op::ExprIndex ? expr.type_byte_width().value_or(0) : width.value_or(1);
                if (op == Op::ExprIndex || width || address) {
                    if (auto delta = displacement(expr, *y, stride)) {
                        auto src = child(x, true);
                        if (*delta != 0) src.steps.push_back({OriginStep::Offset, *delta});
                        if (op == Op::ExprIndex) src.steps.push_back({OriginStep::Dereference});
                        return src;
                    }
                }
                break;
            }
            case Op::ExprTernary:
                return derived("select", {child(expr.left()), child(expr.right()), child(expr.third())});
            case Op::ExprNeg: return derived("neg", {child(expr.left())});
            case Op::ExprFloatNeg: return derived("fneg", {child(expr.left())});
            case Op::ExprLogicalNot: return derived("lnot", {child(expr.left())});
            case Op::ExprBitNot: return derived("not", {child(expr.left())});
            case Op::ExprPreInc: return derived("preinc", {child(expr.left())});
            case Op::ExprPreDec: return derived("predec", {child(expr.left())});
            case Op::ExprPostInc: return derived("postinc", {child(expr.left())});
            case Op::ExprPostDec: return derived("postdec", {child(expr.left())});
            default: break;
        }
        if (auto name = binary_operator(op))
            return derived(name, {child(expr.left()), child(expr.right())});
        return {};
    }

private:
    static Origin derived(const char *op, std::vector<Origin> inputs) {
        // The operation is known. A single exact source is not.
        return {BaseKind::Derived, op, "low", std::move(inputs)};
    }

    const Variables &variables_;
    size_t remaining_ = 128;
};

} // namespace

// Visitor class for ctree traversal
class ProvCollector : public decomp::CtreeVisitor {
public:
    ProvCollector(const Variables &variables,
                  FunctionSummary &summary)
        : variables_(variables), summary_(summary) {}

    decomp::VisitAction visit_expression(decomp::ExpressionView expr) override {
        switch (expr.type()) {
            case decomp::ItemType::ExprCall:
                process_call(expr);
                break;
            case decomp::ItemType::ExprAssign:
                process_assignment(expr);
                break;
            case decomp::ItemType::ExprObject:
                process_global_read(expr);
                break;
            default:
                break;
        }
        return decomp::VisitAction::Continue;
    }

private:
    void process_call(decomp::ExpressionView call_expr) {
        auto target = call_target(call_expr);
        if (target.ea == ida::BadAddress) return;

        ida::Result<std::size_t> arg_count = call_expr.call_argument_count();
        if (!arg_count) return;

        for (size_t i = 0; i < *arg_count; i++) {
            ida::Result<decomp::ExpressionView> arg = call_expr.call_argument(i);
            if (!arg) continue;
            ArgUse au;
            au.call_ea = call_expr.address();
            au.callee_ea = target.ea;
            au.callee_name = target.name;
            au.arg_idx = static_cast<int>(i);
            au.origin = ExpressionOrigins(variables_).read(*arg);
            summary_.arg_uses.push_back(std::move(au));
        }
    }

    void process_assignment(decomp::ExpressionView asg_expr) {
        ida::Result<decomp::ExpressionView> lhs = asg_expr.left();
        ida::Result<decomp::ExpressionView> rhs = asg_expr.right();
        if (!lhs || !rhs) return;

        if (lhs->type() == Op::ExprVariable) {
            auto dst = ExpressionOrigins(variables_).read(*lhs);
            if (dst.kind == BaseKind::Unknown) return;
            summary_.aliases.push_back({dst.kind, dst.name, ExpressionOrigins(variables_).read(*rhs)});
        }

        // Check if LHS is a global write
        if (lhs->type() == decomp::ItemType::ExprObject) {
            GlobalAccess ga;
            ida::Result<ida::Address> object_address = lhs->object_address();
            ga.global_ea = object_address ? static_cast<ida::Address>(*object_address) : ida::BadAddress;
            ida::Result<std::string> name = ida::name::get(ga.global_ea);
            ga.global_name = name ? *name : "";
            ga.is_write = true;
            ga.access_ea = static_cast<ida::Address>(asg_expr.address());
            summary_.global_accesses.push_back(std::move(ga));
        }
    }

    void process_global_read(decomp::ExpressionView obj_expr) {
        // Skip if this is the LHS of an assignment (handled in process_assignment)
        if (obj_expr.is_assignment_lhs())
            return;

        // Check if it's a global (not a function)
        ida::Result<ida::Address> object_address = obj_expr.object_address();
        if (!object_address) return;
        if (ida::function::at(*object_address))
            return;  // It's a function reference, not a global variable

        GlobalAccess ga;
        ga.global_ea = static_cast<ida::Address>(*object_address);
        ida::Result<std::string> name = ida::name::get(*object_address);
        ga.global_name = name ? *name : "";
        ga.is_write = false;
        ga.access_ea = static_cast<ida::Address>(obj_expr.address());
        summary_.global_accesses.push_back(std::move(ga));
    }

    const std::vector<decomp::LocalVariable> &variables_;
    FunctionSummary &summary_;
};

bool CtreeAnalyzer::analyze_function(ida::Address func_ea, FunctionSummary &summary) {
    summary.func_ea = func_ea;
    summary.func_name = function_name_or_unknown(func_ea);

    // Decompile the function
    ida::Result<decomp::DecompiledFunction> decompiled =
        decomp::decompile(func_ea);
    if (!decompiled) {
        return false;
    }

    // Extract parameters and locals
    ida::Result<std::vector<decomp::LocalVariable>> variables =
        decompiled->variables();
    if (!variables) return false;

    for (const auto &lv : *variables) {
        if (lv.is_argument) {
            summary.params.push_back(variable_name(lv));
        } else {
            summary.locals.push_back(variable_name(lv));
        }
    }

    // Visit the ctree
    ProvCollector collector(*variables, summary);
    decomp::VisitOptions options;
    options.track_parents = true;
    ida::Result<int> visited = decompiled->visit(collector, options);
    if (!visited) return false;

    return true;
}

AliasChain CtreeAnalyzer::resolve_alias_chain(
    const std::string &var_name,
    const std::vector<Alias> &aliases,
    int max_depth
) {
    AliasChain result;
    result.accumulated_offset = 0;

    // Build a map from variable name to its definition
    std::map<std::string, const Alias*> alias_map;
    for (const auto &alias : aliases) {
        // Only track local/param LHS assignments
        if (alias.lhs_kind == BaseKind::Local || alias.lhs_kind == BaseKind::Param) {
            auto [it, unique] = alias_map.emplace(alias.lhs_name, &alias);
            if (!unique) it->second = nullptr;
        }
    }

    std::set<std::string> visited;
    std::string current = var_name;
    int depth = 0;

    while (depth < max_depth && visited.find(current) == visited.end()) {
        visited.insert(current);
        result.intermediate_vars.push_back(current);

        auto it = alias_map.find(current);
        if (it == alias_map.end()) {
            // No more aliases - this is the ultimate origin
            result.ultimate_origin = current;
            break;
        }

        // Without reaching definitions, multiple writes do not establish a
        // unique origin. Do not follow a transformed RHS as a plain alias.
        if (!it->second || !it->second->rhs.steps.empty()
            || it->second->rhs.kind == BaseKind::Derived || it->second->rhs.kind == BaseKind::Unknown) {
            result.confidence = "low";
            result.ultimate_origin = current;
            break;
        }
        const Alias &alias = *it->second;
        result.offset_deltas.push_back(0);

        // Determine confidence based on chain
        if (alias.rhs.confidence == "low") {
            result.confidence = "low";
        } else if (alias.rhs.confidence == "med" && result.confidence == "high") {
            result.confidence = "med";
        }

        // Check if RHS is another local/param that we can continue tracing
        if (alias.rhs.kind == BaseKind::Local || alias.rhs.kind == BaseKind::Param) {
            current = alias.rhs.name;
        } else {
            // Reached a non-local origin (global, constant, return value)
            result.ultimate_origin = alias.rhs.name;
            result.origin_kind = alias.rhs.kind;
            break;
        }

        depth++;
    }

    // If we exhausted depth or hit a cycle, mark as low confidence
    if (depth >= max_depth || (visited.find(current) != visited.end() && result.ultimate_origin.empty())) {
        result.confidence = "low";
        if (result.ultimate_origin.empty()) {
            result.ultimate_origin = current;
        }
    }

    return result;
}

} // namespace codedump
