#include "ctree_analyzer.h"
#include "data_ref_collector.h"

#include <ida/address.hpp>
#include <ida/decompiler.hpp>
#include <ida/function.hpp>
#include <ida/instruction.hpp>
#include <ida/name.hpp>
#include <ida/type.hpp>
#include <ida/xref.hpp>

#include <bit>
#include <cstdint>
#include <format>
#include <utility>

// Inspect the SDK operands directly. idax exposes the immediate value but
// not the ARM immediate shift, and the rendered operand is user-editable.
#include "common/warn_off.h"
#include <pro.h>
#include <ida.hpp>
#include <idp.hpp>
#include <ua.hpp>
#include <allins.hpp>
#include <regfinder.hpp>
#include "common/warn_on.h"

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

// Match the exact operand target. An instruction can have unrelated code
// and data references, and a call through a pointer can read that pointer.
ida::xref::ReferenceType object_reference(ida::Address site, ida::Address target) {
    using Type = ida::xref::ReferenceType;
    if (site == ida::BadAddress || target == ida::BadAddress) return Type::Unknown;
    auto refs = ida::xref::refs_from(site);
    if (!refs) return Type::Unknown;
    auto result = Type::Unknown;
    for (const auto &ref : *refs) {
        if (ref.to != target) continue;
        if (ref.type == Type::Read || ref.type == Type::Write) return ref.type;
        if (ref.type == Type::Offset || ida::xref::is_call(ref.type) || ida::xref::is_jump(ref.type))
            result = ref.type;
    }
    return result;
}

bool implicit_address(Expr expr, ida::Address site, ida::Address target) {
    // Array decay may appear as a pointer-typed cot_obj without a cot_ref.
    if (!expr.pointed_type_byte_width()) return false;
    const auto ref = object_reference(site, target);
    if (ref != ida::xref::ReferenceType::Unknown)
        return ref == ida::xref::ReferenceType::Offset;
    // A conditional move can be the ctree EA even when each arm loaded
    // its address earlier. Require a defined string or array in this case.
    if (is_string_literal(target)) return true;
    auto type = ida::type::retrieve(target);
    return type && type->is_array();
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

// A ctree pointer addition can encode -1 as either 0xFFFFFFFF or a
// sign-extended value. An actual +0xFFFFFFFF can occur in the same function.
// Use only the decoded operation that produced the operand as evidence.
bool confirms_displacement(ida::Address ea, std::int64_t delta, std::uint64_t stride) {
    if (ea == ida::BadAddress) return false;
    insn_t insn;
    if (decode_insn(&insn, ea) <= 0) return false;
    const auto processor = PH.id;
    const auto op = insn.itype;
    if (processor == PLFM_386 && op == NN_dec && insn.ops[0].type == o_reg)
        return delta == -1;

    const auto encoded = static_cast<std::uint64_t>(delta);
    // A large addend can be materialized in a register. Query the values
    // before the ADD and only accept a unique, exact match from a source.
    const bool add = (processor == PLFM_PPC && op == PPC_add)
        || (processor == PLFM_RISCV && op == RISCV_add)
        || (processor == PLFM_ARM && op == ARM_add)
        || (processor == PLFM_MIPS && (op == MIPS_addu || op == MIPS_daddu));
    if (add && insn.ops[1].type == o_reg && insn.ops[2].type == o_reg) {
        for (int i : {1, 2}) {
            uint64 value = 0;
            if (find_reg_value(&value, ea, insn.ops[i].reg) == 1 && value == encoded)
                return true;
        }
        return false;
    }
    for (const auto &operand : insn.ops) {
        if (operand.type == o_void) break;
        if (operand.type == o_displ) {
            // op_t::addr stores the byte displacement. AArch64 pair loads
            // also describe the adjacent element using the same address.
            if (operand.addr == encoded) return true;
            if (processor == PLFM_ARM && (op == ARM_ldp || op == ARM_stp)
                && insn.ops[0].type == o_reg && insn.ops[1].type == o_reg
                && get_dtype_size(insn.ops[0].dtype) == stride
                && get_dtype_size(insn.ops[1].dtype) == stride
                && operand.addr + stride == encoded)
                return true;
        }
        if (operand.type != o_imm) continue;
        auto imm = static_cast<std::uint64_t>(operand.value);
        if (processor == PLFM_ARM && (op == ARM_add || op == ARM_sub)) {
            // ARM's o_imm shift count is op_t::specval (ishcnt).
            if (operand.specval == 12) imm <<= 12;
            else if (operand.specval != 0) continue;
            return (op == ARM_sub ? 0 - imm : imm) == encoded;
        }
        if (processor == PLFM_386 && op == NN_sub) return 0 - imm == encoded;
        if (processor == PLFM_PPC && op == PPC_addis) return (imm << 16) == encoded;
        if ((processor == PLFM_386 && op == NN_add)
            || (processor == PLFM_PPC && op == PPC_addi)
            || (processor == PLFM_RISCV && op == RISCV_addi)
            || (processor == PLFM_MIPS && (op == MIPS_addiu || op == MIPS_daddiu)))
            return imm == encoded;
    }
    return false;
}

// Decode displacements independently of host int width. Keep an expression
// instead of wrapping a byte offset that does not fit the signed PTN slice.
std::optional<std::int64_t> displacement(Expr expr, Expr number, std::int64_t stride) {
    if (number.type() != Op::ExprNumber || stride <= 0) return {};
    auto raw = number.number_value();
    if (!raw) return {};
    auto n = std::bit_cast<std::int64_t>(*raw);
    if (expr.type() != Op::ExprSub && *raw > INT32_MAX && *raw <= UINT32_MAX) {
        const auto signed_index = n - (INT64_C(1) << 32);
        if (signed_index < INT64_MIN / stride) return {};
        const auto candidate = signed_index * stride;
        // A later move or spill can own the expression EA. The literal
        // retains the address of the original arithmetic instruction.
        const auto site = number.address() == ida::BadAddress ? expr.address() : number.address();
        if (confirms_displacement(site, candidate, stride)) return candidate;
        // Avoid asserting a multi-gigabyte offset for an ambiguous narrow
        // operand. Preserve the ctree operation and its exact literal.
        if (number.type_byte_width().value_or(0) == 4) return {};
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

    Origin read(Expr expr, bool address = false, int depth = 0,
                ida::Address parent_site = ida::BadAddress) {
        if (depth >= 48 || remaining_ == 0) return {};
        --remaining_;
        const auto op = expr.type();
        // cot_obj often has no EA of its own. Only use the enclosing
        // instruction as evidence if it references this exact object.
        const auto site = expr.address() == ida::BadAddress ? parent_site : expr.address();
        auto child = [&](const ida::Result<Expr> &operand, bool as_address = false) {
            return operand ? read(*operand, as_address, depth + 1, site) : Origin{};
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
                if (fn && fn->start() == *ea) return {BaseKind::Function, name, "high"};
                Origin global{BaseKind::Global, name, "high"};
                if (implicit_address(expr, site, *ea)) global.steps.push_back({OriginStep::AddressOf});
                return global;
            }
            case Op::ExprNumber: {
                auto n = expr.number_value();
                if (!n) return {BaseKind::Constant, "?", "low"};
                const auto bits = literal_bits(*n, expr.type_byte_width().value_or(0));
                return {BaseKind::Constant, std::format("0x{:X}", bits), "high"};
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
                if (op == Op::ExprRef && src.kind == BaseKind::Global && src.steps.size() == 1
                    && src.steps.front().kind == OriginStep::AddressOf)
                    return src;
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
                else if (offset && std::in_range<std::int64_t>(*offset))
                    src.steps.push_back({OriginStep::Offset, static_cast<std::int64_t>(*offset)});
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
                auto stride = op == Op::ExprIndex ? expr.type_byte_width().value_or(0) : width.value_or(1);
                if ((op == Op::ExprIndex || width || address) && std::in_range<std::int64_t>(stride)) {
                    if (auto delta = displacement(expr, *y, static_cast<std::int64_t>(stride))) {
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

// A one-argument lvalue helper such as LODWORD selects part of its input.
const Origin &assignment_base(const Origin &dst) {
    return dst.kind == BaseKind::Derived && dst.inputs.size() == 1 ? dst.inputs.front() : dst;
}

} // namespace

// Visitor class for ctree traversal
class ProvCollector : public decomp::CtreeVisitor {
public:
    ProvCollector(const decomp::DecompiledFunction &function, const Variables &variables,
                  FunctionSummary &summary)
        : function_(function), variables_(variables), summary_(summary) {
        if (auto chunks = ida::function::chunks(summary.func_ea))
            chunks_ = std::move(*chunks);
    }

    decomp::VisitAction visit_statement(decomp::StatementView stmt) override {
        frames_.push_back({stmt.type(), {}, stmt.address()});
        return decomp::VisitAction::Continue;
    }

    decomp::VisitAction leave_statement(decomp::StatementView) override {
        frames_.pop_back();
        return decomp::VisitAction::Continue;
    }

    decomp::VisitAction visit_expression(Expr expr) override {
        const auto op = expr.type();
        auto access = frames_.empty() ? Access{} : child_access(frames_.back(), expr);
        auto site = expr.address();
        if (site == ida::BadAddress && !frames_.empty()) site = frames_.back().site;
        Frame frame{op, access, site};
        if (op == Op::ExprCall) {
            auto callee = expr.call_callee();
            frame.helper = callee && callee->type() == Op::ExprHelper;
            process_call(expr);
        } else if (is_assignment(op) || is_increment(op)) {
            process_assignment(expr);
        } else if (op == Op::ExprObject) {
            process_global(expr, access, site);
        } else if (op == Op::ExprVariable && access.kind != Access::Read && !access.through_pointer) {
            auto var = ExpressionOrigins(variables_).read(expr);
            if (var.kind == BaseKind::Param)
                summary_.modified_params.insert(var.name);
        }
        frames_.push_back(frame);
        return decomp::VisitAction::Continue;
    }

    decomp::VisitAction leave_expression(Expr) override {
        frames_.pop_back();
        return decomp::VisitAction::Continue;
    }

private:
    struct Access {
        enum Kind { Read, Write, Update, Address, Callee } kind = Read;
        bool through_pointer = false;
        ida::Address site = ida::BadAddress;
    };
    struct Frame {
        Op op;
        Access access;
        ida::Address site;
        int children = 0;
        bool helper = false;
    };

    static bool is_assignment(Op op) {
        return op >= Op::ExprAssign && op <= Op::ExprAssignModUnsigned;
    }
    static bool is_increment(Op op) {
        return op >= Op::ExprPostInc && op <= Op::ExprPreDec;
    }

    // Only storage on the left receives a write. In *p = v the pointer
    // itself is read. In *(T *)&g = v, the address-of cancels that indirection.
    static Access child_access(Frame &parent, Expr child) {
        const int operand = parent.children++;
        auto access = parent.access;
        if (is_assignment(parent.op) && operand == 0)
            return {parent.op == Op::ExprAssign ? Access::Write : Access::Update, false, parent.site};
        if (is_increment(parent.op))
            return {Access::Update, false, parent.site};
        switch (parent.op) {
            case Op::ExprCast:
            case Op::ExprMemberRef:
                return access;
            case Op::ExprIndex:
                if (operand != 0) return {};
                if (!child.pointed_type_byte_width()) return access;
                [[fallthrough]];
            case Op::ExprMemberPtr:
            case Op::ExprDeref:
                if (access.through_pointer) return {};
                access.through_pointer = true;
                return access;
            case Op::ExprRef:
                if (!access.through_pointer) return {Access::Address};
                access.through_pointer = false;
                return access;
            case Op::ExprCall:
                if (operand == 0 && child.type() == Op::ExprObject)
                    return {Access::Callee, false, parent.site};
                // The first argument of an lvalue helper such as HIDWORD(g)
                // is the storage being modified. Operand 0 is the helper itself.
                if (parent.helper && operand == 1) return access;
                return {};
            default:
                return {};
        }
    }

    // Hex-Rays can give a duplicated expression a fictitious EA or place
    // a synthetic call inside another instruction. Preserve the ctree edge
    // without attaching it to an unrelated instruction.
    ida::Address instruction_site(ida::Address ea) const {
        if (ea == ida::BadAddress) return ea;
        if (!ida::address::is_code(ea)) {
            ea = function_.map_fictitious_address(ea).value_or(ida::BadAddress);
            if (ea == ida::BadAddress || !ida::address::is_code(ea)) return ida::BadAddress;
        }
        for (const auto &chunk : chunks_)
            if (chunk.start <= ea && ea < chunk.end) return ea;
        return ida::BadAddress;
    }

    ida::Address call_site(ida::Address ea, ida::Address target) const {
        const auto site = instruction_site(ea);
        const auto ref = object_reference(site, target);
        const bool indirect = ref == ida::xref::ReferenceType::Read
            && (ida::instruction::is_call(site) || ida::instruction::is_jump(site));
        if (!ida::xref::is_call(ref) && !ida::xref::is_jump(ref) && !indirect)
            return ida::BadAddress;

        // A duplicated call can carry the EA of a local branch to shared
        // setup code. Analysis may even add an xref to the eventual callee.
        // A direct branch operand must agree with the proposed destination.
        auto insn = ida::instruction::decode(site);
        if (!insn) return ida::BadAddress;
        using Type = ida::instruction::OperandType;
        for (const auto &operand : insn->operands()) {
            if ((operand.type() == Type::NearAddress || operand.type() == Type::FarAddress)
                && operand.target_address() != target)
                return ida::BadAddress;
        }
        return site;
    }

    void process_call(decomp::ExpressionView call_expr) {
        auto target = call_target(call_expr);
        if (target.ea == ida::BadAddress) return;

        ida::Result<std::size_t> arg_count = call_expr.call_argument_count();
        if (!arg_count || *arg_count == 0) return;
        const auto site = call_site(call_expr.address(), target.ea);

        for (size_t i = 0; i < *arg_count; i++) {
            ida::Result<decomp::ExpressionView> arg = call_expr.call_argument(i);
            if (!arg) continue;
            ArgUse au;
            au.call_ea = site;
            au.callee_ea = target.ea;
            au.callee_name = target.name;
            au.arg_idx = static_cast<int>(i);
            au.origin = ExpressionOrigins(variables_).read(*arg, false, 0, call_expr.address());
            summary_.arg_uses.push_back(std::move(au));
        }
    }

    void process_assignment(Expr expr) {
        auto lhs = expr.left();
        if (!lhs || (lhs->type() != Op::ExprVariable && lhs->type() != Op::ExprCall)) return;
        auto dst = ExpressionOrigins(variables_).read(*lhs);
        const auto &base = assignment_base(dst);
        if ((base.kind != BaseKind::Local && base.kind != BaseKind::Param)
            || !base.steps.empty()) return;
        auto src = ExpressionOrigins(variables_).read(expr);
        // A post-increment expression yields the old value, but its assignment
        // changes the local to the new value.
        if (expr.type() == Op::ExprPostInc) src.name = "preinc";
        if (expr.type() == Op::ExprPostDec) src.name = "predec";
        summary_.aliases.push_back({std::move(dst), std::move(src)});
    }

    // A direct call to an external symbol is not a data read. For a call
    // through a stored pointer the load can precede the branch. An ambiguous
    // load still establishes a read, but cannot supply an instruction hint.
    std::optional<ida::Address> callee_pointer_read(ida::Address ea, ida::Address call,
                                                   ida::Address object) const {
        using Type = ida::xref::ReferenceType;
        const auto ref = object_reference(call, ea);
        if (ida::xref::is_call(ref) || ida::xref::is_jump(ref)) return {};
        if (ref == Type::Read) return instruction_site(call);
        if (object_reference(object, ea) == Type::Read) return instruction_site(object);

        std::optional<ida::Address> load;
        if (auto reads = ida::xref::refs_to(ea, Type::Read)) {
            for (const auto &read : *reads) {
                const auto site = instruction_site(read.from);
                if (site == ida::BadAddress) continue;
                if (load && *load != site) return ida::BadAddress;
                load = site;
            }
        }
        return load;
    }

    void process_global(Expr expr, Access access, ida::Address enclosing_site) {
        auto ea = expr.object_address();
        if (!ea || *ea == ida::BadAddress || ida::function::at(*ea)) return;
        if (access.kind == Access::Callee) {
            auto load = callee_pointer_read(*ea, access.site, expr.address());
            if (load)
                summary_.global_accesses.push_back({*ea, ida::name::get(*ea).value_or(""), false, *load});
            return;
        }
        if (implicit_address(expr, enclosing_site, *ea)) {
            if (!access.through_pointer) return;
            // A dereference uses the addressed object, just like *(&g).
            access.through_pointer = false;
        }
        if (access.through_pointer) access = {};
        if (access.kind == Access::Address) return;

        auto name = ida::name::get(*ea).value_or("");
        if (access.kind != Access::Write) {
            const auto site = expr.address() == ida::BadAddress ? access.site : expr.address();
            summary_.global_accesses.push_back({*ea, name, false, instruction_site(site)});
        }
        if (access.kind != Access::Read) {
            const auto site = access.site == ida::BadAddress ? expr.address() : access.site;
            summary_.global_accesses.push_back({*ea, name, true, instruction_site(site)});
        }
    }

    const decomp::DecompiledFunction &function_;
    std::vector<ida::function::Chunk> chunks_;
    std::vector<Frame> frames_;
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

    // Local variables are ordered by storage, which can interchange float
    // and integer arguments. Only the formal argument list defines call slots.
    if (auto indices = decompiled->argument_indices()) {
        for (int idx : *indices) {
            const bool valid = idx >= 0 && static_cast<size_t>(idx) < variables->size();
            summary.params.push_back(valid ? variable_name((*variables)[idx]) : "");
        }
    }
    for (const auto &lv : *variables)
        if (!lv.is_argument) summary.locals.push_back(variable_name(lv));

    // Visit the ctree
    ProvCollector collector(*decompiled, *variables, summary);
    decomp::VisitOptions options;
    options.post_order = true;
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
        const auto &base = assignment_base(alias.lhs);
        if (base.kind != BaseKind::Local && base.kind != BaseKind::Param) continue;
        auto [it, unique] = alias_map.emplace(base.name, &alias);
        // A partial write invalidates any whole-variable alias.
        if (!unique || alias.lhs.kind == BaseKind::Derived || !base.steps.empty()) it->second = nullptr;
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
