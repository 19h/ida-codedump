"""Run cdump on copies of raw binaries and compare PTN across all text outputs."""
import argparse
from collections import Counter
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def verify_assignments(code):
    # Compare against a separately rendered source of truth. Limit this to
    # unambiguous single-statement lines with Hex-Rays' default variable names.
    # Preserve multiplicity: the same local may be assigned many times.
    variable = r"(?:[av]\d+|result)"
    helper = r"S?(?:LO|HI)?(?:BYTE|WORD|DWORD|QWORD)\d*"
    partial = re.compile(rf"^[ \t]*({helper})\(({variable})\) = ", re.M)
    destination = re.compile(rf"^// @PTN A:D\(({helper}),[LP]\(({variable})\)\):=", re.M)
    statement = re.compile(
        rf"(?:^[ \t]*({variable}) = |{partial.pattern})"
        rf"(?:({variable})|(0x[0-9a-fA-F]+|0|[1-9][0-9]*)(?:[uU]?[lL]{{1,2}}|[uU])?);"
        r"[ \t]*(?://.*)?$", re.M)
    alias = re.compile(
        rf"(?:^// @PTN A:[LP]\(({variable})\):=|{destination.pattern})"
        rf"(?:[LP]\(({variable})\)|C\((0x[0-9A-F]+)\)) \{{conf=", re.M)

    def pairs(pattern, text):
        return Counter((dst or part, op, src or int(number, 0))
                       for dst, op, part, src, number in pattern.findall(text))

    for block in code.split("// @PTN D:")[1:]:
        annotations, _, body = block.partition("// --- Function: ")
        body = body.partition("// --- End Function:")[0]
        missing = pairs(statement, body) - pairs(alias, annotations)
        if missing:
            raise AssertionError(f"{block.splitlines()[0]} missing assignments: {missing.most_common(5)}")
        missing = Counter(partial.findall(body)) - Counter(destination.findall(annotations))
        if missing:
            raise AssertionError(f"{block.splitlines()[0]} missing partial writes: {missing.most_common(5)}")


def verify_sites(asm):
    # The hint repeats the edge under the instruction in place of its cs= field.
    # Shared tail chunks can appear under more than one caller, so key by scope.
    expected, actual = Counter(), Counter()
    entries = {name: int(ea, 16) for ea, name in re.findall(
        r"^; // @PTN D:F\d+=(0x[0-9A-F]+),(.*)$", asm, re.M)}
    scope = address = direct = None
    for line in asm.splitlines():
        if line.startswith("; // @PTN D:"):
            scope = line.partition("D:")[2].partition("=")[0]
            address = direct = None
        elif line.startswith("; // @PTN E:"):
            record = line.partition("@PTN ")[2]
            site = re.search(r",cs=(0x[0-9A-F]+)\}", record)
            if site:
                hint = record[:site.start()] + record[site.end() - 1:]
                expected[scope, int(site[1], 16), hint] += 1
        elif line.lstrip().startswith("; @PTN E:"):
            actual[scope, address, line.partition("@PTN ")[2]] += 1
            # A local jump to shared call setup can have an additional xref
            # to the eventual callee. Check the printed branch operand too.
            if direct:
                target = re.search(r" -> A\((.*?),\d+\)", line)
                if target and target[1] in entries:
                    require(int(direct[1], 16) == entries[target[1]],
                            f"{scope} at {address:#x} has {direct[0].strip()} but PTN names {target[1]}")
        elif match := re.match(r"^(?:0x)?([0-9a-fA-F]+):", line):
            address = int(match[1], 16)
            direct = re.fullmatch(r"\s*(?:call|jmp|bl|b|blx)(?:\.w)?\s+(?:short\s+)?"
                                  r"(?:loc|sub)_([0-9a-f]+)\s*", line[match.end():].split(";")[0], re.I)
    require(not expected - actual, f"missing instruction hints: {(expected - actual).most_common(3)}")
    require(not actual - expected, f"unexpected instruction hints: {(actual - expected).most_common(3)}")


def simple_parameters(code):
    # Only use declarations whose parameter names can be read unambiguously.
    # In particular, a function returning a callback has nested parentheses.
    parameters = {}
    for block in code.split("// @PTN D:")[1:]:
        name = block.splitlines()[0].partition(",")[2]
        signature = re.search(r"^// offset: [^\n]+\n([^{]*?)\n\{", block, re.M)
        if not signature or signature[1].count("(") != 1:
            continue
        args = re.search(r"\(([^()]*)\)\s*$", signature[1])
        if not args:
            continue
        fields = [re.sub(r"@<[^>]*>", "", arg.strip()) for arg in args[1].split(",")]
        if fields[-1] == "...":
            fields.pop()
        names = [re.search(r"[\s*]([a-zA-Z_]\w*)$", arg) for arg in fields]
        if names and all(names):
            parameters[name] = [match[1] for match in names]
    return parameters


def verify(code, standalone, asm):
    verify_sites(asm)
    verify_assignments(code)
    records = re.findall(r"^// @PTN (\w:.*)$", code, re.M)
    require(records, "no PTN records")
    lines = standalone.splitlines()
    require(lines[0] == "#PTN v1", "missing PTN version")
    scopes = [record[2:] for record in records if record.startswith("D:")]
    require(scopes, "no functions")
    if len(scopes) > 1:
        require(lines.pop(1) == "D:" + ";".join(scopes), "dictionary differs from inline scopes")
    require(records == lines[1:], "standalone records differ from code")
    headers = re.findall(r"^; // @PTN (\w:.*)$", asm, re.M)
    require(records == headers, "assembly records differ from code")

    functions = {}
    parameters = simple_parameters(code)
    calls, incoming = Counter(), Counter()
    expected_slots, actual_slots = Counter(), Counter()
    for record in records:
        require("A(F?," not in record and "cs=0xFFFFFFFFFFFFFFFF" not in record, record)
        if record.startswith("D:"):
            fid, name = re.fullmatch(r"D:(F\d+)=0x[0-9A-F]+,(.*)", record).groups()
            require(fid not in functions, "duplicate scope " + fid)
            functions[fid] = name
        elif record.startswith("I:"):
            src, caller, meta, param = re.fullmatch(
                r"I:(.*) \{caller=(F\d+),(.*)\} -> P\((.*)\)", record).groups()
            incoming[caller, name, src, meta] += 1
            if name in parameters:
                actual_slots[caller, name, src, meta, param] += 1
        elif record.startswith("E:"):
            src, meta, dest, slot = re.fullmatch(
                r"E:(.*) \{(.*)\} -> A\((.*),(\d+)\)", record).groups()
            calls[fid, dest, src, meta] += 1
            if dest in parameters and int(slot) < len(parameters[dest]):
                expected_slots[fid, dest, src, meta, parameters[dest][int(slot)]] += 1
    require(not incoming - calls, f"unmatched incoming edges: {(incoming - calls).most_common(3)}")
    if expected_slots != actual_slots:
        raise AssertionError(f"wrong formal parameters: missing {(expected_slots - actual_slots).most_common(3)}, "
                             f"unexpected {(actual_slots - expected_slots).most_common(3)}")
    return len(functions), len(records), sum(incoming.values())


def verify_flows(code, binary=None):
    # Find the sink by its distinctive argument, including in stripped PE files.
    edges = re.findall(r"^// @PTN E:(.*) \{.*\} -> A\((.*),(\d+)\)$", code, re.M)
    word, high, low, zero = "C(0xFEDCBA9876543210)", "C(0xFEDCBA98)", "C(0x76543210)", "C(0x0)"
    split = any(src == high for src, _, _ in edges)
    marker = high if split else word
    sinks = {dest for src, dest, _ in edges if src == marker}
    require(len(sinks) == 1, "missing or ambiguous observe()")
    args = [src for src, dest, _ in edges if dest in sinks]
    if split:
        # Some 32-bit decompilations expose two arguments. Check their order
        # independently using EI_DATA from the input ELF header.
        require(binary is not None, "split arguments require an input ELF")
        with binary.open("rb") as stream:
            header = stream.read(6)
        require(header in (b"\x7fELF\x01\x01", b"\x7fELF\x01\x02"), "expected ELF32")
        halves = (low, high) if header[5] == 1 else (high, low)
        slots = [slot for _, dest, slot in edges if dest in sinks]
        require(slots == ["0", "1"] * (len(args) // 2), "unpaired argument slots")
        literals = [(a, b) for a, b in zip(args[::2], args[1::2]) if a.startswith("C(") and b.startswith("C(")]
        require(literals == [halves, (zero, zero)], f"wrong literal halves: {literals}")
    else:
        literals = [src for src in args if src.startswith("C(")]
        require(literals == [word, zero], f"wrong literals: {literals}")
    # Optimized builds can assign a load to a temporary before the call.
    probe = next(block for block in code.split("// @PTN D:") if "E:" + marker in block)
    for offset in ("-0x18", "0x10"):
        marker = f"@[{offset}:?]"
        direct = any(marker in arg and arg.endswith("*") for arg in args)
        aliases = re.findall(r"^// @PTN A:(L\(.*?\)):=(.*) \{", probe, re.M)
        temporary = any(dst in args and marker in src and src.endswith("*") for dst, src in aliases)
        require(direct or temporary, "missing load at " + offset)
    additions = re.findall(r"^// @PTN A:D\(LODWORD,(L\(\w+\))\):=D\(add,.*C\(0x25\)", probe, re.M)
    require(any((arg.startswith("D(add,") and "C(0x25)" in arg) or arg in additions for arg in args),
            "missing scalar add")
    require(not re.search(r":=R\(F\d+\)", code), "indirect return attributed to caller")

    # The fixture has one function that only stores to two globals, reading a
    # pointer to store through it, and one that updates three distinct globals.
    # This works even when the PE linker strips every function name.
    accesses = []
    for block in code.split("// @PTN D:")[1:]:
        writes = set(re.findall(r"^// @PTN G:F\(.*?\) -> G\((.*?)\)$", block, re.M))
        reads = set(re.findall(r"^// @PTN G:G\((.*?)\) -> F\(", block, re.M))
        accesses.append((writes, reads))
    stores = [w for w, r in accesses if len(w) == 2 and len(r) == 1 and w.isdisjoint(r)]
    # MIPS32 can name both word halves of two updated 64-bit objects.
    updates = [w for w, r in accesses if (len(w) == 3 or (split and len(w) == 5)) and w <= r]
    require(len(stores) == 1, "wrong direction for write_only globals")
    require(len(updates) == 1, "missing read or write for an updated global")
    require(len(stores[0] & updates[0]) == 1, "sample must be the one shared destination")


def verify_offsets(code):
    # PPC64 ELF can give the local entry point a numeric suffix.
    def arguments(function, callee):
        blocks = [b for b in code.split("// @PTN D:")[1:]
                  if re.search(rf",_?{function}(?:_\d+)?$", b.splitlines()[0])]
        require(blocks, f"missing {function}")
        values = []
        for block in blocks:
            aliases = dict(re.findall(r"^// @PTN A:(L\(\w+\)):=(.*) \{", block, re.M))
            for arg in re.findall(rf"^// @PTN E:(.*) \{{.*\}} -> A\(_?{callee}(?:_\d+)?,0\)$", block, re.M):
                values.append(aliases.get(arg, arg))
        return values

    for name, expected in (("backwards", ["-0x1", "-0xC", "-0x10000"]),
                           ("forwards", ["0xFFFFFFFF", "0x100000000"]),
                           ("pair", ["-0x10", "-0x8"])):
        args = arguments(name, "consume" if name == "pair" else "save")
        offsets = [offset for arg in args for offset in re.findall(r"@\[(-?0x[0-9A-F]+):", arg)]
        require(len(args) == len(expected) and offsets == expected, f"{name}: wrong offsets {args}")
        if name == "pair":
            require(all(arg.endswith("*") for arg in args), f"missing pair loads: {args}")
    args = arguments("scalar", "consume")
    require(len(args) == 2 and args[0] == "C(0xFFFFFFFD)" and args[1].startswith("D(add,")
            and "C(0xFFFFFFFF)" in args[1], f"wrong scalar origins: {args}")


def verify_objects(code):
    # Relocatable Mach-O and ELF may use a leading underscore for C names.
    def function(name):
        block = re.search(rf"^// @PTN D:F\d+=0x[0-9A-F]+,_?{name}\n(.*?)^// --- Function:",
                          code, re.M | re.S)
        require(block, f"missing {name}")
        return block[1]

    selection = function("select_message")
    require("G:G(" not in selection, "conditional string addresses declared as reads")
    require(not re.search(r"G\(_?(?:message|alternative)\)(?!&)", selection),
            "conditional string origin is missing its address operator")
    # Some object loaders leave these relocations as numeric addresses.
    choices = set(re.findall(r"G\(_?(?:message|alternative)\)&|C\(0x[0-9A-F]+\)", selection))
    require(len(choices) == 2, f"expected two distinct string addresses, found {choices}")
    # Hex-Rays can duplicate the same call on two paths. The original C
    # fixture has one physical call or tail jump after selecting the string.
    sites = set(re.findall(r"cs=(0x[0-9A-F]+)\} -> A\(_?consume,0\)", selection))
    require(len(sites) == 1, f"unexpected instruction sites for consume: {sites}")
    message = function("pass_message")
    require("G:G(" not in message, "passing a literal address is not a data read")
    require(re.search(r"E:(G\(_?message\)&|C\(0x[0-9A-F]+\)) .* -> A\(_?consume,0\)", message),
            "missing address of message")
    require("G:G(" not in function("call_direct"), "direct symbol called as a global")
    for func, obj in (("call_indirect", "handler"), ("read_scalar", "flags"),
                      ("read_buffer", "scratch"), ("write_cursor", "cursor")):
        require(re.search(rf"G:G\(_?{obj}\) -> F\(_?{func}\)", function(func)),
                f"missing {obj} read in {func}")


def verify_pruned(exe, binary, code):
    # Choose a non-recursive destination with a real caller, even without symbols.
    block = next((b for b in code.split("// @PTN D:")[1:] if re.search(r"I:C\(0xFEDCBA98(?:76543210)?\)", b)), None)
    require(block, "no incoming fixture literal")
    address = block.split("=", 1)[1].split(",", 1)[0]
    limited = dump(exe, binary, "code", "-f", address, "--caller-depth", "1",
                   "--callee-depth", "0", "--max-chars", "1")
    require("// Omitted by size limit:" in limited, "no caller was pruned")
    require("// Included Functions (1):" in limited, "size limit left an inaccurate header")
    scopes = re.findall(r"^// @PTN D:F\d+=(0x[0-9A-F]+),", limited, re.M)
    require(scopes == [address], f"expected only {address}, got {scopes}")
    require("caller=" not in limited, "dangling inbound record from a removed caller")


def dump(exe, binary, fmt, *options):
    with tempfile.TemporaryDirectory() as tmp:
        # idalib can create or remove database sidecars next to its input.
        copy = Path(tmp) / binary.name
        shutil.copyfile(binary, copy)
        dest = Path(tmp) / "dump.txt"
        subprocess.run([exe, "--ptn", "--format", fmt, *options, "-o", dest, copy], check=True)
        return dest.read_text(encoding="utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cdump", type=Path, default=Path("build/cdump"))
    fixture = parser.add_mutually_exclusive_group()
    fixture.add_argument("--offsets", action="store_true", help="also check the 64-bit offsets.c fixture")
    fixture.add_argument("--objects", action="store_true", help="also check the objects.c fixture")
    fixture.add_argument("--flows", action="store_true", help="also check the flows.c fixture")
    parser.add_argument("binaries", type=Path, nargs="+")
    args = parser.parse_args()
    failures = 0
    for binary in args.binaries:
        try:
            print(f"Checking {binary}", file=sys.stderr)
            code, standalone, asm = (dump(args.cdump, binary, fmt) for fmt in ("code", "ptn", "asm"))
            functions, records, inbound = verify(code, standalone, asm)
            if args.offsets:
                verify_offsets(code)
            if args.objects:
                verify_objects(code)
            if args.flows:
                verify_flows(code, binary)
                verify_pruned(args.cdump, binary, code)
            print(f"{binary}\t{functions}\t{records}\t{inbound}", flush=True)
        except (AssertionError, OSError, subprocess.CalledProcessError) as error:
            print(f"FAIL {binary}: {error}", file=sys.stderr)
            failures += 1
    return int(failures != 0)


if __name__ == "__main__":
    sys.exit(main())
