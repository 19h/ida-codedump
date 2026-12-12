<h1 align="center">codedump</h1>

<img width="1536" height="576" alt="codedump" src="assets/hero.png" />

**codedump** exports decompiled functions, their types and cross-references, annotated assembly, call graphs and argument provenance from IDA Pro. Use the **Code Dumper** plugin from IDA's context menus or run **`cdump`** on a binary or database with idalib. The plugin also exports Local Types and transfers saved analysis between builds.

[Download the latest release](https://github.com/19h/ida-codedump/releases/latest) | [Install](#installing) | [Use the plugin](#using-the-plugin) | [Run the CLI](#headless-cli-cdump) | [Read PTN](#the-ptn-notation) | [Build](#building-from-source)

## What's new in v1.5.0

- Repeated assignments keep their individual integer values. `C(0x0)` means zero. A write to the low word of a variable names that part of the destination.
- PTN preserves the inputs to arithmetic, indexing and conditional expressions. It distinguishes global reads, writes, addresses and function references.
- Call arguments follow the decompiler's parameter order, including mixed integer and floating-point parameters. Assembly hints use verified instruction sites. When a size limit removes a caller, its inbound records disappear with it.

The standalone header remains `#PTN v1`. Readers that parse origins should handle nested `D(...)` expressions, `F(...)`, `U()` and optional call sites. See [the record reference](#the-ptn-notation).

## Installing

Choose the build for **the OS and CPU running IDA**. The file being analyzed can target a different CPU. The release targets IDA Pro 9.4 and 9.5 with a licensed Hex-Rays decompiler for the input CPU. The CLI initializes Hex-Rays even for DOT output.

| Host | IDA plugin | Headless CLI |
|---|---|---|
| macOS, Apple silicon | `codedump_macos-arm64.dylib` | `cdump_macos-arm64` |
| macOS, Intel | `codedump_macos-x86_64.dylib` | `cdump_macos-x86_64` |
| Linux x86-64 | `codedump_linux-x86_64.so` | `cdump_linux-x86_64` |
| Windows x64 | `codedump_windows-x86_64.dll` | `cdump_windows-x86_64.exe` |

The macOS binaries target macOS 26.0.

Download either or both files from [Releases](https://github.com/19h/ida-codedump/releases). Starting with v1.5.0, `SHA256SUMS` lists the eight binary digests. Verify a file under its original name before installing it. For example, to check the Apple silicon CLI, run this in the directory containing the executable and checksum file.

```sh
grep -F '  cdump_macos-arm64' SHA256SUMS | shasum -a 256 -c -
```

### IDA plugin

1. Rename the plugin to `codedump.dylib`, `codedump.so` or `codedump.dll`, keeping its extension.
2. Put one copy in your IDA user plugins directory. The defaults are `~/.idapro/plugins/` on macOS and Linux and `%APPDATA%\Hex-Rays\IDA Pro\plugins\` on Windows. If you set `IDAUSR`, use the `plugins` subdirectory of your user directory.
3. Restart IDA, open a database and press **F5** on a function. Look for `[codedump] Plugin initialized` in Output and **Dump code/** in the pseudocode context menu. The plugin has no default hotkey.

### CLI setup

Rename the executable to `cdump` (`cdump.exe` on Windows). Make it executable on Unix and put it on your `PATH`. Point `IDADIR` at the directory containing the real IDA and idalib libraries. The system loader must also be able to find those libraries before the program can start.

For example, in a macOS shell with the arm64 download and IDA 9.4 SP1, adjust the application path to match your installation.

```sh
mkdir -p "$HOME/.local/bin"
install -m 755 ./cdump_macos-arm64 "$HOME/.local/bin/cdump"
export PATH="$HOME/.local/bin:$PATH"
export IDADIR="/Applications/IDA Professional 9.4-sp1.app/Contents/MacOS"
export DYLD_LIBRARY_PATH="$IDADIR"
cdump --help
```

On Linux, use the directory containing `libida.so` and `libidalib.so`.

```sh
mkdir -p "$HOME/.local/bin"
install -m 755 ./cdump_linux-x86_64 "$HOME/.local/bin/cdump"
export PATH="$HOME/.local/bin:$PATH"
export IDADIR="/path/to/ida"
export LD_LIBRARY_PATH="$IDADIR"
cdump --help
```

In Windows PowerShell, from the download directory, substitute your IDA installation path.

```powershell
Rename-Item .\cdump_windows-x86_64.exe cdump.exe
$env:IDADIR = 'C:\Path\To\IDA'
$env:Path = "$env:IDADIR;$PWD;$env:Path"
cdump.exe --help
```

## Using the plugin

### Dump a function and its callers

1. Open a function in pseudocode, right-click and choose **Dump code/** then **Dump code (.c)...**.
2. Set **Caller Depth** and **Callee Depth**. Both default to 2. Set both to 0 for only the current function.
3. Choose the reference types to follow. Leave **Omit PTN annotations** unchecked for inline provenance. Enable **Include referenced data** to see string and table contents.
4. Choose **Output File** or **Copy to clipboard**. The proposed filename is `<function>_dump.c`. Entering a directory keeps the proposed filename. If the clipboard backend is unavailable, the plugin offers a text dialog for manual copying.

The **Dump code/** menu also offers the following actions.

| Action | Result |
|---|---|
| **Dump assembly (.asm)...** | Disassembly with function headers and optional PTN hints beneath call instructions |
| **Dump PTN (.ptn)...** | Standalone provenance records with a function dictionary |
| **Dump call graph (.dot)...** | Graphviz source with optional subsystem clusters |
| **Export metadata (functions+types)...** | A `.cdumpmeta` file for the selected function and its callees |
| **Apply metadata...** | Imports metadata into the open database |

Code, assembly and PTN share a dialog. **Max Characters** only affects code. Size comments, field trimming, register summaries, referenced data, function order and the switch for inline PTN apply to code and assembly. The standalone PTN action always emits records. See [output options](#output-options) for defaults and limits.

### Export a type or a whole type tree

Right-click a named entry in **Local Types** and open **Dump type/**.

| Actions | Result |
|---|---|
| **Dump type...** or **Copy type** | One declaration in a `.h` file or on the clipboard |
| **Dump type recursively...** or **Copy type recursively...** | Declarations with dependencies, default depth 5 |
| **Dump type graph (.dot)...** or **Copy type graph (.dot)...** | Graphviz dependencies, default depth 4 |

Recursion depth 0 selects only the named type, a positive depth follows that many levels, and -1 follows all dependencies. The **Simple** graph layout uses one node per type. **Table** connects edges to the fields that reference other types. Enums and typedefs can be included separately.

### Carry your analysis to a new build

1. In the original database, open the root function in pseudocode and choose **Export metadata (functions+types)...**. Depth 0 exports the root alone. The default depth of 5 follows up to five levels of direct callees. The file can include referenced types, function names, prototypes, comments and local variable names and types.
2. In the new database, open the corresponding root and choose **Apply metadata...**. Select the `.cdumpmeta` file and review the overwrite and mismatch settings. Both are enabled by default.
3. Review the counts of matches, mismatches and applied changes in IDA's Output window.

The importer follows saved call-site offsets from the chosen root. It checks each function's byte size, instruction count, basic-block count and a hash of opcodes and operand kinds that ignores concrete addresses. Different functions can share a fingerprint. **Continue past fingerprint mismatches** skips the affected subtree. **Overwrite existing names** enables forced renaming.

**Apply changes the current database in place.** Types can be imported before individual functions are checked. Stopping partway through can leave earlier changes in place. Use a copy of the database when you need to compare or undo the import.

## Headless CLI (`cdump`)

```sh
cdump -f main --caller-depth 1 --callee-depth 2 --ptn --referenced-data -o main.c app.i64
cdump -f main --callee-depth 2 --format asm --ptn --regs -o main.asm app.i64
cdump --format ptn -o app.ptn app.i64
cdump -f main --callee-depth 2 --format dot --rankdir LR -o graph.dot app.i64
dot -Tsvg graph.dot -o graph.svg
```

Use the function's IDA name. For Mach-O, the entry point may be `_main`. A raw executable or object file also works as input. Rendering the graph requires [Graphviz](https://graphviz.org/).

| `--format` | Default file for `app.i64` | Contents |
|---|---|---|
| `code` (default) | `app.c` | Hex-Rays pseudocode, collected types and function headers |
| `asm` | `app.asm` | Disassembly, collected types and function headers |
| `ptn` | `app.ptn` | `#PTN v1` dictionary and scoped records |
| `dot` | `app.dot` | Graphviz graph of the selected functions and discovered edges |

The default path replaces the input's final extension and writes beside the path passed to `cdump`. Use `-o FILE` or `--out FILE` to avoid overwriting an existing file. With `-o -`, output goes to stdout and progress goes to stderr. Use `-q` for quiet operation, `-v` for more detail and `--help` for all aliases.

### Choosing how far to walk

`-f` or `--functions` accepts names and hexadecimal addresses. Repeat `-f` or combine values as `-f main,0x401210` or `-f 'main|parse'`. An address inside a function selects its start. A string of hex digits is tried as an address first. If none of the requested functions resolve, `cdump` exits with status 2. A partially resolved list proceeds with the matches.

| Selection | Result |
|---|---|
| No `-f` | Select all functions without walking edges. Depth options are ignored. |
| `-f parse` | Only `parse`. Both CLI depths default to 0. |
| `-f parse --callee-depth 2` | Add two levels of callees and enabled references. |
| `-f parse --caller-depth 1 --callee-depth 1` | Add immediate callers, then walk one level down from the entire set, including those callers. |

**For DOT edges, supply `-f` and at least one positive depth.** Without traversal, DOT contains nodes only. The text formats can still show direct argument provenance from the decompiler.

All seven reference kinds are enabled by default. To narrow a walk use `--no-direct-calls`, `--no-indirect-calls`, `--no-data-refs`, `--no-immediate-refs`, `--no-tail-calls`, `--no-virtual-calls` or `--no-jump-tables`. Indirect and virtual targets depend on what the analysis can resolve. `--tree-shake-stdlib` filters IDA library functions, thunks and common runtime names.

### Output options

| CLI option | Effect |
|---|---|
| `--ptn` / `--no-ptn` | Enable or omit inline PTN in code and assembly. Off by default in the CLI, on in the plugin. `--format ptn` works independently. |
| `--regs` | Add per-function `incoming` and `outgoing` register summaries. |
| `--offsets` | Add member offsets, member sizes and aggregate sizes to declarations. |
| `--trim-types` | Keep referenced struct and union fields with padding for omitted regions. Full declarations are the default. |
| `--referenced-data` | Include a `REF-DATA` catalog and per-function data-use records in code and assembly, independently of PTN. |
| `--referenced-data-limit N` | Render up to N payload bytes per data item. The default is 64. |
| `--keep-empty-functions` | Keep empty decompiler stubs. The default `--prune-empty-functions` removes them and associated references in code, assembly and standalone PTN. |
| `--max-chars N` | Target N bytes in code output only. The default 0 disables the budget. |
| `--function-order address` | Order code or assembly by address (default). Use `entryness` for likely entry points or `centrality` for well-connected functions. |

**Size limits.** The renderer drops the smallest non-root function blocks first and rebuilds PTN for the retained functions. Roots, headers and shared sections can exceed the target. Without `-f`, every function block is eligible for removal. Types and referenced data are collected before the size pass, so they can include dependencies of omitted functions. To reduce analysis time, narrow the graph walk.

**Referenced data.** The catalog can show quoted strings, pointer targets, raw bytes and zero-filled storage. A line such as `// D: F(_probe) -> D(_sample) [r off]` records data cross-references. The flags `r`, `w`, `off`, `str` and `info` describe reads, writes, offsets, strings and informational references. These lines appear outside the `@PTN` records.

**Registers.** The incoming set estimates which registers can be read before their first write on some path from function entry. The outgoing set collects registers written anywhere in the function. These sets can include temporaries. On x86, the analysis groups subregisters under their 64-bit parent and vector aliases under `xmmN`, and filters stack and instruction pointers and flags.

**Ordering.** `--sort-entryness` favors entry points, exports, callbacks and functions that lead to many others. `--sort-centrality` combines graph rankings including fan-in, fan-out, PageRank, HITS and reachability. Both rely on the graph discovered for this dump.

### Render the call graph

```sh
cdump -f main --callee-depth 3 --format dot --tree-shake-stdlib \
  --cluster-subsystems --cluster-resolution 1.2 --no-edge-labels -o subsystems.dot app.i64
dot -Tsvg subsystems.dot -o subsystems.svg
```

| Option | Graphviz output |
|---|---|
| `--rankdir TB` | Top to bottom by default. Also accepts `BT`, `LR` and `RL`. |
| `--ortho` / `--no-edge-labels` | Route edges orthogonally or hide their labels while keeping styles and colors. |
| `--cluster-subsystems` | Group functions and keep individual edges. |
| `--collapse-subsystems` | Keep function nodes, hide edges within groups and aggregate links between groups. |
| `--cluster-only` | Show a single node per group and aggregate links. |
| `--cluster-resolution X` | Default 1.0, equivalent to **Cluster Resolution (%)** of 100 in IDA. Higher values usually produce smaller groups. |

Both collapse modes enable clustering automatically. Clustering uses weighted relationships including nearby call sites, shared globals and imports, common callees, address proximity and resolved indirect calls. The resulting groups estimate subsystems.

## The PTN notation

Provenance Tracking Notation (PTN) describes expressions recovered from the Hex-Rays syntax tree and relationships across calls. Code embeds `// @PTN` comments. Assembly includes per-function records and, when a call site is known, a hint under the instruction. A standalone `.ptn` file starts with `#PTN v1` and a function dictionary.

### Reading a PTN trace

From the repository root, build the [flow fixture](tests/ptn/flows.c) and export it. Run these commands in a checkout with the CLI on your path. This example uses the Mach-O symbol `_probe`. Use `probe` if the compiler omits the leading underscore.

```sh
cc -O0 tests/ptn/flows.c -o flows
cdump -f _probe --caller-depth 1 --callee-depth 1 --ptn --regs --referenced-data -o probe.c flows
cdump -f _probe --callee-depth 1 --format asm --ptn -o probe.asm flows
cdump -f _probe --callee-depth 1 --format ptn -o probe.ptn flows
```

The following excerpts are from one arm64 macOS build. Addresses, generated names and function IDs can vary.

```text
// @PTN D:F4=0x100000484,_probe
// @PTN A:L(v3):=C(0x13) {conf=high}
// @PTN A:L(v3):=C(0x17) {conf=high}
// @PTN E:P(a1)@[-0x18:?]:(_QWORD *)* {conf=high,cs=0x1000004B4} -> A(_observe,0)
// @PTN E:D(add,L(v6),C(0x25)) {conf=low,cs=0x1000004E8} -> A(_observe,0)
// @PTN E:C(0xFEDCBA9876543210) {conf=high,cs=0x100000574} -> A(_observe,0)
// @PTN E:C(0x0) {conf=high,cs=0x10000057C} -> A(_observe,0)
// @PTN G:G(_sample) -> F(_probe)
```

The two assignments to `v3` preserve the distinct values 19 and 23. The calls at `0x100000574` and `0x10000057C` pass a 64-bit constant and zero to the first argument of `_observe`. In the block for `_observe`, match the inbound record by caller ID and call-site address.

```text
// @PTN I:C(0xFEDCBA9876543210) {caller=F4,conf=high,cs=0x100000574} -> P(a1)
```

The assembly hint for the same call uses the instruction's address.

```text
0x100000574: BL              _observe
                        ; @PTN E:C(0xFEDCBA9876543210) {conf=high} -> A(_observe,0)
```

### Record reference

| Record | Meaning |
|---|---|
| `D:F4=0x100000484,_probe` | Function ID, address and name. The standalone dictionary can list several entries. Each function's own `D:` line scopes its records. |
| `A:dst:=src` | An assignment within the function, including copies, return assignments and partial writes. |
| `E:origin -> A(callee,i)` | An outbound argument at zero-based slot `i`. |
| `I:origin -> P(name)` | An inbound value for a known formal parameter. Resolve `caller` in this dump's dictionary. |
| `G:G(item) -> F(func)` | The function reads global storage. |
| `G:F(func) -> G(item)` | The function writes global storage. |

| Origin or suffix | Meaning |
|---|---|
| `L(name)` / `P(name)` | Local variable or parameter |
| `G(name)` / `F(name)` | Global object or function, identified by name or address |
| `C(0x...)` / `C(?)` | Integer bits at the decompiler expression's width, or a constant without a known integer value |
| `R(func)` / `R(?)` | Return value from a known or unresolved call target |
| `D(op,inputs...)` | Computed expression with operands in syntax-tree order. `D(select,test,yes,no)` retains both choices. `D(index,base,index)` takes an element index. |
| `U()` | Unsupported origin or expression beyond the traversal budget |
| `@[off:len]` / `.field` | Signed byte displacement and length (`?` if unknown), or a member selection |
| `&` / `*` / `:(type)` | Address-of, dereference or cast, applied from left to right |
| `{conf=...,cs=...,caller=...}` | Confidence in the origin, optional call-site address and caller ID where applicable |

**Assignments and scopes.** Preserve repeated lines and their enclosing function. A local name can occur in several functions and a single local can receive different values. Records are grouped by kind. Their order alone cannot establish which assignment reaches a particular call. `A:D(LODWORD,L(v8)):=C(0x0)` writes only the low 32 bits of `v8`.

**Offsets and expressions.** `P(a1)@[-0x18:?]:(_QWORD *)*` loads a 64-bit value 24 bytes before `a1`. PTN scales typed pointer arithmetic by element width. It checks instruction or register evidence before treating an ambiguous narrow offset as negative. Without that evidence it can keep a computed expression with the original bits. Scalar constants keep their own width. Computed origins can have low confidence as single-source aliases. Expression traversal is bounded at 48 levels and 128 nodes per origin.

**Calls.** Only known formals receive `I:` records, in Hex-Rays `argidx` order. Extra variadic arguments still have `E:` records. When no instruction in the caller's chunks can be verified for a call, the edge can remain without `cs` or an assembly hint. Callee depth bounds forwarding through wrappers. Direct facts remain at depth 0. Forwarding stops for ambiguous parameters, writes or address-taking. After budget pruning, only retained functions can supply caller IDs or intermediate hops.

**Globals.** `++g` produces a read and a write. Taking `&g` alone produces neither. A string or array passed by address can appear as `G(message)&`. A store through `*p` reads the pointer, while `*(T *)&g = v` writes the storage of `g`. A direct external call uses a function reference. An indirect call through a stored function pointer can read that pointer.

## Building from source

Use Git, CMake 3.27 or newer and a C++23 toolchain with `std::format` and `std::expected`. For the release configuration, use the IDA 9.4 SDK. The following commands use Ninja. CMake fetches [idax](https://github.com/19h/idax) and applies the repository's patches. Set `IDASDK` to a local SDK root or let idax fetch the SDK.

```sh
git clone https://github.com/19h/ida-codedump.git
cd ida-codedump
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build -C Release --output-on-failure
```

The default build creates the plugin and CLI in `build/`. Use `-DCODEDUMP_BUILD_CLI=OFF` to skip the CLI. By default the CLI links through the SDK's idalib target. To link against a local installation at configure time, set `IDADIR` and use `-DCODEDUMP_CLI_USE_IDADIR_RUNTIME=ON`. The required libraries must be present, including import libraries on Windows.

The Make wrapper supports `make`, `make cdump` for the CLI alone and `make install` for the plugin. On macOS and Linux, the install target copies the plugin to `~/.idapro/plugins/`. On macOS it also applies an ad hoc signature.

### Checking PTN on a binary

The three CTest cases run without a licensed IDA session. For end-to-end checks, set up the [CLI runtime](#cli-setup) and use Python 3 with [the verifier](tests/ptn/verify.py). It defaults to `build/cdump`. Use `--cdump /path/to/cdump` to test another executable. The verifier analyzes temporary copies of raw inputs.

```sh
python3 tests/ptn/verify.py /path/to/binary
cc -O0 tests/ptn/flows.c -o build/flows
python3 tests/ptn/verify.py --flows build/flows
cc -O0 -fno-builtin-modf tests/ptn/mixed.c -lm -o build/mixed
python3 tests/ptn/verify.py build/mixed
cc -O0 -c tests/ptn/objects.c -o build/objects.o
python3 tests/ptn/verify.py --objects build/objects.o
cc -O0 tests/ptn/offsets.c -o build/offsets
python3 tests/ptn/verify.py --offsets build/offsets
```

Each result reports the input path, function count, record count and matched inbound count as tab-separated fields. The verifier compares records across code, standalone PTN and assembly, checks instruction hints and inbound edges, and compares simple assignments with pseudocode.

| Fixture | Additional coverage |
|---|---|
| `flows.c` | Repeated constants, operations, loads, global accesses, indirect returns, split ELF32 arguments and size-limited output |
| `mixed.c` | Integer and floating-point argument order |
| `objects.c` | String addresses, unresolved direct calls and global function pointers in a relocatable ELF or Mach-O object with symbols |
| `offsets.c` | Backward pointer adjustments, large positive offsets and scalar constants in a 64-bit build with symbols |

## How it works

The plugin and CLI share the graph builder, decompiler analysis, type and data collectors and output writers. They use idax and the IDA SDK, including direct SDK access for instruction operands and data flags. The plugin registers its actions after acquiring a Hex-Rays session. It attaches them to the pseudocode and Local Types popups according to the current view.

### The `.cdumpmeta` format

The line-oriented `#cdump-meta v1` format uses C-escaped quoted strings. The header records the image base, root address, architecture and creation time. Each `type` line holds a declaration. Each `func` / `end_func` block records a function ID, identity, fingerprint and available metadata.

| Directive | Meaning |
|---|---|
| `cmt <rva> <repeatable> "text"` | Instruction comment at an offset from the function start |
| `lvar <reg or stk or none> <loc> <defea_rva> "name" "type"` | Local storage and definition offset |
| `callee <call_rva> <callee_id>` | Function-relative call-site offset and saved callee ID |

## Troubleshooting

| Symptom | Check |
|---|---|
| Loader error before `cdump --help` | Check the host architecture and [runtime library path](#cli-setup). |
| Hex-Rays unavailable or menus missing | Check the decompiler for the input CPU and the plugin initialization message. Open pseudocode or select a named Local Type. |
| `-f` resolves no functions | Check the exact name, including leading underscores, or supply an address from the database. |
| DOT contains nodes without edges | Supply `-f` and a positive caller or callee depth. Check the enabled reference kinds. |
| Missing types or function bodies | Check whether decompilation succeeded and whether the selected functions use named types. Use `--keep-empty-functions` to retain empty stubs. |
| Many metadata mismatches | Confirm the root corresponds to the original export. Changes to call sites or function structure can prevent matching. |

## License

MIT
