# Lens

Lens is a Rust and egui desktop workbench for inspecting executable files, following their control flow, and editing analysis annotations. It supports common native binary formats and several processor families. It is still an early analysis tool, not a drop-in replacement for IDA Pro.

Latest published GitHub build: **0.6.553 — Fourier**. Release candidate **0.6.554 — Fourier** adds initial eBPF ELF static analysis, supported ELF `.BTF` type/global-data/function-prototype recovery, and DWARF register plus observed frame-pointer stack-local names and types across supported processor families. This candidate also names 20 common Linux eBPF helper IDs, renders typed helper calls and endian/min/max instructions, discovers valid UTF-8 and target-endian UTF-16 strings, improves multidimensional array field recovery for constant offsets and typed variable indexes, adds aligned LLDB data watchpoints, improves C-style `for` recovery for multiple induction variables, and links import-based malware triage signals to bounded static callsites. Parsed ELF, PE, and Mach-O sections now share the original file image by validated offsets and materialize section buffers only when edited. Prototype-backed AAPCS64 floating-point placement and the scalar AAPCS32 VFP subset now select floating-point arguments and returns from ELF ABI metadata. GitHub Actions builds the Apple Silicon candidate on [draft PR #26](https://github.com/ker0s3ner/Lens/pull/26); it is not published as a release. CO-RE relocations and kernel verification/runtime behavior remain unsupported. See [published GitHub releases](https://github.com/ker0s3ner/Lens/releases), [What’s New](docs/whats-new.html), and the [complete GitHub Pages release archive](docs/releases.html). No local build or installation was performed.

The Linux large-file GitHub gate analyzed a 104,865,792-byte synthetic ELF with 128 MiB zero-fill in 4.624 seconds at 212.57 MiB peak RSS (384 MiB limit). This is one synthetic workload, not a broad performance guarantee.

Opt-in local-launch API tracing can capture up to 64 bytes from selected file, process-memory, registry, and network write buffers at API entry. Captures are attached to the event and included in JSON/TSV exports; they show requested input data and do not establish that the call succeeded. Stack-passed API arguments now account for x86/x64 entry return addresses and the Windows x64 shadow area. C-style `for` recovery now recognizes multiple unconditional loop back-edge blocks when they share the same safe induction updates. The C type parser also accepts standard trailing flexible-array members, keeps their unknown extent out of `sizeof` calculations, and resolves typed element/member paths from validated offsets.

The release debugger also keeps captured registers, stack words, and string previews with each watched API call so the details remain available in the event view and JSON exports after execution advances.

0.6.554 adds initial eBPF ELF static analysis, relocations, CFG edges, and generic register/stack pseudocode. Supported BTF function prototypes, named layouts, aliases, enums, and mapped global data types are imported. Twenty common Linux helper IDs render as named calls with typed arguments; endian conversions and signed/unsigned min/max instructions retain their width and byte-order semantics. String discovery now decodes valid UTF-8 and target-endian UTF-16, including surrogate pairs, and bounds stored string lengths. Known struct members with fixed multidimensional arrays now render every recovered index from the member byte offset. Typed pointers to fixed arrays also render compiler-scaled variable indexes as nested subscripts when each dimension stride is recoverable. ELF, PE, and Mach-O file-backed sections share the source image; writes detach only the edited section. The debugger can stop on aligned 1/2/4/8-byte memory reads or writes. C-style `for` recovery now combines a trailing sequence of safe constant initializers while keeping earlier setup before the loop. Import-based malware triage signals link to bounded, clickable API callsites and containing functions, collected during background analysis. AAPCS64 prototypes select separate integer and floating-point argument banks, stack floating-point overflow, and floating-point returns; SIMD registers are invalidated conservatively across calls. Hard-float AAPCS32 ELF files now place prototype-backed scalar floats/doubles in aligned VFP argument slots, use stack overflow locations, and select VFP returns. Homogeneous aggregates, variadic VFP placement, and soft-float ELF binaries remain on conservative paths. DWARF register locals and observed frame-pointer-based stack locals now map into shared pseudocode across supported processor families; ambiguous stack locations remain conservative.

0.6.553 recovers safe pure-expression values at two-arm CFG merges.

0.6.552 recovers conditional constants at safe two-arm CFG merges.

0.6.551 imports PDB-backed stack and register locals into x86/x64 pseudocode.

0.6.550 imports supported stack and x86 register locals from bounded DWARF location lists.

0.6.549 recovers optimized DWARF names and types through declaration references.

0.6.545 structures multi-block jump-table cases with shared exits and safe fallthrough.

0.6.544 structures safe header-tested counting loops as C-style `for` statements.

0.6.543 improves conditional pointer type recovery and bounds debugger watch evaluation and console history.

0.6.542 improves loader range validation and malformed-file diagnostics across ELF, PE, and Mach-O.

0.6.541 improves typed pointer arithmetic and array subscript recovery.

Release 0.6.522 groups more than ten concrete app improvements: cached large-map treemap aggregates; typed unsigned RISC-V/MIPS branches and comparisons; unsigned division/remainder across RISC-V, ARM, and PowerPC; RV64 word-width arithmetic, shifts, rotates, bit counts, division, and remainder; and corrected three-source VEX arithmetic lifting. AArch64 lane-wise min/max operations remain explicit intrinsics.

Release 0.6.523 adds VEX scalar arithmetic, moves, conversions, comparisons, square roots, AVX bitwise operations, and ordered runtime behavior-sequence highlighting across more than ten concrete app changes. GitHub Actions passed the release gates and published the Apple Silicon artifact. No local app build or installation was performed.

Release 0.6.524 was built and published by GitHub Actions after the release gates passed. Apple Silicon artifact SHA-256: `8766eb6eddf4d6eca0e99fab05e922e566ebc2664e5b496a4d1869106536f4fe`. No local app build or installation was performed.

Release 0.6.526 passed GitHub unit, smoke-corpus, golden-analysis, tag/version, and Apple Silicon packaging gates. Artifact SHA-256: `51ad37c113d5bb387fcb834ef6925ce40dbab8c52b03cd8e755bfe9c9028fac3`. No local build or installation was performed.

Release 0.6.527 passed GitHub unit, analysis-regression, golden-analysis, Linux large-file, tag/version, and Apple Silicon packaging gates. Artifact SHA-256: `448d6cb3719093f03b82ffbd29d56a7e9986b9fa68fd39e5bbbc4f542976e6c8`. No local build or installation was performed.

Release 0.6.528 passed GitHub unit, smoke-corpus, golden-analysis, tag/version, Apple Silicon packaging, and large-file gates. The 104,865,792-byte synthetic ELF completed in 4.474 seconds at 212.74 MiB peak RSS. Artifact SHA-256: `1a35ed2b6c9d8192a4e83580ab2718c40121ae0a35f7c2783d2174699d20ab85`. No local app build or installation was performed.

The **0.6.529 — Fourier** release broadens runtime API argument capture to ARM32/Thumb, RISC-V, MIPS, and PowerPC; adds network-to-process, network-to-code-loading, write-API-to-execution, and process-discovery-to-targeted-control trace correlations; interprets Windows, NT, stdio, POSIX, and Mach write/control results according to their reported status conventions; symbolizes Linux `ptrace` requests and handles request-dependent return semantics; adds orderly Linux tracer shutdown; adds copyable Linux x86_64/AArch64 register snapshots and bounded paused-memory reads plus macOS x86_64/AArch64 register snapshots and paused-memory reads to native debugging; lifts RISC-V atomic memory operations with correct old-value and word-width results; discovers stripped ELF function starts from DWARF `.debug_frame` records; classifies more macOS/Linux remote-memory and thread-control APIs as process-injection activity in dynamic triage; types Windows remote-debugger and thread-information checks with API-specific runtime result summaries, names queried Windows thread-information classes, and adds typed process-image path queries with Win32/native path-format decoding; adds typed Mach VM read, write, allocation, protection, region, task, and thread APIs; decodes bounded 32-bit, 64-bit, and ARM64e Mach chained-fixup imports, including multi-start pages, with checked table and pointer arithmetic; imports CodeView PDB typedefs, including function-pointer callback aliases, into the Types database and preserves PDB function-pointer, pointer-to-array, and callback-parameter declarators; recovers ARM32 and Thumb TBB/TBH plus register-indexed `ldr pc` switch tables using ADR, PC-relative arithmetic, literal pools, and `movw`/`movt` bases; resolves x86/x64 scaled-index switch tables using validated RIP-relative or immediate base setup; structures adjacent fallthrough in jump-table switch cases; carries convergent constants into target-block register definitions; includes CFG-edge register definitions in inferred scalar and enum types; and merges compatible scalar types across inferred return paths while rejecting enum or pointer conflicts. GitHub Actions published the Apple Silicon artifact with SHA-256 `b0cb854926a0e2e8fc66da03139ef460c1d71cd8ae24a4bf43ff0b06712be8ec`. The 104,865,792-byte synthetic ELF completed in 4.727 seconds at 213.40 MiB peak RSS. No local app build or installation was performed.


The **0.6.530 — Fourier** release improves RISC-V compressed instruction lifting and CSR pseudocode, preserves MIPS HI/LO values safely, tracks PowerPC record-form condition state, and carries PDB pointer-to-array types through navigation, xrefs, and pseudocode. GitHub Actions passed unit, smoke-corpus, golden-analysis, tag/version, Apple Silicon packaging, and release-upload gates. Artifact SHA-256: `f20f138ff1ccc29adf73d31d3990f4b0fb49c3ae574c27437ccdd755b2489b75`. No local app build or installation was performed. The 50% parity goal remains unmet; the 44.2% provisional estimate is based on the 0.6.529 source review and has not been re-audited for 0.6.530.

The **0.6.531 — Fourier** release adds compressed RISC-V Zcb pseudocode for bitwise-not, negation, multiplication, and signed/unsigned extension forms. Call-graph rendering submits fewer shapes per edge, hides unreadable labels at low zoom, and bounds binary-supplied symbol names before demangling and UI text shaping. GitHub Actions passed unit, smoke-corpus, golden-analysis, tag/version, Apple Silicon packaging, and release upload. Artifact SHA-256: `6a90cbdbf69f1878cc961f9060c857c9b9b29b237871f61b098201a1286f4022`. No local app build or installation was performed.

The **0.6.532 — Fourier** release improves CodeView/PDB type recovery: it reconstructs all dimensions in cumulative array extents, honors strided arrays, rejects malformed extents and undersized strides, preserves unsigned enum values through u64, and imports statically located virtual-base pointers without inventing the runtime-adjusted base offset. GitHub Actions passed unit, smoke-corpus, golden-analysis, tag/version, Apple Silicon packaging, and release-upload gates. Artifact SHA-256: `6fa2a43713ae2972fe3abaae7087ee87f9389531317ec1b767bbdac4254de396`. No local app build or installation was performed. The 44.2% provisional IDA Pro estimate remains based on the 0.6.529 source review; 0.6.532 has not been re-audited, and the 50% goal remains unmet.

The **0.6.537 — Fourier** release adds static filesystem permission/replacement clues and bounded dynamic sequences for file-write→permission-change→execution, file-write→rename→execution, and network→file-write→execution. It adds Windows/POSIX result decoding and typed APIs for file replacement and network writes. GitHub Actions passed all release gates. Apple Silicon artifact SHA-256: `26b1504b78bd0ddbb719297b17a5746926b9c8d5f9d847a43a103021605b4a4c`. No local app build or installation was performed.

The **0.6.536 — Fourier** release adds per-stage call-site addresses, clickable API steps, observed completion and return outcomes, and full TSV copying for dynamic behavior sequences; preserves the existing sequence endpoint fields in JSON; structures jump-table cases across intervening CFG blocks; and declines unsupported RISC-V wide-integer ABI placements. GitHub Actions passed all release gates. Apple Silicon artifact SHA-256: `57f163ebf0a00fec7b9b3bb5824f2c2474fa20a85beeda00b73c9ad28c25f090`. No local app build or installation was performed.

The **0.6.533 — Fourier** release adds RISC-V floating-point register tracking, ABI aliases, arithmetic, fused operations, comparisons, conversions, memory operations, and selected Zfa instruction semantics. GitHub Actions passed the release gates. Artifact SHA-256: `2891bb4c2967b52878827a1752ce08815179163324d289fd14e51684ae4fb337`.

The **0.6.534 — Fourier** release reads the RISC-V ELF floating-point ABI and maps supported typed scalar arguments and returns across integer and floating-point registers. GitHub Actions passed the release gates. Artifact SHA-256: `3797ffc01ace9d754437cdaab2d7c80291a0292b816e56a1febbdf0dc629ec1a`.

The **0.6.535 — Fourier** release adds typed scalar RISC-V stack-argument recovery for incoming parameters and direct calls, retaining prototype order across integer registers, floating-point registers, and stack slots. GitHub Actions passed the release gates. Artifact SHA-256: `87060b46b59fbd7cc6b140f7762226e3308115a6b884704e328587b9f0c8ed58`. The 50% parity goal remains unmet; the 44.2% provisional estimate is still based on the 0.6.529 source review and has not yet been re-audited.

0.6.542 adds 13 documented app-facing improvements across checked file ranges, malformed segment handling, and bounded diagnostics. 0.6.541 added 16 typed pointer and array recovery improvements.

## IDA Pro parity status

The provisional source estimate through release candidate **0.6.554 is 49.5% weighted IDA Pro capability coverage**, with an approximate **46.0–53.0% uncertainty range**. This applies conservative adjustments for supported eBPF ELF static analysis and helper semantics, UTF-8/UTF-16 string discovery, fixed multidimensional array member paths and typed variable pointer-to-array indexing, BTF type/global-data/function-prototype recovery, cross-architecture DWARF register and observed stack-local recovery, LLDB data watchpoints, multi-variable loop structuring, AAPCS64 and scalar AAPCS32 floating-point prototype placement, and safe CFG merge reconstruction. It does not establish 50% parity: broad decompiler, type-recovery, processor, debugger, and real-binary coverage remain incomplete. This estimates feature coverage, not runtime accuracy, reliability, or performance. See the roadmap for the category breakdown and evidence.

## What it can do

### Load and identify programs

- Open ELF executables, shared libraries and relocatable ELF/Mach-O object files, PE and Mach-O files, including universal Mach-O binaries, Mach-O filesets, macOS app bundles and other folders containing a program. `--slice <entry-name>` can select an embedded fileset image. ELF function discovery includes ordinary and GNU IFUNC symbols. PE Imports includes ordinary and delay-loaded APIs. ELF ET_REL applies common static relocations, including x86/x64 PC-relative and AArch64 call/jump forms. Mach-O MH_OBJECT applies common x86-64 unsigned/PC-relative and ARM64 unsigned/branch relocations. GOT/PLT-dependent, paired, and architecture-specific compound relocations remain unresolved.
- Open raw binaries with a selected CPU, byte order, load address and entry point; the CLI accepts `--arch` (including `x64`/`amd64` aliases), `--big`, `--base`, and `--entry` for explicit firmware analysis.
- Translate pasted hex, C byte arrays, `\\x` escapes, Intel HEX and S-record data into disassembly.
- Inspect program metadata: operating system, CPU, likely compiler and language, packers, security flags, imports, capabilities, entropy and SHA-256.
- Cross-capability triage highlights static import combinations such as download plus runtime loading, capture plus network access, persistence plus downloads, and injection plus process control, with both evidence lists and a call-site review note.
- Detect Electron `app.asar` archives and extract their JavaScript resources as source files.
- Read function-start hints from ELF `.eh_frame`, dynamic `DT_INIT`/`DT_FINI` plus preinit/init/fini arrays, x64 PE `.pdata` (12-byte) and ARM/ARM64 PE `.pdata` (8-byte packed-unwind) records, PE TLS callbacks, and Mach-O `LC_FUNCTION_STARTS`, `LC_DATA_IN_CODE`, and `__unwind_info`. Mach-O embedded data ranges are excluded from code discovery. DWARF can supply function names and prototypes; PE files can import procedure/public symbols and global data names from an adjacent CodeView PDB.
- Import supported DWARF register-local names/types into pseudocode for AArch64, ARM32/Thumb, RISC-V, MIPS, PowerPC, Motorola 68000, and eBPF. Frame-pointer-based stack locals are matched against observed generic-decompiler stack slots on supported processors; conflicting or untracked locations retain generated names. CFA-only and moving stack locations remain unsupported.
- Import bounded ELF `.BTF` function prototypes, named integer aliases, typedefs, structs/unions, enums, and mapped global-variable types for supported eBPF objects. CO-RE relocations, `.BTF.ext`, split BTF, and kernel runtime analysis remain unsupported.

### Analyze and navigate

- Decode x86 16/32/64-bit, ARM, Thumb, ARM64, RISC-V 32/64, MIPS 32/64, PowerPC 32/64 and Motorola 68000. Decoder-backed analysis depth varies by architecture.
- Find functions, basic blocks, imports, exports, strings and code/data cross-references. Recover switch edges for supported x86, ARM32 PC-indexed/literal tables and register-based tables (including signed/add-or-sub PC-relative bases), ARM64 signed address adjustments, RISC-V signed address adjustments, MIPS, PowerPC and bounded Thumb PC-indexed/register-based/TBB/TBH patterns; switch-case xrefs are labeled separately from direct jumps.
- Discovered pointer tables can be promoted to persistent native-pointer data from the context menu or command palette. Unaligned packed-table discovery scans each shifted alignment once, avoiding repeated rescans of long pointer runs.
- Contiguous matching data elements can be promoted to a persistent inferred array from the same workflow.
- Control-flow analysis recognizes additional C++, Rust and Swift panic/trap entry points as non-returning.
- Prototype parsing preserves named function-pointer parameters and emits valid callback signatures.
- When no prototype is available, pseudocode infers a return type from consistent typed return expressions, including pointer returns with null exit paths; mixed or unknown returns keep the architecture-width integer fallback.
- Known prototype return types now propagate through simple temporary-to-temporary assignments in pseudocode declarations.
- Identify direct and imported-slot forwarding thunks, including common `nop`/`endbr`-decorated stubs, and show their destination in function lists.
- Detect conservative vtable-like runs in read-only data by validating consecutive pointers into executable code, including Itanium C++ tables with offset-to-top and typeinfo headers; available RTTI symbols are converted to readable C++ names in Lists and JSON. Objective-C method/property-name sections in Mach-O files receive selector-aware `sel_` names, Swift `$s` symbols get readable component names, and Swift reflection/type-reference strings receive `swift_` names.
- View synchronized disassembly, control-flow graph, hex, pseudocode, call graph, function map and program overview; recovered switch-case destinations also appear as graph edges.
- Call-graph neighborhoods scan sorted caller xrefs with a hard cap before function lookups, then deduplicate callers so extreme fan-in stays responsive.
- Large unexplored raw-byte regions use aligned 32-byte listing rows, halving their row count compared with the prior 16-byte grouping.
- Dense call-graph rendering skips off-screen relationships and uses lighter curve sampling, reducing paint work while panning and zooming.
- Browse discovered vtable-like and pointer tables from the Lists window and jump to their data addresses.
- Browse persisted inferred arrays from the Lists window and jump to their first element.
- Browse manual and inferred scalar, pointer, string, and array-backed definitions from the synchronized Data tab in Lists, including applied types and analyst comments. Double-click a row to open Types focused on its applied type and address, or copy its selected address for scripts and notes.
- Lists tabs can also be selected in automation with `LENS_TAB=arrays`, `pointer_tables`, or `vtables`.
- Search names, notes, strings, listing text, numeric values and byte patterns with wildcards such as `48 8B ?? 05`; scope searches to the current function or full program, and copy results as an address-and-text report for external triage. Function-scoped searches scan the full function before capping displayed results and clear when navigation moves to another function. Data rows can be explicitly marked as native-width pointers with the `O` action.
- Rename addresses and pseudocode variables, add notes, bookmarks and breakpoints; annotations are saved per input file.
- Define bytes and strings, apply C-like structs, unions, enums (including common binary/octal and bitwise/shift constant expressions), scalar and function-pointer typedefs, function-pointer fields, packed layouts (`__attribute__((packed))` and scoped `#pragma pack` push/pop, named frames, resets, and supported alignment caps), integer bitfields with signed-value display, and zero-width bitfield storage separators, import supported DWARF layouts (including fixed offsets expressed as `DW_OP_plus_uconst` or constant-plus, validated non-virtual C++ base subobjects, and bounded multidimensional array members), inspect nested fields and indexed array values, follow typed pointer members, and get xrefs from typed pointer arrays. Unsupported or unmatched packing directives return a clear error instead of guessing a layout.
- Identify common cryptographic constants and use built-in or learned function signatures to recognize library code.

### Decompile and edit

- Produce approximate C-like pseudocode and render it as C, Rust, Python, Go or JavaScript; scalar SSE and common AVX operations retain float/double or vector declarations and binary expressions.
- Structure safe header-tested loops as C-style `for` loops when the preheader ends in one or more constant control-variable initializers; earlier setup statements stay before the loop.
- Known typed struct-pointer offsets now render named fields and bounded fixed-array indices in pseudocode; address normalization also handles reordered additions, combined constant offsets, signed indices, and nested array-member paths. Known pointer prototypes propagate through inferred call arguments and preserve pointer types for inferred variables, including explicit function-pointer return casts and typed field access through those returns. Decompiler copy propagation crosses safe intervening statements but stops at source or temporary reassignment. Objective-C `objc_msgSend` and `objc_getClass` literals render as `@selector(...)` and `@class(...)`; ambiguous types and offsets remain explicit.
- Pointer-typed prototypes now supply an explicit call-argument cast when the actual local expression has no recovered type, while raw string literals remain readable.
- Applied user-defined enum types now name matching integer constants in typed pseudocode call arguments, such as `Color::Blue`.
- Bitfield storage compatibility now ignores redundant `const`, `volatile`, and `restrict` qualifiers when matching equivalent signed integer declarations.
- Enum-aware constant propagation also folds multiplication, division, and remainder in typed comparisons, preserving named members when arithmetic computes an enum value.
- Enum identity now survives safe `+`/`-` arithmetic with integer constants in typed comparisons.
- Enum identity also survives safe constant bitwise `|`, `&`, and `^` transformations used by flag-style code.
- Enum identity also survives constant `<<` and `>>` transformations used by flag and bitfield code.
- Enum identity now propagates through conditional expressions whose branches retain the same enum type.
- Enum identity now propagates through bitwise-not expressions used by flag masks.
- No-return analysis now recognizes compiler unreachable helpers and panic-family symbols, improving caller control-flow termination.
- Enum constant propagation now folds C-style logical `&&` and `||` expressions in typed comparisons.
- C enum declarations now accept logical `&&`, `||`, and unary `!` constant expressions, including parenthesized forms.
- Enum constant propagation now folds constant ternary expressions in typed comparisons.
- Enum local type recovery now survives conditional branch merges.
- Enum local type recovery now survives safe constant arithmetic and bitwise transformations.
- Enum local type recovery now recognizes typed prototype call returns and recursive enum-return calls.
- Typed pointer dereferences now reconstruct variable-index scalar accesses such as `p[i]` when the element stride is known.
- Variable-index reconstruction also accepts compiler-generated `stride * index` address expressions.
- Known struct-pointer arrays now render variable-index field accesses such as `p[i].field`.
- Variable-index reconstruction also recognizes power-of-two shifts such as `i << 2` for element strides.
- Shift-scaled variable-index struct arrays now preserve nested field paths such as `p[i].value`.
- Copy propagation now traverses owned casts used by typed pointer and function-pointer values.
- Dereference/liveness analysis now traverses owned casts consistently.
- Typed pointer and struct-array reconstruction now handles reverse-index forms such as `p[-i]`.
- Enum constant recovery now folds transparent borrowed and owned casts before naming typed members.
- Enum constant folding now handles transparent unary-plus wrappers.
- Enum type propagation now retains identity through unary-plus expressions.
- Enum type propagation now retains identity through unary-minus expressions.
- C enum parsing now accepts unary-plus constant expressions consistently with pseudocode folding.
- Enum constant parsing now preserves equality and relational comparisons as 0/1 values.
- Decompiler enum folding now evaluates equality and relational operators consistently with C declarations.
- C enum parsing now supports checked multiplication, division, and remainder expressions.
- Enum declarations and pseudocode now share arithmetic coverage for scalar constant folding.
- Debugger shutdown now clears stale commands and trace state when LLDB exits unexpectedly.
- Debugger exit status is surfaced in the console and reconnects start from a clean session.
- C enum parsing now decodes common escaped, hexadecimal, and octal character constants.
- Character-valued enum members now match C literal semantics in the type database.
- Project members can now be removed directly from the workspace inspector.
- Active and last project files are protected so removal cannot strand the session or empty the manifest.
- Open raw binary is now available directly from the command palette.
- Raw-file commands preload the existing architecture, endian, base, and Intel HEX/S-record loader controls.
- Decompiler copy and constant propagation now flow through forward chains of unambiguous single-predecessor blocks in one address-ordered pass, while stopping at backward edges and reassignment barriers.
- Cross-block propagation preserves source and destination reassignment barriers with regression coverage.
- Decompiler copy propagation now folds identical temporary copies through converging control-flow edges.
- Merge-block propagation remains conservative and requires matching incoming assignments before rewriting uses.
- Reference tracking and expression sizing now traverse owned casts consistently.
- Enum identity also survives constant `<<` and `>>` transformations used by flag and bitfield code.
- The x86/x64 lifter has the broadest coverage, including immediate and register-count rotate expressions, BMI2 `mulx`, flag-independent `rorx`, AVX/FMA3 fused arithmetic, double-precision shifts, integer division with implicit wide dividends and `cdq`/`cqo` sign extension, named bit-count operations, BMI2 bit manipulation, and byte swaps useful for hash, crypto, endian, and wide-integer code. ARM64, ARM/Thumb, RISC-V, MIPS and PowerPC use integer-focused lifters; ARM/Thumb long multiply preserves both halves of 64-bit results, RISC-V and PowerPC high-half multiplication preserve signedness, MIPS HI/LO multiply and division results flow through `mfhi`/`mflo`, ARM64 NEON vector registers are tracked and declared as 128-bit values, common floating-point arithmetic, pairwise/reduction operations, saturating arithmetic, vector comparisons, widening/narrowing and high-half operations, variable and rounded shifts, reciprocal/complex/dot-product operations, bit-select masks, bitfield extraction/insertion, rotate/extract idioms, conditional integer selects, moves and comparisons become readable expressions, typed enum parameters and return values render named members even through transparent casts and enum switch cases, and other unsupported vector operations remain visible as intrinsic-style calls.
- x86 switch normalization preserves case bases for both subtract-before-index and add-before-index idioms.
- Patch bytes, NOP instructions, invert supported branches, or force supported conditional branches. Save a patched copy separately from the original; Mach-O output is ad-hoc signed when possible.
- Run Rhai scripts against a read-only analysis snapshot (including types, segments, imports/exports, incoming/outgoing xrefs, normalized call-only `callers(addr)`/`callees(addr)` queries, and bounded two-sided structured `call_graph(addr, depth)` edges with caller/callee direction; outgoing queries aggregate instruction-level call sites across each function), then apply queued actions such as renames, notes, bookmarks, patches, navigation, and defining/applying types. `.rhai` plugins may define an `on_open` hook.
- Rhai snapshots expose `pointer_tables()` and `vtables()` for scripted inspection; vtable records include an optional recovered RTTI `type`, and scripts can promote entries with `define_pointer_table(addr)` or `define_array(addr)`.
- `xrefs_to_details(addr)` exposes incoming xrefs as `{from, kind}` records, preserving distinctions such as `call`, `switch case`, `read`, `write`, and `pointer`.
- `xrefs_from_details(addr)` exposes outgoing xrefs as `{to, kind}` records with the same relationship labels.
- JSON vtable records include their owning segment and file offset when the recovered table maps to file-backed data.
- Desktop JSON database exports preserve the same vtable source context for round-tripping.
- Rhai `vtables()` records expose the same optional `segment` and `file_offset` fields.
- The Lists vtables view also shows the owning segment beside entry and xref counts.
- `decompile(addr)` returns the typed C-like pseudocode for a recovered function, using the same decompiler path as the UI.
- `script_api_version()` returns the current compatible Rhai API version (`1`); plugins can check it before using newer functions or record fields.
- `comment_at(addr)` reads an analyst note and `bookmarks()` returns saved bookmark addresses.
- `data_at(addr)` reads a persisted data-definition code, and `data_definitions()` returns sorted `{addr, code}` records.
- `threat_signals()` returns explainable static analyst-triage clues with severity, name and evidence fields for defensive automation; these are heuristics, not malware verdicts.
- Possible process injection requires paired memory-operation and execution-control imports; the heuristic covers Linux `process_vm_writev` with `ptrace`, Windows APC/context APIs, and Mach memory writes with remote-thread controls.
- Process-control triage includes Windows Nt/Zw suspend and resume calls, with built-in signatures for recovering their process arguments.
- Built-in Nt/Zw process-query, open, close, and handle-duplication prototypes improve argument and return-type recovery in native Windows binaries.
- Nt/Zw virtual-memory query/read APIs and Linux `process_vm_readv` now receive built-in prototypes and appear in memory-inspection triage.
- `--report` prints the same triage clues for terminal workflows, while `--json` includes them in the `threat_signals` array.
- Smoke and golden-analysis checks assert that triage data remains present in machine-readable reports.
- Database JSON exports also preserve `threat_signals`, keeping defensive review context attached to shared analysis.
- Exported dynamic traces include per-address hit counts, making repeated loop or hot-path behavior visible during review.
- The Overview triage panel can copy a compact, explicitly heuristic summary for case notes and handoff.
- Triage adds an explainable multi-capability signal when several behavior categories co-occur.
- Runtime code-loading behavior is now surfaced as a separate triage clue for unpacking and late-bound execution review.
- Filesystem activity is surfaced as its own low-severity behavior clue, separate from persistence detection.
- System-information discovery is surfaced as a separate reconnaissance clue.
- Threading/timing and cryptographic imports are surfaced as additional low-severity behavior clues.
- Desktop and UI interaction imports are surfaced as a separate low-severity clue.
- Binaries with six or more capability categories receive an explainable broad-profile prioritization clue.
- The triage panel summarizes high, medium, and note-level signal counts before listing evidence.
- Protection context now distinguishes ASLR disabled from ASLR enabled, with conservative explanatory evidence.
- DEP/NX-disabled posture is also surfaced as a separate executable-memory hardening clue.
- Disabled stack protection is surfaced as a separate hardening-posture clue.
- Control-flow-guard-disabled posture is surfaced as a separate indirect-control-flow hardening clue.
- Unavailable code-signature validation is surfaced as a conservative provenance clue when reported by the loader.
- RELRO-disabled and unavailable runtime-fortification posture are also surfaced as conservative hardening clues.
- PIE-disabled posture is surfaced as a separate position-independent executable hardening clue.
- Analysts can copy only high-severity signals for focused defensive handoff.
- Analysts can also copy the combined medium-and-high signal set for escalation notes.
- Dynamic traces can be exported as structured `lens.dynamic-trace.v1` JSON with addresses, hit counts, function names, and heuristic flags.
- Structured dynamic-trace JSON also reports distinct flagged functions separately from flagged addresses, reducing noise in defensive triage summaries.
- The same export includes deduplicated flagged function names so downstream review tools can present actionable context without reparsing records.
- Dynamic-trace JSON includes per-signal observation counts for prioritizing repeated behavior categories.
- Dynamic-trace JSON also includes hit-weighted signal counts, separating breadth from repeated execution intensity.
- 0.6.528: decompiler arithmetic and merge inference resolve `long` and pointer-sized aliases from known PE/ELF/Mach-O data models, including Windows LLP64 typedefs; unknown raw formats stay conservative.
- 0.6.528: dynamic trace correlation includes memory-protection calls between observed writes and thread-control APIs, while retaining legacy sequence fields and heuristic labeling.
- 0.6.528: call-graph curves use fewer segments when zoomed out; large segment and file-size totals saturate safely, and ASAR extraction streams bounded chunks after validating archive ranges and output paths.
- 0.6.523: VEX scalar arithmetic, moves, conversions, comparisons, square roots, and AVX bitwise operations preserve non-destructive source operands; bounded ordered memory-write followed by remote-thread/API call sequences are highlighted and exported as heuristic evidence, not proof of successful behavior.
- Structured dynamic-trace JSON now carries a bounded list of LLDB stop/exit events alongside instruction records.
- 0.6.519: JSON trace records now list stable IDs for runtime events at that step; trace JSON, copied event JSON, event TSV, and the event panel all carry the same IDs. Inline trace badges show severity as text as well as color.
- 0.6.519: process triage recognizes the generic `system` API by exact name, preventing unrelated API names such as `GetSystemTime` from being mislabeled as process execution.
- 0.6.520: PE global data imports retain PDB type spellings; direct struct/union globals expose member names and validated pointer-member xrefs.
- 0.6.520: scripts can query PDB global data types with `type_at()` and inspect imported CodeView layouts with `types()`; CLI analysis JSON emits a `pdb_global_data_types` record list.
- 0.6.520: PDB inline primitive, scalar, pointer, and qualified global types contribute to data-width and pointer classification.
- 0.6.520: PDB global types seed pseudocode type inference, allowing local assignments and dereferences to inherit global pointer and record types.
- 0.6.520: dynamic summaries distinguish Registry status calls, registration atoms/handles, and BOOL APIs by their return conventions.
- 0.6.520: dynamic return summaries recognize Unix descriptor, `mmap`, allocation, process-creation, I/O byte-count, and zero-status conventions after step-over.
- 0.6.521: recover simple MSVC PE vftable class names from validated x86/x64 RTTI structures.
- 0.6.521: store unexplored bytes as compact listing ranges; materialize aligned rows on demand and expose display-row counts separately in CLI JSON.
- 0.6.521: search listing/value text over compact records, skipping virtual rows with no searchable text.
- 0.6.521: structure jump-table switches when all standalone cases return without a shared continuation.
- 0.6.521: add typed Windows process/thread/module enumeration and thread-control APIs, with static/dynamic triage categories.
- 0.6.521: symbolize Toolhelp snapshot flags, process/thread access rights, remote memory protections, remote-thread flags, and native information classes; describe BOOL, handle, and suspend-count outcomes.
- Trace JSON includes explicit event count and capacity fields so consumers can detect bounded-history truncation.
- The debugger shows the four most recent captured stop/exit events below the trace triage panel.
- Recent debug events can be copied as a compact runtime handoff.
- Debug-event history can be cleared independently from the instruction trace for a clean session handoff.
- The event panel shows its retained count against the bounded 512-event capacity.
- Hit-weighted signal counts weight each unique observed address once, avoiding double-counting repeated trace entries.
- A regression test protects the hit-weighted counting contract against future overcounting.
- The debugger triage panel summarizes observed signal frequency before the detailed trace rows.
- Dynamic-trace summaries show distinct flagged-function breadth separately from flagged addresses.
- Dynamic-trace summaries also show execution intensity separately from flagged-address breadth.
- Signal-frequency summaries can be copied directly for case notes and handoff.
- Signal-frequency summaries are ranked by count with deterministic alphabetical tie-breaking.
- A separate signal-intensity handoff copies hit-weighted counts for repeated behavior review.
- Dynamic trace annotations are indexed once per debugger frame, keeping full-trace review responsive at the 5,000-entry cap.
- The debugger includes a Triage only filter for quickly reviewing trace entries that match static heuristic signals.
- Structured dynamic-trace records now include the matching heuristic signal names, not only a boolean flag.
- Dynamic-trace JSON includes top-level entry and unique-address counts for downstream behavior metrics.
- Dynamic-trace JSON also reports the number of distinct heuristic-flagged addresses.
- Dynamic-trace JSON reports total heuristic matches separately from distinct flagged addresses.
- Dynamic-trace JSON includes a deduplicated top-level list of observed heuristic signal names.
- Dynamic-trace JSON also reports hot-address count and maximum address hit count for loop intensity analysis.
- The debugger can copy the deduplicated set of observed heuristic signal names for quick handoff.
- The debugger can also copy deduplicated flagged function names for a focused defensive handoff.
- Dynamic summaries separate repeated heuristic hits from the number of distinct flagged addresses.
- Hot-address controls include resolved function names as well as addresses and hit counts.
- Hotspot lists can be copied as tab-separated function, address, and hit-count records.
- `search(query)` returns case-insensitive `{addr, kind, text}` matches across names, strings, comments, and generated pseudocode.
- `function_at(addr)` resolves an address to its containing recovered function record.
- Compare two program versions by function shape and name.
- Import exported Lens JSON databases with annotations, data definitions and applied-type references restored.
- Exported/imported JSON databases also preserve user-authored prototypes used by the decompiler.
- Lens JSON exports carry schema version 2 and preserve names, types, prototypes, data definitions, tables, xrefs and annotations.

### Debug and exchange data

- Drive LLDB from the debugger window: launch or attach to a local PID, step, continue, pause, inspect registers, stack, backtrace and 128-byte memory windows, set conditional or requested hardware breakpoints, add aligned 1/2/4/8-byte data watchpoints for reads/writes, evaluate expression watches, and use the command console. Restart a target after exit. Trace 100 or 1,000 instructions by single-stepping and recording each executed PC; traces are capped at 5,000 addresses. The trace view resolves recent PCs to static function names and marks entries that match known analyst-triage signals.
- The native Linux x86_64 debugger can read up to 128 bytes from a user-entered address while the target is paused, with hex/ASCII display and byte copying. The address defaults to RIP when register state is available; other native host architectures still lack a native memory view.
- Runtime trace review identifies observed transitions from direct or indirect call instructions into known functions, highlights transitions that match static behavior signals, and exports their step number and caller/callee addresses. Runtime events include the corresponding one-based trace step when recorded during tracing; JSON retains the zero-based `trace_step` for exact joins. The 0.6.529 source batch adds argument-register capture for ARM32/Thumb, RISC-V, MIPS, and PowerPC alongside x64/AArch64, plus ordered network-to-process and network-to-runtime-code-loading correlations. Sequence output carries ordered APIs, trace steps, call-site addresses, and a possible-truncation flag; it remains heuristic evidence. It also correlates bounded write-API activity with later process launch or runtime code loading; this does not prove that a file was written or that the write caused execution. Stepping over supported write APIs records raw return values and convention-specific hints: Windows BOOL plus byte-count output, NTSTATUS plus IO_STATUS_BLOCK/output count, POSIX byte counts, and stdio element counts. These summaries describe reported results and do not prove disk activity. Step over a watched API call to record its ABI return register when its prototype is non-void; Lens records the result only when execution stops at that instruction's validated next address. Return summaries preserve raw results and label supported BOOL, status, HRESULT, wait, descriptor, byte-count, module-handle, and symbol-address conventions. These labels describe reported outcomes, not proof of the underlying system effect. An opt-in string preview reads at most four prototype-marked pointers per event: 96 bytes for narrow strings or 192 bytes for Windows UTF-16. Runtime event categories include process, filesystem, registry, persistence, memory, process injection, network, runtime code loading, anti-debugging, sandbox, credential-store, and cryptography activity; these can be filtered and exported. The 0.6.529 batch expands process-injection labels to Linux `process_vm_writev`, macOS `mach_vm_*`/`task_*_for_pid`, and remote-thread APIs, while read-only cross-process memory APIs remain in the memory category. RISC-V pseudocode lifts swap/add/XOR/AND/OR and signed/unsigned min/max atomic read/modify/write instructions for 32-bit and 64-bit memory widths while preserving the loaded old value in the destination register.
- Built-in prototypes now cover WinHTTP and WinINet request/download flows, Windows service installation/control/status and driver loading, Unicode registry enumeration/read/write/delete calls, and Windows Credential Manager read/write/delete operations. These APIs feed network, persistence, registry, and credential-store triage; typed pointers expose their strings, buffers, handles, and output values in pseudocode and runtime review.
- Decompiler pointee recovery seeds from the current function prototype and carries pointer types through integer-offset arithmetic and conditional pointer selections before dereferencing.
- Dynamic and malware analysis are an explicit roadmap area: Lens is adding behavior-oriented trace triage, static capability clues, and explainable analyst signals. These signals are heuristics for review, not an automated malware verdict.
- Connect to a GDB remote server with `gdb-remote` for supported targets; startup validates host/port input, supports bracketed IPv6, and rejects invalid ports and process IDs before launching LLDB.
- Import names and notes from Lens JSON, IDA `.idc` or Ghidra `.py` scripts; Lens JSON restores import-slot and recovered-vtable names as well as functions, exports, analysis name/symbol records, recovered debug types/prototypes, scalar/pointer/string data records, pointer tables/vtables and RTTI-derived names, function records and entry hints, discovered strings, legacy import/export records, comments, types, patches, applied types, breakpoints, breakpoint conditions, variable renames, and prototypes. Analysis JSON exports round-trip the same analyst-state records, apply imported patches to the in-memory binary, reanalyze patched bytes, and report restored patch counts. Call/caller and switch adjacency are indexed during analysis, so graph expansion traverses bounded neighbors without rescanning function instructions or xrefs; graph edge drawing avoids per-frame point-vector allocations, layout is cached between frames, and caches are invalidated after analysis changes. Export IDC, Ghidra Python, JSON annotations, assembly listing, Graphviz call graph and map files.

## Keyboard shortcuts

| Key | Action |
| --- | --- |
| `G` | Go to an address or name |
| `N` | Rename |
| `;` | Add a note |
| `X` | Show cross-references |
| `Enter` | Follow a target |
| `Esc` | Go back |
| `Space` | Switch graph/code view |
| `P` | Make a function |
| `M` | Bookmark |
| `F2` | Toggle a breakpoint |
| `F5` | Show pseudocode |
| `Cmd/Ctrl+F` | Search |
| `Cmd/Ctrl+P` | Command palette |
| `Cmd/Ctrl+Z` / `Cmd/Ctrl+Shift+Z` | Undo / redo |

Bindings can be changed in Settings.

## Command line

```sh
cargo build --release
./target/release/lens [program-or-app]
```

Useful options:

```sh
lens program --report
lens program --decompile main
lens program --decompile all --lang rust
lens universal-binary --slice arm64 --report
lens raw.bin --arch arm64 --base 0x1000 --report
lens program --screenshot out.png --view graph --dark
lens program --report --extract ./asar-source
```

`--decompile` accepts `main`, `all`, a function name or an address. `--lang` accepts `c`, `rust`, `python`, `go` or `js`. Raw input also accepts `--big` for big-endian data. Other CLI tools include `--learn-sigs`, `--sigs`, `--run-script`, `--patch ADDR:HEX --save FILE`, and `--report --extract DIR` for detected Electron archives. Use `--json` with a file to emit a stable `lens.analysis.v1` machine-readable analysis summary containing format, architecture, entry point, image slice/base, aggregate counts, per-function boundaries/calls/normalized callers/callees/no-return/thunk records with names, kinds, mapped segments, symbol provenance, incoming references, conservative tail-call edges and tail-call no-return propagation with regression coverage, shared-decompiler pseudocode records with matching metadata and line counts, compact per-instruction flow and operand-reference records, classified listing-line records, basic-block boundaries and typed successor edges, explicit function-level call edges and exact direct/indirect call-site records, entry-point records including sorted/deduplicated loader hints, a unified name stream, recovered switch-table records with references and aligned `case_indices`, typed xref records, discovered string records with incoming references, mapped segment records, import/export records with incoming references, imported-library records with symbol lists, inferred data records with incoming references, top-level non-pointer array records that round-trip through database import, recovered pointer-table/vtable records with incoming references, recovered debug type layouts and prototypes, named internal symbol records, hashes, and loader notes. CLI function records now include stable normalized caller/callee arrays; desktop JSON database exports carry the same identifier in `schema_id` while retaining their legacy numeric `schema` field.

## Build and release

Lens uses stable Rust and Cargo. Build locally with `cargo build --release`. The checked-in release workflow currently packages **macOS Apple Silicon** builds; it does not publish Intel Mac or Windows installers.

Release versions use `x.y.z`: `x` is a themed major release, `y` is a monthly feature release, and `z` is a fixes/QoL release. Mathematical codenames are recorded in `RELEASE_NOTES.md`, shown in Lens under Help > What's New, included in GitHub releases, and archived on the [public version history](https://ker0s3ner.github.io/Lens/releases.html). The planned first full release is `1.0.0 — Stokes`.

## Current limitations

- Analysis completeness and pseudocode quality vary substantially by architecture and compiler. The pseudocode is a best-effort lift, not source recovery or a correctness proof.
- Switch recovery covers x86, ARM32, ARM64, Thumb TBB/TBH, RISC-V, MIPS and PowerPC patterns, including validated absolute and relative-offset tables where recognized, but remains conservative. Forwarding thunks and indirect calls through import slots contribute call-graph edges. Vtable/RTTI, Objective-C selector, and Swift symbol/reflection metadata recovery are implemented heuristically; broad data-versus-code typing is not. Relocatable ELF inputs apply common x86/x64, AArch64, ARM, RISC-V, 68k, MIPS, and PowerPC static relocations but do not synthesize linker GOT/PLT entries or resolve every architecture's compound relocations.
- The type parser is intentionally limited. It supports anonymous typedef records/enums, simple integer bitfields, callback fields, nested function-pointer declarations and function-pointer typedef aliases, but not compiler-specific bitfield ABI layouts. Supported DWARF bitfields and callback signatures are imported; unsupported member-location expressions are skipped instead of assigned guessed offsets.
- Debugging depends on LLDB; Lens does not yet have its own native debug engine. Hardware breakpoints depend on target support. Instruction tracing uses repeated single-step operations, so it is slower than processor trace facilities and stops at the selected instruction limit; captured traces can be exported with step indexes and addresses. Runtime events captured during a trace are shown inline at their matching step, colored by severity, with a tooltip and navigation to the event address. Process attach and GDB remote connection are available through LLDB. Multi-file projects expose their binaries as switchable inspector entries and preserve relative paths when moved.
- Files are still read fully into memory, then loading and analysis run on a background thread. After compact unexplored listing ranges, GitHub Actions analyzed a 104,865,792-byte sparse ELF with a 100 MiB file-backed segment plus 128 MiB of virtual zero-fill in 3.578 seconds at 213.35 MiB peak RSS (120-second, 384-MiB limits). The earlier 134,225,920-byte fixture completed in 2.520 seconds at 267.77 MiB peak RSS. These are synthetic measurements; incremental analysis/listing, explicit application memory limits, and broader real-binary measurements remain future work.
- `scripts/smoke-corpus.sh` runs the headless `--report` path against representative executable files found on the host, providing a repeatable loader/analysis smoke check without committing platform binaries.
- `scripts/golden-analysis.sh` runs deterministic raw x64, ARM32, Thumb, ARM64, RISC-V 64, PowerPC 64, and MIPS32 JSON fixtures with exact schema, entry metadata, and record-shape assertions; the smoke script runs it after the host corpus.
- The GitHub Pages release archive is at `docs/releases.html`; the current build's readable What's New page is `docs/whats-new.html`.
- GitHub release automation runs both `cargo test --locked` and the smoke corpus before packaging or publishing a release.
- Enum-aware decompiler behavior has direct regression coverage for call arguments, returns, conditions, switch cases, and transparent casts.
- PDB type recovery is intentionally conservative: primitive, pointer, modifier, procedure and argument-list records can contribute prototypes; CodeView enum, struct/union, and simple C++ class/interface records import named members/layouts, including split field-list continuations, supported callback fields, nested record sizes, enum storage widths, bitfield positions/widths, fixed arrays of scalars, pointers, structs, unions, enums, and nested arrays, plus const/volatile qualifiers. PDB array sizing uses the PE target's pointer width and recognizes Windows wide-character element sizes; members extending outside their record are rejected. Inheritance, virtual layouts, and other unsupported records are skipped without exposing partial class types. CodeView procedures marked never-returning terminate both PE control-flow analysis and pseudocode call lifting, with exact-name regression coverage. 0.6.520: PDB global type spellings appear in the Data list and address comments; direct struct/union globals expose validated field names and pointer-member xrefs.
- eBPF support is limited to static ELF analysis, common instruction lifting, two ELF relocation forms, and supported base `.BTF` type/global-data import; CO-RE relocations, `.BTF.ext`, split BTF, verifier behavior, and kernel runtime debugging are not implemented. Java, .NET, DEX/APK, WebAssembly, firmware, and the other additional processor families listed in the roadmap remain unsupported as native analysis targets.

See [ROADMAP.md](ROADMAP.md) for planned work and [MECHANICS.md](MECHANICS.md) for naming and analysis rules.
