## Current release: 2.0.0 — Cauchy

Cauchy expands type recovery, decompilation and live agent interaction. The provisional source based feature estimate is 61.92%; see [the audit](docs/parity-audit.md).

## Previous release: 1.1.2 — Stokes

Lens 1.1.2 turns the assistant into a docked side panel that can work with the open program, and fixes copying to the clipboard. The last complete source-based IDA estimate remains 55.4% through 1.1.0 (approximate 51.4–59.4% uncertainty range); later changes have not been rescored.

## Published release: 1.1.1 — Stokes

Live process activity views, exact-trace overlays, and writable MCP annotation tools. [Release](https://github.com/ker0s3ner/Lens/releases/tag/v1.1.1).

## Published release: 1.1.0 — Stokes

The 1.1.0 release adds a local read-only MCP server, signed-in Claude Code/Codex CLI connections, processor and decompiler improvements, and quality-of-life fixes. GitHub Actions run [47526280926](https://github.com/ker0s3ner/Lens/actions/runs/47526280926) passed the release gates and published the [Apple Silicon artifact](https://github.com/ker0s3ner/Lens/releases/download/v1.1.0/Lens-macos-arm64.zip) (SHA-256 `43f114fd6678abe053fe9607eedcf1f625de6444e1c1ef5b34fba9670fca46a7`). The source-based 1.1.0 estimate is 55.4% (approximate 51.4–59.4% range); this is a feature-coverage estimate, not runtime equivalence.

## Unreleased work: live process analysis

The debugger can now discover running processes whose executable name matches the open binary and, on macOS, monitor a selected running process without LLDB attach or refresh samples for local LLDB targets while they run. Lens checks that the report path matches the open Mach-O image, parses `sample` call-graph counters after their tree markers, translates sampled frame addresses through the runtime load address, accumulates bounded inclusive hits by function and frame address, marks sampled PCs on matching assembly rows with recent 16-window sparklines, retains the latest 60 sample windows of bounded hot PCs, functions, and frame pairs, shows activity sparklines, supports navigation to disassembly, and exports retained functions, frames, sampled adjacent-frame relationships, windows, and the last report to JSON. The latest bounded profile is saved by exact executable path and file size and restored when reopening that binary; a PID is never restored and sampling remains opt-in. Adjacent frames are reported only from unambiguous same-image tree rows and do not prove direct calls; caller frames may be return sites. The result remains statistical evidence, not complete instruction coverage or a full execution trace. Armagetron Advanced is installed and its main executable runs as x86_64 under Rosetta. End-to-end validation against an active local match succeeded: Lens found PID 50104, gathered 17 one-second windows, displayed changing hits for `uMenu::OnEnter`, `SDL_main`, `own_game`, `sg_EnterGame`, and `GameLoop`, and navigated to `GameLoop` disassembly. A separate Lens process reopened the saved 69-window profile with sampling stopped, and sampled PCs were visible as heat marks on corresponding `GameLoop` instruction rows. The new relationship view was also exercised against the live match; it showed `own_game → sg_EnterGame` and `sg_EnterGame → sg_EnterGameCore`, and the saved profile now contains 14 bounded sampled relationships across 76 total windows. Per-window edge hits now feed a 60-window activity timeline alongside the cumulative relationships. The live debugger panel now scrolls and resizes so its activity history is reachable. Per-window instruction hits now retain up to 32 hot PCs alongside function and frame-pair hits; the clickable instruction timeline was visually verified and navigated to `uMenu::OnEnter` disassembly. A fresh capture advanced the profile from 99 to 117 windows before sampling was stopped. The saved rolling 60-window profile contains 144 per-window instruction records across 18 new windows. The assembly listing now renders a 16-window activity sparkline on retained hot instruction rows; this was visually checked on `uMenu::OnEnter` while fresh Armagetron samples were being collected. Sampling stopped at 122 total windows. The saved rolling 60-window profile contains 184 per-window instruction records across 23 windows. The sample-window scrubber was then verified at both 22/60 and 57/60: it updates the selected window’s PC list, navigates to a selected instruction, and highlights that window’s PCs in the assembly listing. Older pre-feature windows remain readable and report when they have no mapped PCs. These remain statistical samples, not instruction coverage. The parser now preserves the `Thread_*` label around each mapped stack, and the timeline separates thread/function activity. Armagetron validation displayed `Thread_7423983` with `uMenu::OnEnter`, `SDL_main`, `own_game`, `sg_EnterGame`, and `GameLoop`; the stopped profile reached 135 total windows with 104 retained per-window thread records across 13 windows. The per-window assembly list was widened from eight to 32 retained PCs, and per-window thread/function activity from eight to 32 entries, so more active instructions and thread routines survive each bounded one-second sample; JSON exports declare both caps. The function timeline now retains 32 hot functions per window, and the Call graph view shades nodes using inclusive hits from the currently selected one-second window; it does not overlay sampled adjacency as direct-call edges. The rebuilt Lens was reopened on a fresh Armagetron match: the selected one-second graph window visibly highlighted `GameLoop` at 65 hits and `sg_EnterGameCore` at 67 hits. Sampling was stopped after validation; the profile advanced to 167 total windows after the in-flight window completed. The function Graph view also consumes the selected window’s sampled PCs: it shades the containing basic blocks and instruction rows, shows per-PC hit counts, and explains that these are statistical observations. In the restored Armagetron profile, `GameLoop` visibly marked `push rbp` with 4 hits. Pseudocode lines now retain optional source-PC provenance through the language renderer. The pseudocode view highlights only lines with a preserved machine instruction address, so generated function headers and local declarations do not inherit runtime activity from the entry PC. This implementation builds successfully; the fresh UI session could not load the binary for visual confirmation. The sample parser now also retains up to 32 per-thread stack symbols from non-main images in each window, persists them across profile reopen, shows them alongside selected/latest window activity, adds per-symbol activity sparklines across retained windows, omits unresolved `???` and `<unknown binary>` entries that would crowd out named images, and includes them in both JSON export paths. This exposes activity in loaded game libraries without presenting those symbols as mapped assembly. The saved Armagetron report contained 256 call-graph rows outside the main image in its bounded report text, motivating this view. The filter was visually verified in a fresh live capture and after reopening the older 158-window profile: named `AppKit`, `CoreFoundation`, and `libSDL2-2.0.0.dylib` frames appear, while unresolved legacy rows no longer lead the retained-window timeline. This addition builds successfully; the 55.4% published parity estimate is unchanged pending a broader audit. Cross-image stack relationships now prioritize adjacent observed frames across the game/library boundary, with selected-window activity, rolling timelines, and JSON export; these are statistical adjacency observations, not direct-call proof. A fresh Armagetron capture now displays `GameLoop → usleep` and `su_GetSDLInput → SDL_PollEvent` alongside AppKit-to-game transitions; hot-path tree markers were recovered from sample-count columns. Sampling stopped at 251 retained windows. Clicking the live `su_GetSDLInput → SDL_PollEvent` edge opened `su_GetSDLInput` in Lens disassembly; a fresh verification stopped at 281 windows.

LLDB's instruction stepping and stop trace now feed exact recorded-PC visit counts into the assembly listing, shade matching rows and blocks in the function graph, and highlight pseudocode statements only when they retain that instruction address. This is separate from statistical sample heat and does not represent every instruction executed during unrestricted gameplay.

## Unreleased work: MCP annotations

Lens's local MCP server now exposes `lens_rename_function`, `lens_set_comment`, `lens_add_type`, and `lens_apply_type` as explicit writable tools. They persist only per-binary Lens annotations, preserve the executable bytes, validate addresses and bounded C declarations, and return write errors. Existing analysis tools remain read-only. These are agent workflows for editing the local database model; the 55.4% published baseline has not been recalculated.

Previous candidate: **Lens 0.6.561 — Fourier** adds typed access-token/privilege APIs, static security-import evidence, and bounded runtime correlation with process creation. GitHub Actions run [46321607022](https://github.com/ker0s3ner/Lens/actions/runs/46321607022) passed unit, smoke, golden-analysis, and Apple Silicon packaging; publication was skipped on draft PR #26. Its source-based cumulative estimate is 50.3% (approximate 46.8–53.8% uncertainty); runtime equivalence remains unverified.

Previous candidate: **Lens 0.6.559 — Fourier** adds per-section entropy evidence. GitHub Actions run [46315216079](https://github.com/ker0s3ner/Lens/actions/runs/46315216079) passed unit, smoke, golden-analysis, and Apple Silicon packaging; release publication was skipped on the draft PR. Its source-based weighted estimate is 50.2% (approximate 46.7–53.7% uncertainty); runtime equivalence remains unverified.

## Earlier candidate: 0.6.559 — Fourier

Per-section entropy now uses evenly spaced samples capped at 64 KiB per file-backed section; measurements retain section addresses, file offsets, backed-byte counts, and executable/writable flags. The overview provides bounded rows and direct navigation, while static triage distinguishes high-entropy data, executable, and writable-executable sections as probabilistic clues. CLI reports and JSON include the measurements. The candidate records 16 app-facing changes; analysis stops after 128 eligible sections in [its release notes](docs/release-0.6.559.html). GitHub Actions run [46315216079](https://github.com/ker0s3ner/Lens/actions/runs/46315216079) passed unit, smoke, golden-analysis, and Apple Silicon packaging; release publication was skipped on draft PR #26. No local build, installation, or runtime sample validation was performed. The source-based re-audit estimates **50.2%** weighted capability (approximate 46.7–53.7% uncertainty); runtime equivalence remains unverified.


## Earlier candidate: 0.6.558 — Fourier

0.6.558 batches dense call-graph drawing, makes symbol rendering resilient to demangler panics, and extends defensive triage with bounded read → crypto → file-mutation correlation plus static crypto/file capability clues. The trace sequence is heuristic: generic reads may target non-file handles, and ordering does not establish a shared file, successful encryption, or malicious intent. It has 26 app-facing changes in [the release notes](docs/release-0.6.558.html). GitHub Actions run <a href="https://github.com/ker0s3ner/Lens/actions/runs/46310328236">46310328236 passed</a>; release publication was skipped on the draft PR. No local build or installation was performed. The source-based re-audit estimates **50.1%** weighted capability (approximate uncertainty range **46.6–53.6%**); this provisionally crosses the 50% feature-coverage target but does not establish runtime equivalence.

Previous candidate: **Lens 0.6.557 — Fourier** extends successful step-over output capture to remote-debugger BOOL results and process/thread exit codes, and interprets supported NT process debug values. GitHub Actions run [46306724019](https://github.com/ker0s3ner/Lens/actions/runs/46306724019) passed unit, smoke, golden-analysis, and Apple Silicon packaging; release publication was skipped on the draft PR. Its source-based parity re-audit estimates 49.9% (approximate 46.4–53.4% uncertainty), below the 50% target.

## Earlier candidate: 0.6.554 — Fourier

Lens recognizes ELF machine type `EM_BPF` and routes eBPF code through Capstone and the existing control-flow pipeline. The candidate resolves signed BPF jump offsets, distinguishes and names 20 stable Linux helper IDs with typed calls, applies the two common code/data relocation forms for supported ELF objects, models `r0`–`r10` and the BPF calling convention, and lifts `lddw`, common ALU instructions, signed/unsigned min/max and endian conversions, comparisons, and byte-to-doubleword memory operations. File-backed data string discovery validates UTF-8, decodes UTF-16 in target byte order including surrogate pairs, and bounds stored strings. Struct fields with fixed multidimensional arrays now recover each dimension index from checked byte offsets, including nested struct elements. User-defined C records now accept standard trailing flexible-array members with correct aligned offsets and no fabricated array extent. Typed pointers to fixed arrays also recover nested variable subscripts from compiler-scaled row-major address terms. Parsed ELF, PE, and Mach-O sections now read directly from a shared source image; edited sections materialize on write. The GitHub large-file gate analyzed a 104,865,792-byte synthetic ELF with 128 MiB zero-fill in 4.624 seconds at 212.57 MiB peak RSS (384 MiB gate limit). This is one Linux synthetic workload, not a broad performance guarantee. Opt-in local-launch watched API traces can capture up to 64 bytes from selected file, process-memory, registry, and network write buffers and retain them with event/JSON/TSV evidence; this is call-entry input data, not proof of a successful write. The debugger sets aligned 1/2/4/8-byte read, write, or read/write data watchpoints through LLDB. Header-tested C-style `for` recovery can combine multiple constant induction-variable initializers and preserve unrelated preheader setup. Multiple unconditional back-edge blocks now share one C-style increment when every latch has the same safe updates; conditional exits and other latch patterns keep conservative loop output. Import-based malware triage signals link to bounded, clickable static API callsites and their containing functions; lookup covers direct calls and resolved import slots, normalizes common platform symbol decoration, and is prepared during background analysis. AAPCS64 prototype-backed floating-point parameters and returns use v0–v7 (then stack), independently of x0–x7 integer/pointer parameters; vector registers are invalidated conservatively across calls because the lifter does not track preserved low lanes. Hard-float AAPCS32 metadata selects supported scalar VFP argument/return locations. It maps supported DWARF register and frame-pointer-based stack locals into pseudocode and imports supported base `.BTF` function prototypes, integer aliases, typedefs, struct/union layouts, enums, and mapped global-variable types. Unknown helpers/instructions, unsupported BTF forms, malformed string encodings, and unresolved external/map relocations remain conservative. CO-RE relocations, `.BTF.ext`, split BTF, CFA-only/moving stack locations, kernel verifier semantics, and live kernel debugging remain out of scope. The candidate estimate is 49.5% (46.0–53.0% approximate uncertainty); 50% remains unmet.

Published update: **Lens 0.6.553 — Fourier** recovers conditional values at direct two-arm CFG merges from safe pure expressions as well as constants. GitHub Actions passed unit, smoke-corpus, golden-analysis, tag/version, and Apple Silicon release gates. Artifact SHA-256: 1472093a97b430def4d499979268e2219d4eacf54a32a78d9768d36831f60f02. No local app build or installation was performed. The incremental source estimate through 0.6.553 is **48.0%** weighted IDA Pro capability (approximate uncertainty range 44.5–51.5%). The 50% target remains unmet.

## Published release: 0.6.553 — Fourier

Safe two-arm CFG merges now recover conditional values from pure expressions, not just literal constants. Lens substitutes a C-style conditional only when both branch expressions and the original condition read variables that neither arm changes. Variables used by the branch condition and incoming expressions must remain unchanged across both arms; calls, memory reads, loops, and irregular control flow retain their conservative representations. GitHub Actions passed all release gates. Artifact SHA-256: `1472093a97b430def4d499979268e2219d4eacf54a32a78d9768d36831f60f02`. No local app build or installation was performed. Incremental parity estimate: 48.0% (approximate uncertainty range 44.5–51.5%); 50% remains unmet.

Published update: **Lens 0.6.552 — Fourier** recovers differing branch constants as C-style conditional expressions at safe two-arm CFG merges. GitHub Actions passed unit, smoke-corpus, golden-analysis, tag/version, and Apple Silicon release gates. Artifact SHA-256: 597c7e8fc6d48faf163053953fe89d70d781463c943219c7025fb496c6b740f7. No local app build or installation was performed. The incremental source estimate through 0.6.552 is **47.8%** weighted IDA Pro capability (approximate uncertainty range 44.3–51.3%). The 50% target remains unmet.

## Published release: 0.6.552 — Fourier

The decompiler now recovers differing constant values assigned on both sides of a direct conditional diamond and substitutes a C-style conditional expression at the merge. This produces a readable merged value while rejecting loop edges, extra predecessors, reassignment barriers, and conditions changed by either arm. The decompiler keeps the branch condition's taken/fallthrough ordering, folds constant expressions, and preserves conservative fallbacks for side effects, changed conditions, assignments, loops, and non-diamond control flow. GitHub Actions passed all release gates. Artifact SHA-256: `597c7e8fc6d48faf163053953fe89d70d781463c943219c7025fb496c6b740f7`. No local app build or installation was performed. Incremental parity estimate: 47.8% (approximate uncertainty range 44.3–51.3%); 50% remains unmet.

Published update: **Lens 0.6.551 — Fourier** imports supported frame-relative and register-resident local names/types from adjacent PDBs into x86/x64 pseudocode. GitHub Actions passed unit, smoke-corpus, golden-analysis, tag/version, Apple Silicon release, analysis-regression, and large-file performance gates. Artifact SHA-256: f2d6920564a89acbde470645160b82dd28a1e7ed77c455c58f4ffc404afaf35d. No local app build or installation was performed. The incremental source estimate through 0.6.551 is **47.6%** weighted IDA Pro capability (approximate uncertainty range 44.1–51.1%). The 50% target remains unmet.

## Published release: 0.6.551 — Fourier

PE files with an adjacent PDB now import supported frame-relative and register-resident x86/x64 local names and types into pseudocode. Local records are associated with their containing procedure and use the existing conservative storage-conflict handling. Procedure-scoped names are retained only for supported EBP/RBP-relative or mapped x86/x64 GPR/XMM locations; ambiguous storage keeps conservative declarations. GitHub Actions passed all release gates. Artifact SHA-256: `f2d6920564a89acbde470645160b82dd28a1e7ed77c455c58f4ffc404afaf35d`. No local app build or installation was performed. Incremental parity estimate: 47.6% (approximate uncertainty range 44.1–51.1%); the 50% target remains unmet.

Published update: **Lens 0.6.550 — Fourier** imports supported stack and x86 register locals from bounded DWARF location lists. GitHub Actions passed unit, smoke-corpus, golden-analysis, tag/version, Apple Silicon release, analysis-regression, and large-file performance gates. Artifact SHA-256: a9302b42e325a160c90bb2e809e25e1e734cd164458a48871caf9f4f140b38bf. No local app build or installation was performed. The incremental source estimate through 0.6.550 is **47.4%** weighted IDA Pro capability (approximate uncertainty range 43.9–50.9%). The 50% target remains unmet.

## Published release: 0.6.550 — Fourier

DWARF local recovery reads supported stack and x86 register locations from bounded legacy and DWARF 5 location lists. Lens imports local names/types when supported ranges agree on storage, maps x86/i386 GPR and XMM registers, and keeps conservative fallbacks for conflicting or unsupported expressions. GitHub Actions passed all release gates. Artifact SHA-256: `a9302b42e325a160c90bb2e809e25e1e734cd164458a48871caf9f4f140b38bf`. No local app build or installation was performed. Incremental parity estimate: 47.4% (approximate uncertainty range 43.9–50.9%); the 50% target remains unmet.

## Published release: 0.6.549 — Fourier

Optimized DWARF concrete entries now inherit omitted function names, return types, parameter names/types, local names/types, and frame bases from same-compilation-unit abstract origins or specifications. Direct attributes take precedence. Reference traversal is bounded; unsupported cross-unit, malformed, or cyclic references retain conservative fallbacks. GitHub Actions passed all release gates. Artifact SHA-256: `f9fbb5cc8b39b940804fb67cc01974dc2a102bfcdaffaf011dc6c05aff76d11c`. No local app build or installation was performed. Incremental parity estimate: 47.2% (approximate uncertainty range 43.7–50.7%); the 50% target remains unmet.

## Published release: 0.6.548 — Fourier

DWARF-backed x86 pseudocode now imports supported frame-based stack-local names and types, formats pointers and fixed arrays, and preserves conservative fallbacks for ambiguous, optimized-out, and reused-slot locations. GitHub Actions passed all release gates. Artifact SHA-256: `db0af719348aa1a5eed0c4b184d648dbbbd74f62e1a761d3d8b591636b8de3db`. No local app build or installation was performed. The incremental source estimate at 0.6.548 was 47.1% (approximate uncertainty range 43.6–50.6%); the 50% target remained unmet.

## Published release: 0.6.547 — Fourier

Mach-O analysis now recognizes typed Objective-C class, method, selector, ownership, and dyld APIs. Runtime traces label reflection separately from runtime code loading and normalize Mach-O's leading underscore when categorizing APIs. GitHub Actions passed all release gates. Artifact SHA-256: `394bdeadd6ca4b642c7f9a05ce233597a80a2e1e9a3cd0b3c669eb721014ef74`. No local app build or installation was performed. This release was not separately scored at publication; its conservative incremental impact is included in the current 48.0% estimate through 0.6.553.

## Published release: 0.6.546 — Fourier

Dense call graphs now cache curve geometry and bounds, preserve selected-function links when truncating, and use simplified edges below 55% zoom. GitHub Actions passed all release gates. Artifact SHA-256: `df02b1d79a31fcc8c8fdc6c3d9d6a752cfd255d54cf26777b53b4b1e1f9d6773`. No local app build or installation was performed. The weighted parity estimate remains 46.8% (43.2–50.2% uncertainty); this rendering optimization does not change the estimate.


## Published release: 0.6.545 — Fourier

Jump-table cases can now include linear multi-block bodies, safe fallthrough to the next case, terminal returns, and shared exits. External entries, overlaps, and unsupported control flow keep the goto fallback. GitHub Actions passed all release gates. Artifact SHA-256: `917949eb386316fc327085a3ea65b6f1fa20060f52dc1b5f556f4c9a1429225d`. No local app build or installation was performed. The manual source estimate is 46.8% (43.2–50.2% uncertainty); 50% remains unmet.

## Published release: 0.6.544 — Fourier

The decompiler now renders eligible header-tested counting loops as C-style `for` statements, moving only proven-safe initializers and ordered updates while retaining conservative fallbacks. GitHub Actions passed unit tests, the analysis smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release publication. Artifact SHA-256: `bfd81fcb104cb1a63c4b87fc7976970df8892f1c3ed2138958a017973b82bd73`. No local app build or installation was performed. The source-based estimate is 46.6% (43.0–50.0% uncertainty); the 50% target remains unmet.

## Published release: 0.6.543 — Fourier

Decompiler conditionals now retain compatible object-pointer qualifiers, and debugger watch evaluation and console history have explicit bounds. These changes improve typed pointer expressions while keeping long tracing sessions responsive. GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release publication. Artifact SHA-256: 4fdd000af6d2cba2c790f003875c1ae77c6d211f9423fafcfa0fdfd58bac88dd. No local app build or installation was performed. The manual source re-audit estimates 46.5% capability coverage (42.9–49.9% uncertainty); the 50% target remains unmet.

## Published release: 0.6.542 — Fourier

The loader checks ELF sections and load segments, PE raw sections, universal Mach-O slices, Mach-O fileset entries, data-in-code tables, and function-start ranges before use. It rejects overflowing, host-unrepresentable, or incomplete file extents; skips ELF load segments whose file size exceeds memory size; preserves valid zero-fill sections; and bounds repeated corruption notes. This prevents malformed or truncated metadata from being silently clipped and misrepresented as valid code/data. GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, version validation, Apple Silicon packaging, and release publication. Artifact SHA-256: `bbe3439766fc2dfd10ba168c79a2122f43a1a92a3f314ef07790703b0b28ce00`. No local app build or installation was performed. The 0.6.542 re-audit estimated 46.2% capability coverage (42.6–49.6% uncertainty); the 50% goal remained unmet.

## Published release: 0.6.541 — Fourier

Pseudocode recovers array subscripts from flattened pointer arithmetic, including scaled and shifted indexes, byte-array indexes, positive or negative aligned constant displacements, descending indexes, and element strides larger than 255 bytes. It requires a known pointee size and falls back to explicit dereferences for ambiguous or unaligned expressions. GitHub Actions passed all release gates. Artifact SHA-256: `7fe1dae7cc852623f76218e38f29e507408c162931aaef176e51a11927a41a1c`. No local app build or installation was performed. The re-audit through 0.6.541 estimates 46.1% capability coverage (uncertainty range 42.5–49.5%); the 50% goal remains open.

## Published release: 0.6.540 — Fourier

Decompiler type recovery applies integer promotions to unary arithmetic, recovers signed and unsigned 128-bit arithmetic and enum classes from declared value ranges, and recognizes fixed-width Windows/POSIX scalar aliases across arithmetic, prototypes, record layouts, and bitfields. GitHub Actions passed all release gates. Artifact SHA-256: `a17ded76e306d54e02e8440dfcfb88ac978ee45c6f87f4665b9bfb431ec8e78a`. No local app build or installation was performed. The audit available at 0.6.540 estimated 45.6% through 0.6.539; the later 0.6.541 re-audit estimates 46.1% (uncertainty range 42.5–49.5%).

## Published release: 0.6.539 — Fourier

This release recovers target-width `ptrdiff_t` for subtraction between pointers to compatible, known complete scalar, enum, struct, and union targets. It follows pointer aliases and cv qualifiers, while leaving void pointers, function pointers, incomplete records, and incompatible targets unresolved. CFG merge discovery now collects reaching assignments in one reverse pass shared by copy and constant propagation. GitHub Actions passed all release gates. Artifact SHA-256: `256f2f81b433d5bcfc6ec414553478561c8c4f4b60df4fa3bdd2fa73e5814774`. No local app build or installation was performed. The source audit estimates 45.6% weighted IDA Pro coverage; 50% remains unmet.

## Published release: 0.6.533 — Fourier

RISC-V FPR tracking and aliases now flow through scalar arithmetic, fused operations, comparisons, loads/stores, conversions, classification, bit moves, and selected Zfa operations. MIPS float register typing remains supported. Hard-float prototype argument placement, full helper semantics, and validation against compiler-generated RISC-V samples remain open roadmap items. No local app build or installation was performed.

## Published release: 0.6.534 — Fourier

This release reads ELF float-ABI flags and uses typed scalar signatures to map parameter, direct-call argument, and return registers. Homogeneous aggregates, stack-passed typed arguments, indirect-call prototype recovery, and a compiler-generated RISC-V validation corpus remained incomplete at this release. GitHub Actions passed all release gates. Artifact SHA-256: `3797ffc01ace9d754437cdaab2d7c80291a0292b816e56a1febbdf0dc629ec1a`. No local app build or installation was performed.

## Published release: 0.6.535 — Fourier

This release tracks SP-relative stack writes within a basic block, maps supported typed scalar overflow arguments and incoming parameters to aligned stack locations, and preserves prototype argument order across integer, floating-point, and stack locations for direct calls. Split multi-register values, aggregate flattening, stack setup across basic-block boundaries, and indirect-call prototypes remain unsupported. CI passed the release gates; artifact SHA-256: `87060b46b59fbd7cc6b140f7762226e3308115a6b884704e328587b9f0c8ed58`. No local app build or installation was performed.

## Published release: 0.6.536 — Fourier

This release adds call-site endpoints and ordered, clickable stages to dynamic behavior sequences, exposes captured call completion and return outcomes in JSON and debugger tooltips, and adds a tab-separated evidence handoff. It also keeps unrelated CFG blocks visible when structuring flat jump-table switches and refuses unsupported RISC-V scalar arguments wider than XLEN. GitHub Actions passed all release gates and published the Apple Silicon asset (SHA-256: `57f163ebf0a00fec7b9b3bb5824f2c2474fa20a85beeda00b73c9ad28c25f090`). The 44.2% score is still based on the 0.6.529 audit; this release has not been scored.


## Published release: 0.6.537 — Fourier

This release adds explainable static filesystem-permission and replacement clues, status-aware Windows/POSIX API outcomes, and bounded runtime sequences for network/file/process staging. It recognizes more platform-specific APIs and publishes the ordered call sites through existing debugger navigation and trace exports. The patterns are explicitly heuristic. GitHub Actions passed all release gates. Apple Silicon artifact SHA-256: `26b1504b78bd0ddbb719297b17a5746926b9c8d5f9d847a43a103021605b4a4c`. The parity score remains the provisional 44.2% review of 0.6.529; 0.6.530–0.6.537 are not scored.

## Active roadmap focus

The 1.1.0 source audit estimates 55.4% weighted IDA Pro feature coverage (approximate 51.4–59.4% uncertainty), provisionally meeting the 55% release target. Lens 1.1.0 — Stokes is published; practical parity and runtime equivalence remain unverified. The largest remaining gaps are mature decompiler/type reconstruction, processor breadth, debugger platform coverage, and broad real-binary validation.

Published 0.6.540 includes C integer promotions for unary operations; signed and unsigned 128-bit expression recovery; enum arithmetic classes selected from declared value ranges; and fixed-width Windows/POSIX aliases carried through decompiler arithmetic, prototypes, record layouts, and integer bitfields. The 50% parity goal remains open.

Published 0.6.541 recovers array indexes from nested pointer arithmetic, scaled variables, and aligned byte displacements, while keeping ambiguous and unaligned cases as explicit dereferences.

DWARF typedef records now import their names and target sizes into the Types database, including fixed array aliases. Array size and element alignment resolve through alias chains so fields using a debug typedef retain navigable layouts.

DWARF variant parts with complete fieldless variants and explicit numeric discriminants now import as enum layouts. Payload-bearing, ranged, or incomplete variants remain outside the imported enum representation.

Dynamic sequence matching now normalizes module-qualified and import-decorated API names and includes section map/unmap, thread-context, and resume operations in targeted-process-control highlighting. Matches remain heuristic and do not prove API success or shared process identity.

ARM-state inline `add pc, pc, index, lsl #2` switch slots now resolve validated direct branch stubs to their real case destinations, reducing artificial trampoline blocks in the CFG.

LLDB target-exit and launch/resume-error transitions now discard queued target commands and pending step-over/trace state instead of running stale stop-context reads after termination.

The C-like type parser now retains unnamed nonzero-width integer bitfields as storage padding, and layout-based decompiler member recovery skips those unnamed fields.

The type inspector labels anonymous bitfield rows as `<unnamed>`; flattened nested layouts no longer produce empty or trailing-dot member paths.

GCC field-level `__attribute__((packed))` and `__attribute__((__packed__))` now lower alignment only for that member; record-level packed attributes continue to cap every member's alignment.

Call-graph expansion now examines at most 128 switch tables per function and marks the graph truncated when further tables are left out.

Dynamic traces now correlate bounded service creation/reconfiguration and startup API sequences, optionally including service-manager open, as heuristic persistence evidence without claiming success or shared handle identity.

Dynamic traces also correlate registry key open/create followed by value-write APIs as review context; key and value arguments are not captured by this sequence record, so it does not identify a persistence location.

User-defined C layouts now use the loaded PE/LP64 ABI to size `long`/`long int` and pointer-width typedefs, and retain record alignment and long width through aliases, nested layouts, debug types, and annotation serialization.

The same target layout metadata sizes Windows `wchar_t` at two bytes and ELF/Mach-O `wchar_t` at four bytes; raw binaries keep the legacy two-byte assumption because their operating-system ABI is unknown.

Release update: **Lens 0.6.528 — Fourier** adds target-ABI scalar recovery, bounded memory-protection-call correlation in dynamic injection traces, zoom-adaptive call-graph curves, and streaming, range-validated ASAR extraction. GitHub Actions passed unit, smoke-corpus, golden-analysis, version, Apple Silicon packaging, and large-file gates. Its 104,865,792-byte synthetic ELF completed in 4.474 s at 212.74 MiB peak RSS; artifact SHA-256: `1a35ed2b6c9d8192a4e83580ab2718c40121ae0a35f7c2783d2174699d20ab85`. No local app build or installation was performed. The last full weighted score remains 41.8% at 0.6.514; builds 0.6.515–0.6.528 remain unscored and 50% remains unmet.

Release update: **Lens 0.6.527 — Fourier** adds Linux native single-PID/TID attach with ptrace-policy guidance and executable-path labels. Dynamic trace review now identifies bounded remote allocation → memory-write → thread-control sequences, exports the full API order, and retains the existing two-call fallback. GitHub Actions passed macOS unit, smoke, golden-analysis, and packaging gates plus the Ubuntu optimized build and 100 MiB file-backed/128 MiB zero-fill gate (3.578 s, 213.35 MiB peak RSS). Artifact SHA-256: `448d6cb3719093f03b82ffbd29d56a7e9986b9fa68fd39e5bbbc4f542976e6c8`. No local app build or installation was performed. The last full weighted score remains 41.8% at 0.6.514; builds 0.6.515–0.6.527 remain unscored and 50% remains unmet.

Release update: **Lens 0.6.526 — Fourier** adds isolated native macOS process attach with pause/resume, counted stepping, signal forwarding, detach and separate termination. Decompiler arithmetic, merge paths and assignments now apply known integer promotions and signedness while rejecting ambiguous pointer/integer and platform-dependent conversions. GitHub Actions passed unit tests, smoke corpus, golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `51ad37c113d5bb387fcb834ef6925ce40dbab8c52b03cd8e755bfe9c9028fac3`. No local app build or installation was performed. The last full weighted score remains 41.8% at 0.6.514; builds 0.6.515–0.6.526 remain unscored and 50% remains unmet.

Release update: **Lens 0.6.525 — Fourier** improves decompiler type recovery through compatible scalar arithmetic, pointer offsets, unary operators, and comparison results. GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `e3395f61f84b96b1b0fc6fafc75f7164d490e42a3f2fc592da798d5708e99f51`. No local app build or installation was performed. Builds 0.6.515–0.6.525 remain unscored; 50% remains unmet.

Release update: **Lens 0.6.524 — Fourier** adds counted asynchronous native-debugger stepping and bounded interactive stdin. GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `8766eb6eddf4d6eca0e99fab05e922e566ebc2664e5b496a4d1869106536f4fe`. No local app build or installation was performed. The last full weighted audit remains 41.8% at 0.6.514; builds 0.6.515–0.6.524 remain unscored and 50% remains unmet.

Release update: **Lens 0.6.523 — Fourier** expands VEX scalar and AVX bitwise pseudocode and adds ordered runtime behavior-sequence highlighting. GitHub Actions passed unit tests, the analysis smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `b1abc599c63df2215e98c332a9bfdc951973ac19770cf84b55985ae5a2a33247`. The last full weighted audit remains 41.8% at 0.6.514; builds 0.6.515–0.6.523 remain unscored and the 50% target remains unmet.

Release update: **Lens 0.6.522 — Fourier** improves treemap scaling and corrects cross-architecture unsigned pseudocode, RV64 word semantics, and non-destructive VEX arithmetic inputs. GitHub Actions passed unit tests, the analysis smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `237eaca6a61f9ebd727b401ea55047c4d9a3a0c71e4ed1ea1cb7f4c4f1c68b00`. The last full weighted audit remains 41.8% at 0.6.514; 0.6.515–0.6.523 remain unscored and the 50% target remains unverified and unmet.


Latest published GitHub release: **Lens 1.1.0 — Stokes**. GitHub Actions run [47526280926](https://github.com/ker0s3ner/Lens/actions/runs/47526280926) passed the release gates and published the Apple Silicon package (SHA-256 `43f114fd6678abe053fe9607eedcf1f625de6444e1c1ef5b34fba9670fca46a7`). The release adds local MCP and assistant CLI workflows, processor/decompiler improvements, and QOL fixes. The 1.1.0 source-based weighted feature-coverage estimate is **55.4%** (approximate 51.4–59.4% uncertainty). The Linux 100+ MB benchmark last ran on the 0.6.551 workflow; broad real-binary performance validation remains open. This score measures feature coverage and does not establish runtime equivalence, reliability, performance, or production readiness.


Release update: **Lens 0.6.521 — Fourier** compacts unexplored listing bytes, creates 32-byte display rows on demand, and searches physical records rather than empty virtual rows. It structures jump-table cases that all return, names simple MSVC PE vftables from validated RTTI, and adds typed Windows process/thread/module enumeration and control APIs with separate static/dynamic categories, symbolic flags, information classes, and return outcomes. GitHub Actions passed the regression and release gates and published the Apple Silicon artifact (SHA-256 `8c9311e638de30f0f9609810e662305f7ca42261c0e0bd823bfa79245eb1555e`). The last complete weighted audit remains 41.8% from 0.6.514; 0.6.515–0.6.522 remain unscored and the 50% target remains unmet.

Release update: **Lens 0.6.520 — Fourier** imports PDB global data types into the Data list, comments, xrefs, scripts, CLI reports, and pseudocode; classifies qualified and inline primitive globals; and reports documented return conventions for Registry/registration APIs and common Unix descriptor, memory, allocation, process, I/O, and status calls. Raw results remain visible and all interpretations describe reported outcomes, not proof of system effects. The weighted score is carried forward at 41.8% from 0.6.514; 0.6.515–0.6.520 remain unscored and the 50% target remains unmet.

Release update: **Lens 0.6.519 — Fourier** links debugger stop and behavior events to exact instruction-trace steps; displays severity-labeled event badges beside trace instructions; carries stable event IDs through the panel, JSON, and TSV exports; avoids false process-execution labels for unrelated APIs such as `GetSystemTime`; and changes unaligned pointer-table discovery from repeated rescans to one pass per shifted alignment while skipping overlaps with aligned runs. The last complete weighted audit remains 41.8% at 0.6.514; 0.6.515–0.6.519 are unscored, and the 50% target remains unmet.

Release update: **Lens 0.6.518 — Fourier** captures watched API return registers only after a validated step-over; labels recognized BOOL, registry status, NT status, HRESULT, and handle outcomes while retaining raw values; exports call state and results in JSON/TSV; adds typed registry enumeration/value, service management/status, driver loading, Credential Manager, and WinINet interfaces; links credential/network static clues; and imports validated PDB global data names from global and module streams. The 41.8% weighted score is carried forward from 0.6.514; the 50% target remains unverified and unmet.

Release update: **Lens 0.6.517 — Fourier** recovers validated PDB arrays of composite types; imports DWARF C++ classes and non-virtual base subobjects; preserves multidimensional DWARF array bounds and sizes; adds 18 Windows registry, service, and WinHTTP prototypes; validates debugger targets and cleans up failed PTY startup; previews typed Windows UTF-16 arguments; indexes bounded call-graph adjacency and removes per-edge point-vector allocations; infers consistent typed return values without prototypes; and expands the large-file benchmark to 100 MiB file-backed plus 128 MiB zero-fill (3.373 s, 212.80 MiB peak RSS on GitHub Actions). Runtime categories now include Windows service start/delete, driver loading, and native registry enumeration/deletion. The 41.8% score is carried forward from 0.6.514 until a complete new audit.

Release update: **Lens 0.6.516 — Fourier** adds bounded CFG-liveness cleanup that preserves observable calls and reads; sizes PDB pointer arrays using PE target width, recognizes Windows wide-character elements, and rejects members outside their record; parses ARM32/Thumb/ARM64 8-byte `.pdata` entries while retaining validated x64 records; reuses call-graph node geometry per frame; and classifies cryptography, credential-store, persistence, and process-injection runtime API events separately when static signals match. These labels remain heuristic triage. The 41.8% score is carried forward from the 0.6.514 audit until a new full category audit.

Release update: **Lens 0.6.515 — Fourier** improves decompiler loop recovery, conditional pointer types, ABI-aware debugger call arguments, and readable dynamic malware-triage evidence. Its Apple Silicon artifact was built and published after GitHub unit, smoke-corpus, golden-analysis, and tag/version checks passed. SHA-256: `d3646add3ccc88354461c0e7e025a244a126d51c10f625d837b1f21683d5cb97`. The last full weighted audit remains 41.8% (0.6.514); 0.6.515 is not yet re-audited, so the 50% target remains unverified and unmet.

Release update: **Lens 0.6.514 — Fourier** resolves x86/x64 thunks that materialize known targets in registers, use RIP-relative `lea`, load import slots, or use `push`/`ret`; these targets now appear in function calls and xrefs. Cross-capability evidence is linked to participating API imports and matching runtime call events. Twenty-one Linux/OpenBSD APIs now have built-in prototypes spanning directory-relative file access, process controls, secure random data, seccomp/prctl, pidfds, Landlock, pledge/unveil, and zero-copy transfers. Sandbox policy receives its own static capability and low-severity evidence signal plus a debugger event filter. Pseudocode symbolizes common Linux `openat`, rename, access, descriptor, random, seccomp, and prctl constants while leaving `openat2`'s options structure opaque. The weighted score is carried forward at 41.8% until the next full category re-audit.

Release update: **Lens 0.6.513 — Fourier** bounds direct and jump-table target collection before graph construction and warns when target, instruction, caller, or node limits may hide graph relationships; edge truncation is reported only after a distinct edge exceeds the cap. The built-in library now covers aligned allocation, memory mapping/locking, shared-memory, memfd, descriptor execution, and file-allocation APIs. Static analysis correlates shared/anonymous-memory imports with runtime code-loading capability as a heuristic, while dynamic behavior events classify these APIs. The new large-file gate passed on GitHub: a 12,288-byte ELF with 128 MiB of virtual-only zero-fill analyzed in 0.008 seconds at 13.82 MiB peak RSS. This is one synthetic measurement, not a real-binary benchmark. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.515 — Fourier** improves decompiler loops with dominance-checked natural-loop recovery, bounded CFG analysis, and conservative fallback for irregular regions. Debugger behavior-call events now decode prototype stack arguments for x86 cdecl/stdcall, System V x64, Windows x64, and AArch64; opt-in string previews cover stack-passed pointers, and known OS-specific flags/modes appear beside raw runtime values in the UI and JSON export. Conditional null branches preserve known pointer types in argument formatting and inferred declarations. GitHub unit tests, the smoke corpus, golden analysis, tag/version validation, Apple Silicon packaging, and release upload all passed. The earlier large-file gate passed on `fdccbc6`; later changes do not affect large-file analysis. The 0.6.514 weighted score remains 41.8% until 0.6.515 receives a full category re-audit.

Release update: **Lens 0.6.512 — Fourier** inlines single-block switch cases that return or exit to one shared continuation, groups labels that share a body, and skips duplicate case-block emission. Multi-block, conditional, indirect, externally entered, or otherwise complex case flow keeps the label/goto representation. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.511 — Fourier** repeats safe single-predecessor and convergent copy/constant passes until no further definitions move, updating block definitions and terminators before liveness. Backward merge edges and side-effecting or oversized expressions remain excluded. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.510 — Fourier** clips `LC_DATA_IN_CODE` records to their source segments, rejects overflowing addresses, normalizes overlapping/adjacent intervals, and uses binary search for repeated code/data membership checks. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.509 — Fourier** shares segment storage across debugger, database, script, and report snapshots; patch writes use copy-on-write, preserving older snapshots, and oversized zero-fill writes are rejected before allocation. No RSS reduction is claimed until the large-file gate measures snapshot workloads. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.508 — Fourier** adds DWARF 2–4 bitfield layout recovery, validates bitfield and ordinary member extents against record bounds, preserves valid unnamed zero-width separators, and skips unsigned enum values that cannot fit the signed internal representation. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.507 — Fourier** recovers declarations from repeated same-type assignments across blocks, including pointer, struct-pointer, and function-pointer values. A constant-zero arm can merge as a null pointer only when the other assignments agree on one pointer type; unknown nonzero and conflicting assignments remain unresolved. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.506 — Fourier** completes virtual zero-fill handling across owned reads, pointer and type inspection, Rhai accessors, in-memory patches, and ELF relocations. Large field previews are bounded, writes materialize only on edit, and the 64 MiB materialization limit is retained. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.505 — Fourier** represents ELF BSS and virtual section tails in ELF, PE, and Mach-O without allocating padded buffers, supports lazy reads across virtual zero-fill beyond the former 64 MiB cap, and displays those bytes as `00` in Hex. File-backed bytes remain the source for byte searches. Weighted parity remains **41.8%** pending a full category re-audit.

Release update: **Lens 0.6.504 — Fourier** normalizes nested and reordered pointer arithmetic before recovering indexed struct-array fields, nested array members, signed/bias-adjusted indices, and type-guided pointer call arguments. Ambiguous layouts and out-of-range offsets remain conservative. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.503 — Fourier** classifies statically flagged API call-site events into process, filesystem, registry, memory, network, and anti-debugging families; adds category filtering and export totals; and previews prototype-marked Windows UTF-16 strings alongside bounded narrow-string previews. Categories are name-based triage, not proof that an operation completed. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.502 — Fourier** adds an opt-in string preview for prototype-marked character pointers at behavior API call sites, capped at four reads of 96 bytes each; raw register values remain attached, unreadable pointers are preserved without previews, and wide strings are left uninterpreted. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.501 — Fourier** captures stop-time x64 System V/Windows and AArch64 argument registers for statically flagged API call sites, labels values with known prototype types/names, and carries them into event UI and exports. Pointer values remain raw and the event is still explicitly before the API executes. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.500 — Fourier** recounts generated temporary uses until cleanup reaches a fixed point, removing dead literal, alias, arithmetic, unary, cast, and conditional chains. Calls remain as expression statements; memory reads, division/remainder, and opaque fallback expressions are retained conservatively. The weighted parity estimate remains **41.8%**; the decompiler category estimate is unchanged pending corpus re-audit.

Release update: **Lens 0.6.499 — Fourier** handles `#pragma pack(n)`, default resets, unnamed and named push/pop stacks, nested frames, alignment changes after push/pop, and Microsoft-supported alignment caps from 1 to 16. The active cap is captured at the record declaration; malformed values and unmatched pops are reported, and packing directives inside a record body are rejected rather than silently producing a guessed layout. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.498 — Fourier** finds up to 64 statically flagged direct and import-slot call sites, ranks them by heuristic severity, and adds temporary software breakpoints for local launches. Runtime stops at watched call sites are clearly marked as occurring before the API executes, linked to caller and API names, severity-highlighted, filterable, navigable, and exportable. Hardware-breakpoint mode is detected and does not arm incompatible watchpoints. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.497 — Fourier** classifies debugger stop and exit events with severity, connects them to code addresses and recovered functions, correlates matching heuristic behavior signals, adds event-focused navigation/filtering/copy actions, and exports structured events with severity totals while keeping the prior event-string field. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.496 — Fourier** checks scaled pointer indexes against recovered pointee sizes, uses shared sizes for fixed and variable offsets, recognizes more C/Windows/POSIX scalar aliases, follows typed calls and qualified aliases, and avoids arbitrary field guesses for overlapping unions and bitfields. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.495 — Fourier** prevents Thumb switch-table arithmetic from wrapping, uses width- and endian-aware decoding for init/fini arrays, and makes block/function bounds, string addresses, and listing traversal safe near the address-space limit. The 0.6.494 large-file gate measured 4.324 seconds at 267.91 MiB peak RSS on a 134,225,920-byte synthetic ELF; this was one run, and the 50% target remains unmet.

Release update: **Lens 0.6.494 — Fourier** decodes 16-bit pointers, scans pointer references and tables directly from loaded segment bytes, checks segment-relative pointer addresses, rejects overflowing ARM switch targets and bounds, and parses signed minimum values safely. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.493 — Fourier** propagates identical pure expressions through CFG merges, requires unanimous enum assignments, finds tail calls from terminal CFG blocks, checks switch/typeinfo/instruction addresses, names more native stop signals, records debugger ownership loss, and keeps 32-byte rows visible with an explicit output-truncation marker. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.492 — Fourier** adds ten explainable import-evidence combinations spanning downloads, runtime loading, credentials, network access, capture, persistence, settings, injection, process control, and process launches. Unexplored raw-byte listing rows now cover aligned 32-byte windows, halving row count in those regions. Combined behavior clues are static import heuristics, not runtime proof. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.491 — Fourier** propagates copies and constants through forward block chains, pairs process-memory and execution-control imports across Linux/Windows/Mach triage, expands Nt/Zw and process-memory prototypes, hardens high-address scan/hex operations, and bounds high-fan-in call-graph lookup work. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Release update: **Lens 0.6.490 — Fourier** indexes sorted segment addresses, hardens malformed ranges and large-offset reads, avoids duplicating raw file buffers, releases parsed-file buffers before DWARF recovery, keeps native stepping nonblocking, forwards Linux target signals correctly, and adds paired process-injection triage with Win32/Nt/Zw prototypes. Weighted parity remains **41.8%**; no score change is claimed without a full category re-audit.

Post-release scale measurement: the 134,225,920-byte synthetic ELF passed the GitHub Actions gate in **5.278 seconds at 267.73 MiB peak RSS**, versus 393.89 MiB on the preceding run of the same fixture (about **32% less peak memory**). Runtime stayed close to the prior 5.229-second result. This is one controlled synthetic input; real-binary coverage and incremental loading remain open.

Release update: **Lens 0.6.489 — Fourier** adds validated per-variable C types in pseudocode, persists them through undo and database interchange, applies them consistently to GUI/CLI/script exports, propagates pointer aliases and nested expressions more accurately, and avoids type guesses when branches disagree. The weighted estimate is **41.8%**; the 50% target remains unmet.

Release update: **Lens 0.6.488 — Fourier** adds configurable native child sessions, entry-stop and single-step controls, bounded output and process-event capture, restart and PID handoff, four new explainable behavior-triage categories, unary enum propagation, and corrected M68k `TAS` flags. The weighted estimate is **41.0%**; the 50% target remains unmet.

Release update: **Lens 0.6.487 — Fourier** propagates parameter and return types through local callback typedefs, renders null callback arguments with C-compatible types, distinguishes persistence mechanisms from general settings access, and highlights credential-store imports in static and observed-call triage. The weighted parity estimate remains 39.5%; the 50% target remains unmet.

Release update: **Lens 0.6.486 — Fourier** adds common constant-plus DWARF member expressions, propagates prototype parameter types through pointer arithmetic and dereferences, and correlates observed debugger call transitions with explainable static behavior signals. Trace export now includes ordered caller/callee records and matched signals. The weighted estimate is **39.5%**; the 50% target remains unmet.

Release update: **Lens 0.6.485 — Fourier** adds bounded offline trace replay, consent-gated native local-child debugging, DWARF fixed-offset member recovery, corrected M68k sign extension, safer decompiler copy propagation, smoother dense call graphs, and the measured large-file performance gate. A 134,225,920-byte synthetic ELF completed static analysis in 5.427 seconds at 393.36 MiB peak RSS on GitHub Actions. The 50% target remains unmet.

Release update: **Lens 0.6.484 — Fourier** adds structured LLDB stop/exit events, event handoff and clearing, bounded-history metadata, and corrected hit-weighted dynamic triage. The 50% target remains unmet.

Release update: **Lens 0.6.483 — Fourier** adds ranked signal-frequency summaries, copyable triage handoff, distinct flagged-function breadth, and hit-weighted dynamic signal counts. The 50% target remains unmet.

Release update: **Lens 0.6.482 — Fourier** consolidates the defensive dynamic-trace metrics, in-app release-note synchronization, and dense call-graph rendering improvements shipped since 0.6.481. The 50% target remains unmet.

Release update: **Lens 0.6.481 — Fourier** adds protection-posture triage for common mitigation gaps and regression coverage for the complete signal family. The 50% target remains unmet.

Performance follow-up: dense call-graph rendering now skips off-screen edges and uses lighter curve sampling, reducing UI work during pan and zoom. The 50% target remains unmet.

Performance follow-up: dynamic trace annotation lookups now use one indexed address map per debugger frame instead of repeated full-trace scans. The 50% target remains unmet.

Dynamic-analysis follow-up: trace JSON now separates distinct flagged functions from flagged instruction addresses for clearer defensive triage. The 50% target remains unmet.

Dynamic-analysis follow-up: trace JSON now carries deduplicated flagged function names for downstream defensive review. The 50% target remains unmet.

Dynamic-analysis follow-up: trace JSON now includes per-signal observation counts for prioritizing repeated behavior categories. The 50% target remains unmet.

Dynamic-analysis follow-up: trace JSON now includes hit-weighted signal counts, separating behavior breadth from repeated execution intensity. The 50% target remains unmet.

Dynamic-analysis follow-up: structured traces now carry bounded LLDB stop/exit events alongside instruction records. The 50% target remains unmet.

Dynamic-analysis follow-up: trace JSON exposes event count and capacity so consumers can detect bounded-history truncation. The 50% target remains unmet.

Dynamic-analysis follow-up: the debugger displays the four most recent captured stop/exit events below trace triage. The 50% target remains unmet.

Dynamic-analysis follow-up: recent debug events can now be copied as a compact runtime handoff. The 50% target remains unmet.

Dynamic-analysis follow-up: debug-event history can be cleared independently from the instruction trace. The 50% target remains unmet.

Dynamic-analysis follow-up: the event panel shows retained count against its bounded 512-event capacity. The 50% target remains unmet.

Correctness follow-up: hit-weighted signal counts now apply each address hit count once, avoiding repeated-entry overcounting. The 50% target remains unmet.

Correctness follow-up: a focused regression test now protects the hit-weighted counting contract. The 50% target remains unmet.

Dynamic-analysis follow-up: the debugger triage panel now summarizes observed signal frequency before detailed trace review. The 50% target remains unmet.

Dynamic-analysis follow-up: signal-frequency summaries can now be copied directly for case notes and handoff. The 50% target remains unmet.

Dynamic-analysis follow-up: signal-frequency summaries are ranked by count with deterministic tie-breaking for repeatable review. The 50% target remains unmet.

Dynamic-analysis follow-up: a separate signal-intensity handoff copies hit-weighted counts for repeated behavior review. The 50% target remains unmet.

Dynamic-analysis follow-up: trace summaries now show distinct flagged-function breadth separately from flagged addresses. The 50% target remains unmet.

Dynamic-analysis follow-up: trace summaries now show execution intensity separately from flagged-address breadth. The 50% target remains unmet.

Dynamic-analysis follow-up: the debugger can copy deduplicated flagged function names directly for focused defensive handoff. The 50% target remains unmet.

Release update: **Lens 0.6.480 — Fourier** expands defensive behavior taxonomy and adds focused high/medium triage handoff controls. The 50% target remains unmet.

Release update: **Lens 0.6.479 — Fourier** adds structured dynamic-trace export, hotspot navigation and clipboard handoff, triage filtering, distinct-address summaries, and a stronger multi-capability heuristic. The 50% target remains unmet.

Release update: **Lens 0.6.478 — Fourier** adds explainable static malware-triage signals and dynamic trace correlation across the debugger, exports, scripts, CLI reports, database JSON, and regression gates. The 50% target remains unmet.

Release update: **Lens 0.6.477 — Fourier** adds boolean and ternary decompiler normalization plus bounded call-graph frontier, cache, and address allocation. The 50% target remains unmet.

Current follow-up: the debugger now resolves recent LLDB trace PCs to analyzed function names and highlights entries that match static analyst-triage clues. Dynamic behavior correlation and malware-analysis heuristics are now a first-class roadmap track; the 50% target remains unmet.

Release update: **Lens 0.6.476 — Fourier** adds recursive decompiler constant folding and expands native prototypes across POSIX, C++, Win32, sockets, threads, processes, filesystems, signals, randomness, clocks, and stdio. The 50% target remains unmet.

Release update: **Lens 0.6.475 — Fourier** expands built-in native prototypes across POSIX, C++, Win32, sockets, threads, processes, filesystems, signals, randomness, and stdio. The 50% target remains unmet.

Release update: **Lens 0.6.474 — Fourier** adds compile-time constant propagation through expressions, successor blocks, merge blocks, branch terms, and call-graph reliability safeguards. The 50% target remains unmet.

Release update: **Lens 0.6.473 — Fourier** adds portable character, null-pointer, POSIX, and Windows ABI typedef sizing for more accurate data layouts and prototype-driven recovery. The 50% target remains unmet.

Release update: **Lens 0.6.472 — Fourier** extends qualified pointer-typedef and alias-aware field recovery across calls, locals, casts, arithmetic, indexed access, and nested structs. The 50% target remains unmet.

Release update: **Lens 0.6.471 — Fourier** extends prototype-aware call-site typing across pointers, computed expressions, callbacks, function-pointer parameters, and array-to-pointer decay. The 50% target remains unmet.

Release update: **Lens 0.6.470 — Fourier** adds cross-call pointer type propagation through explicit casts, conditional results, pointer arithmetic, nested arithmetic, and typed struct-field rendering. The 50% target remains unmet.

Audit note: the x86 lifter already covers BMI bit extraction/deposit, byte swaps, population/zero counts, rotates, double-width shifts, and variable shifts; the next decompiler gains should target deeper type recovery and cross-call SSA rather than duplicate those semantics.

Release update: **Lens 0.6.469 — Fourier** adds PowerPC rotate-and-mask idioms and MIPS doubleword extraction/rotation lifting for compiler-generated bitfield and address code. The 50% target remains unmet.

Release update: **Lens 0.6.468 — Fourier** adds PowerPC count-trailing-zero, bit-permute, and rotate/insert idioms plus M68k swap/extend/test-and-set lifting. The 50% target remains unmet.

Release update: **Lens 0.6.467 — Fourier** adds RISC-V conditional-move and bit-permutation semantics plus MIPS floating-point conditional moves, improving optimized branchless code readability. The 50% target remains unmet.

Release update: **Lens 0.6.466 — Fourier** adds RISC-V Zbs bit operations, shifted-add address idioms, `adduw`, and MIPS bit insertion lifting for packed flags and pointer arithmetic. The 50% target remains unmet.

Release update: **Lens 0.6.465 — Fourier** adds MIPS floating-point min/max and conversion lifting plus generic RISC-V conversion lifting, keeping common numeric routines readable across both families. The 50% target remains unmet.

Release update: **Lens 0.6.464 — Fourier** adds RISC-V floating-point min/max and sign-injection semantics for numeric and bit-level idioms. The 50% target remains unmet.

Release update: **Lens 0.6.463 — Fourier** adds MIPS and RISC-V floating-point comparison semantics for explicit conditions and boolean results. The 50% target remains unmet.

Release update: **Lens 0.6.462 — Fourier** adds MIPS and RISC-V scalar floating-point arithmetic and value-flow lifting with `.s`/`.d` normalization. The 50% target remains unmet.

Release update: **Lens 0.6.461 — Fourier** adds PowerPC floating-point conversion, move, and absolute-value lifting for clearer value flow. The 50% target remains unmet.

Release update: **Lens 0.6.460 — Fourier** adds ARM/Thumb VFP and PowerPC fused multiply-add/subtract lifting with explicit operand order. The 50% target remains unmet.

Release update: **Lens 0.6.459 — Fourier** adds ARM/Thumb VFP memory and conversion lifting for clearer floating-point pseudocode. The 50% target remains unmet.

Release update: **Lens 0.6.458 — Fourier** adds ARM/Thumb and PowerPC floating-point comparisons plus VFP unary operations, feeding existing control-flow structuring. The 50% target remains unmet.

Release update: **Lens 0.6.457 — Fourier** adds ARM/Thumb VFP and PowerPC floating-point arithmetic lifting with precision-suffix normalization. The 50% target remains unmet.

Release update: **Lens 0.6.456 — Fourier** adds AArch64 compare-and-swap, swap, and atomic read-modify-write families as named operations. The 50% target remains unmet.

Release update: **Lens 0.6.455 — Fourier** adds AArch64 exclusive load/store lifting across acquire/release and byte/halfword/word/doubleword forms. The 50% target remains unmet.

Release update: **Lens 0.6.454 — Fourier** adds readable PowerPC reservation and RISC-V AMO lifting for lock-free synchronization code, extending the ARM, MIPS, and RISC-V atomic workflow. The 50% target remains unmet.

Release update: **Lens 0.6.453 — Fourier** adds explicit Motorola 68000 bit-test/set/clear/change and rotate semantics for packed flags and dispatch code. The 50% target remains unmet.

Release update: **Lens 0.6.452 — Fourier** adds readable RISC-V and MIPS atomic load/store lifting with explicit success status, building on the ARM synchronization semantics from 0.6.451. The 50% target remains unmet.

Release update: **Lens 0.6.451 — Fourier** adds ARM/Thumb `rbit` and exclusive load/store lifting for synchronization-heavy code, including byte, halfword, and doubleword forms. The 50% target remains unmet.

Release update: **Lens 0.6.450 — Fourier** broadens no-return recognition across Rust, Go, Swift, Objective-C, C++, and Windows/Apple runtime symbols, including hashed Rust panic names. The 50% target remains unmet.

Release update: **Lens 0.6.449 — Fourier** hardens switch-table recovery with checked bounds and entry addressing across ARM64, Thumb, RISC-V, MIPS, PowerPC, and x86-style tables. The 50% target remains unmet.

Release update: **Lens 0.6.448 — Fourier** corrects unsigned RISC-V/MIPS comparison lifting and makes scripted function, search, bookmark, and call-graph results deterministic while reusing one indexed graph. The 50% target remains unmet.

Release update: **Lens 0.6.447 — Fourier** hardens call-graph rendering with bounded pan/zoom input, safe cache fallback, deterministic adjacency ordering, malformed-edge guards, and lower-cost curve painting. At that build, the estimate was **38.7% weighted capability / about 40–45% practical workflow**.

Release update: **Lens 0.6.446 — Fourier** adds deterministic ARM64 NEON `bsl` decode coverage for the new mask-combine semantics. The 50% target remains unmet.

Release update: **Lens 0.6.445 — Fourier** lifts ARM64 NEON `bsl`, `bit`, and `bif` mask-combine operations into readable expressions. The 50% target remains unmet.

Release update: **Lens 0.6.444 — Fourier** adds GCC 128-bit integer aliases across layout, prototypes, and typed element recovery. The 50% target remains unmet.

Release update: **Lens 0.6.443 — Fourier** carries 128-bit integer widths through typed pointer and array recovery. The 50% target remains unmet.

Release update: **Lens 0.6.442 — Fourier** adds aligned compiler 128-bit integer sizing and prototype recognition. The 50% target remains unmet.

Release update: **Lens 0.6.441 — Fourier** bounds desktop caller xref mapping before function lookup to reduce worst-case high-fan-in graph startup work. The 50% target remains unmet.

Release update: **Lens 0.6.440 — Fourier** caps scripted call-graph edges and documents the complete graph-query API in the script panel. The 50% target remains unmet.

Release update: **Lens 0.6.439 — Fourier** replaces repeated full xref scans in scripted call-graph expansion with pre-indexed function-level adjacency. The 50% target remains unmet.

Release update: **Lens 0.6.438 — Fourier** adds source–destination-correct M68k move lifting, `$`-prefixed hexadecimal immediate parsing, and deterministic M68k return-value pseudocode coverage. The 50% target remains unmet.

Earlier baseline build: **Lens 0.6.437 — Fourier**. The golden corpus now checks ARM64 pseudocode for a recovered constant return. The CLI now maps m68k/68k/m68000 aliases to Motorola 68000 raw analysis. C++ vector-construction/destruction runtime prototypes are now built in. C++ thread-safe static-initialization guard prototypes are now built in. C++ exception begin/end/rethrow and pure-virtual runtime prototypes are now built in. C++ operator new[] and operator delete[] prototypes now resolve by their full names. Built-in C++ operator new/delete prototypes now parse and resolve by their full names. ARM64 min/max helper selection now has direct regression coverage. ARM64 scalar and vector fmin/fmax instructions now lift to explicit helpers. x86 scalar and packed SSE/AVX min/max instructions now lift to explicit fmin/fmax calls. Pseudocode now collapses identical conditional branches instead of printing redundant ternaries. Call-graph startup now renders a bounded one-hop neighborhood before optional deeper expansion. Call graph now opens at one hop for a responsive first frame, while deeper expansion remains available on demand. M68k size-suffixed arithmetic and compare mnemonics now dispatch through the generic semantic lifter, with suffix normalization regression coverage. Golden analysis now covers x64, ARM32, Thumb, ARM64, RISC-V, PowerPC, and MIPS metadata; M68k now has a dedicated generic-decompiler register and ABI family with common arithmetic, memory-form move, frame, address, teardown, register-transform, and stack-state lifting; call graphs now reuse indexed call analysis, identify named forwarding thunks, and deduplicate caller functions before responsiveness caps; vtable JSON, desktop database exports, Rhai snapshots, and the Lists view retain or show owning segment and file-offset source context; bitfield matching now normalizes const, volatile, and restrict qualifiers across equivalent signed storage types; enum identity now survives safe constant `+`/`-` arithmetic in typed comparisons; x86 switch case-index recovery now handles both add and subtract normalization idioms; enum types also propagate through locals, casts, reassignment, typed call results, flag decomposition, and constant expressions; ARM32 and Thumb register-based switch recovery now handles signed PC-relative and backward `sub reg, pc, #imm` table bases; RISC-V and ARM64 switch reconstruction now accept signed address adjustments; the parallel regression gate is deterministic; the 50% target remains unmet.

Latest published build: **1.1.0 — Stokes**. The provisional table below records a manual source-based 1.1.0 estimate. It is not a controlled comparison; real-world parity remains unverified.

Status checked against the repository on 2026-12-05. The latest published GitHub build is **1.1.0 — Stokes** and includes the 1.1.0 candidate processor, analysis, MCP, assistant, and decompiler work. Version 1.1.0 was published after GitHub Actions run [47526280926](https://github.com/ker0s3ner/Lens/actions/runs/47526280926) passed. The source estimate through 1.1.0 is **55.4% weighted feature coverage** (approximate uncertainty range **51.4–59.4%**); the previous full review through 0.6.546 was 46.8%. The earlier sequence was 46.6% through 0.6.544, 46.5% through 0.6.543, 46.2% through 0.6.542, 46.1% through 0.6.541, 45.6% through 0.6.539, and 41.8% at 0.6.514. Releases 0.6.547–0.6.561 receive conservative incremental credit below. The estimate covers feature breadth, not runtime accuracy, reliability, performance, or production readiness. GitHub Actions unit, smoke-corpus, golden-analysis, version/tag, and Apple Silicon release gates passed for 1.1.0; analysis regression and large-file gates remain at older candidate baselines. The latest Linux large-file gate remains the 0.6.551 synthetic ELF: 104,865,792 bytes, 3.421 seconds, and 213.07 MiB peak RSS; this is not a broad real-binary benchmark. Hex-Rays lists 70+ processor families and 15+ decompilers for IDA Pro ([IDA Pro](https://hex-rays.com/ida-pro), [decompiler overview](https://hex-rays.com/decompiler)); Lens exposes seven ISA families with uneven semantic and decompiler depth.

## Published release: 0.6.532 — Fourier

This release improves CodeView/PDB type recovery: it reconstructs all dimensions in cumulative array extents, honors strided arrays, rejects malformed extents and undersized strides, preserves unsigned enum values through u64, and imports statically located virtual-base pointers without inventing the runtime-adjusted base offset. GitHub Actions passed unit tests, smoke corpus, golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `6fa2a43713ae2972fe3abaae7087ee87f9389531317ec1b767bbdac4254de396`. No local build or installation was performed. The 44.2% estimate remains provisional from 0.6.529; the 50% target is still unmet.

## Published release: 0.6.531 — Fourier

This release adds RISC-V compressed Zcb `c.not`, `c.neg`, `c.mul`, and signed/unsigned byte, halfword, and word extension forms to pseudocode. Call-graph drawing now submits each visible curve and arrowhead as one shape, skips labels that are too small to read at low zoom, caps symbol demangling and displayed text, and truncates strings without scanning their full contents. GitHub Actions passed unit tests, the analysis smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `6a90cbdbf69f1878cc961f9060c857c9b9b29b237871f61b098201a1286f4022`. No local app build or installation was performed. The 44.2% provisional parity estimate is from the 0.6.529 source review; this release has not been re-audited and the 50% target remains unmet.

## Published release: 0.6.530 — Fourier

This release improves RISC-V compressed ALU lifting, RV32/RV64 shift widths, CSR read/write/set/clear and counter pseudocode, MIPS HI/LO tracking with caller-clobber handling, PowerPC record-form condition state, and PDB pointer-to-array type classification and propagation through dereferences, merges, pointer arithmetic, and xrefs. GitHub Actions passed unit tests, the analysis smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `f20f138ff1ccc29adf73d31d3990f4b0fb49c3ae574c27437ccdd755b2489b75`. No local app build or installation was performed. The 50% IDA Pro goal remains unmet. The 44.2% provisional source estimate and weighted category table below describe 0.6.529 and have not been re-audited for this release.

## Published release: 0.6.529 — Fourier

This release broadens watched API argument-register capture to ARM32/Thumb, RISC-V, MIPS32/64, and PowerPC32/64. Generic decompilation models MIPS32 o32 and MIPS64 N64 argument-register counts and aliases, and accounts for MIPS home and PowerPC linkage areas when numbering stack parameters. Dynamic review now distinguishes runtime code loading, correlates bounded network calls and write-API activity with later process launches or library loading, and exports sequence limits and truncation context. Return interpretation covers exec/spawn and Windows launch conventions, URL/HTTP and curl results, resolver/socket outcomes, TLS byte counts and errors, dynamic-loader handles/symbol addresses, Windows process wait/status results, and write-specific BOOL, NTSTATUS, element-count, and byte-count conventions. New curl/OpenSSL and write-operation prototypes plus corrected URLDownload HRESULT signatures support typed call review. Native Linux and macOS x86_64/AArch64 debugging provides general-register snapshots and bounded paused-memory reads for local-child and attached sessions; register-capture failures are shown in debugger events. RISC-V pseudocode explicitly models atomic swap/add/bitwise/min/max updates, word/doubleword access width, old-value results, and acquire/release mnemonic variants; memory ordering itself is not represented in pseudocode. ELF function discovery also reads complete DWARF `.debug_frame` FDEs in stripped linked binaries. GitHub Actions published this release after all named gates passed. The 104,865,792-byte synthetic ELF completed in 4.727 seconds at 213.40 MiB peak RSS. The artifact SHA-256 is `b0cb854926a0e2e8fc66da03139ef460c1d71cd8ae24a4bf43ff0b06712be8ec`. The provisional source-based score is 44.2%, with the 50% target still unmet.

| Capability area | Weight | Lens coverage estimate | Weighted contribution |
| --- | ---: | ---: | ---: |
| File formats and processor breadth | 20% | 29.5% | 5.9% |
| Static analysis and navigation | 20% | 66.2% | 13.24% |
| Decompiler and type recovery | 20% | 53.5% | 10.7% |
| Type system and debug information | 10% | 53.0% | 5.3% |
| Debugging and tracing | 10% | 57.7% | 5.77% |
| Workflow, scripting and interchange | 10% | 59.5% | 5.95% |
| Reliability, performance and scale | 10% | 34.5% | 3.45% |
| **Total** | **100%** |  | **50.3%** |

The previous full audit was 46.8% through 0.6.546. For 0.6.547–0.6.553, the incremental review raises decompiler/type recovery from 43.5% to 49%: 0.6.548 adds supported frame-based x86 local declarations; 0.6.549 inherits omitted names and types from abstract declarations; 0.6.550 adds stack/register locals backed by DWARF location lists; 0.6.551 adds procedure-scoped PDB stack/register locals for x86/x64; 0.6.552 recovers differing branch constants at safe CFG diamonds; and 0.6.553 recovers pure expression values when branch inputs remain unchanged. Type system/debug information rises from 50% to 50.5% for supported DWARF locals and typed Objective-C/dyld APIs; debugging/tracing rises from 54% to 54.5% for the runtime-reflection behavior label. The eBPF ELF loader, decoding, selected relocations, CFG, ABI, and generic pseudocode in 0.6.554 raise file-format/processor breadth from 28% to 29%; cross-architecture DWARF register-local names/types raise decompiler/type recovery to 49.5% and debug-information coverage to 51.5%. Supported base BTF function prototypes and aliases/layouts/enums/global data add limited decompiler and type-system credit. Twenty named Linux eBPF helpers with typed arguments, endian conversion, and signed/unsigned min/max raise the eBPF format/processor estimate to 29.5% and the decompiler/type-recovery estimate to 51.5%. Supported non-x86 frame-pointer stack locals raise decompiler/type recovery to 50.5%, and supported BTF function prototypes raise it to 51%; CFA-only, moving, conflicting, and unobserved stack slots remain excluded, as do CO-RE, `.BTF.ext`, split BTF, and kernel runtime analysis. LLDB memory watchpoints raise debugger coverage from 54.5% to 55%. Multiple constant induction-variable initializers in structured loops raise decompiler coverage from 51.5% to 52%; AAPCS64 prototype-backed floating-point argument/return placement and stack overflow handling raise it to 52.5%; hard-float AAPCS32 ELF metadata now selects the scalar VFP subset for prototype-backed single/double parameters and returns, including aligned double-register pairs and stack spill locations, raising the decompiler estimate to 53%. Valid UTF-8 and target-endian UTF-16 string scanning with Unicode scalar validation and bounded output raises static-analysis coverage from 64% to 64.5%; malformed encodings are discarded and strings over 1 MiB are skipped. The 0.6.555 increments add limited static-analysis credit for validated MIPS tail targets and thunk edges, and decompiler/analysis credit for return-vs-tail-call distinctions across several architectures; no score is assigned for unbuilt or unverified behavior beyond this provisional source review. Homogeneous aggregates, variadic VFP rules, and complete VFP register alias tracking remain unsupported. The 0.6.556/0.6.557 re-audit raises debugging/tracing from 55% to 57% for bounded, success-gated post-call output capture and interpretation, and workflow coverage from 59% to 59.5% for background manual re-analysis that keeps the prior result navigable. Candidate 0.6.558 raises static analysis/navigation from 65% to 65.5% for crypto/file capability and import-site clues, debugging/tracing from 57% to 57.5% for the bounded read/crypto/file-mutation sequence, and reliability/performance from 34% to 34.5% for batched graph rendering and demangler-panic fallback. Candidate 0.6.559 raises static analysis/navigation from 65.5% to 66.0% for bounded, navigable per-section entropy evidence in malware triage. Candidate 0.6.560 receives conservative increments of +0.1 in static analysis, +0.2 in type/debug information, and +0.1 in debugging for registry API coverage and bounded observed-removal correlation. Candidate 0.6.561 adds +0.1 static analysis, +0.3 type/debug information, and +0.1 debugging for 38 token/security API symbols, static import triage, and bounded runtime correlation. These are incremental source-based judgments, not controlled parity measurements. The weighted estimate is 50.3%, with an approximate 46.8–53.8% uncertainty range. The estimate does not establish runtime equivalence. Lens exposes seven ISA families versus IDA's 70+ processor families and 15 decompilers; its decompiler lacks IDA's mature SSA/type reconstruction and broad compiler-idiom coverage; debugger platform coverage and broad real-binary validation remain limited. The 50% weighted feature-coverage target is met provisionally; practical parity and runtime equivalence remain unverified.

## 1.1.0 parity work in progress

Published 1.1.0 source audit (not a runtime-equivalence or broad real-binary validation):

| Capability area | Weight | Candidate coverage | Weighted contribution |
| --- | ---: | ---: | ---: |
| File formats and processor breadth | 20% | 35.4% | 7.08% |
| Static analysis and navigation | 20% | 67.5% | 13.50% |
| Decompiler and type recovery | 20% | 67.8% | 13.56% |
| Type system and debug information | 10% | 54.5% | 5.45% |
| Debugging and tracing | 10% | 57.7% | 5.77% |
| Workflow, scripting and interchange | 10% | 63.0% | 6.30% |
| Reliability, performance and scale | 10% | 37.0% | 3.70% |
| **Total** | **100%** |  | **55.36%** |

Rounded source-based score: **55.4%**, provisionally above the **55% 1.1.0 release target**. This re-audit adds limited breadth credit for SPARC, SystemZ, and M6809 work; decompiler credit for their instruction semantics, ABI-backed values, delayed control flow, and floating-point handling plus AArch64/eBPF semantics and safer CFG value recovery; and smaller credits for static-analysis, MCP/workflow, and bounded-process improvements. Coverage remains uneven and unsupported cases still fall back or emit explicit intrinsics. The estimate discounts behavior not validated against a repeatable binary corpus. A rough **51.4–59.4%** uncertainty interval reflects the manual source-based method; this is a source-coverage estimate, not a controlled comparison, reliability result, or claim of runtime equivalence.

1.1.0 Assistant settings keep the no-key local CLI flow, and now separate credential status checks from an explicit one-prompt live response check for Claude Code and Codex. The live check is user-triggered, runs from a fresh temporary directory with Claude tools/MCP disabled and Codex in a read-only sandbox with `--skip-git-repo-check`, uses the selected local executable, caps output, times out after 90 seconds, and may use the user's account quota.

1.1.0 RISC-V hard-float decompilation now retains statically typed `fs0`–`fs11` values across calls only when the type fits the ELF ABI_FLEN; unknown or wider values remain caller-clobbered.

1.1.0 The shared Capstone control-flow classifier now distinguishes a parsed direct target at address zero from a missing target, so branches and calls to `0x0` retain direct-flow classification.
1.1.0 Analysis now attempts bounded SPARC absolute jump-table recovery and signed 32-bit `ldsw` offset-table recovery when the loaded offsets are added to the table base before `jmpl`; candidates require mapped table bytes and at least two distinct executable targets near the function. This source-level addition has not been separately scored or validated against a corpus.

## Phase 1 - Reliability (first, everything else depends on it)
1.1.0 Assistant CLI installation and sign-in probes now keep draining child stdout/stderr while retaining at most 1 MiB from each stream, so unexpected probe output cannot grow Lens memory without bound.

1.1.0 MCP addition: local read-only tools now include bounded mapped-memory reads (hex and printable ASCII) and target-width, target-endian pointer reads with mapped-target status. Reads are capped at 4096 bytes and stop at the current segment boundary.
1.1.0 SystemZ addition: common logical register arithmetic and immediate arithmetic now lift to pseudocode; legacy 32-bit forms preserve the upper half of the 64-bit GPR while updating its low word.
1.1.0 SystemZ indexed memory operands now follow Capstone's `D(X,B)` order, while zero index/base fields contribute no register value. Added 32/64-bit logical and arithmetic shifts, with shift counts taken from the low 5/6 bits of the effective address.
1.1.0 SystemZ comparison lifting now covers common signed and logical storage forms (`C`, `CG`, `CGF`, `CH`/`CHY`, `CGH`, `CL`, `CLG`, `CLGF` and long-displacement aliases) with operand-width-aware condition flags.
1.1.0 SystemZ register compares `CR`/`CLR` now compare only the low fullwords, while `CGR`/`CLGR` retain their 64-bit signed/logical interpretations.
1.1.0 SystemZ register logical forms `NR`/`NGR`, `OR`/`OGR`, and `XR`/`XGR` now use width-aware destinations and zero/nonzero condition-code results; 32-bit forms preserve the upper half of the 64-bit GPR.
1.1.0 SystemZ mixed-width logical register arithmetic `ALGFR` and `SLGFR` now zero-extend their 32-bit source into 64-bit add/subtract and condition-code calculations.
1.1.0 SystemZ signed mixed-width register arithmetic `AGFR` and `SGFR` now sign-extend their 32-bit source before 64-bit arithmetic and condition-code evaluation.
1.1.0 SystemZ conditional loads `LOCR`/`LOCGR` and storage forms `LOC`/`LOCG` now apply their condition masks to the prior condition code; 32-bit forms preserve the destination upper half.
1.1.0 SystemZ relative compare-and-branch forms `CRJ`/`CGRJ`/`CLRJ`/`CLGRJ` and immediate forms `CIJ`/`CGIJ`/`CLIJ`/`CLGIJ` now handle Capstone’s suffix aliases, compare at the specified widths and signedness (including signed 8-bit immediates), branch on the embedded mask, and leave the condition code unchanged.
1.1.0 SystemZ `BRCT` and `BRCTG` now decrement their 32-bit or 64-bit counter before testing it and transfer to the decoded branch target only when nonzero.
1.1.0 SystemZ low-word and fullword/64-bit multiply forms now lift across register, immediate, and storage operands; 32-bit results preserve the destination GPR upper half and non-condition-code forms leave flags unchanged.
1.1.0 SystemZ relative-long compare forms now read their PC-relative storage operand and apply signed/logical comparison at the specified widths.
1.1.0 SystemZ logical-add flag modeling now distinguishes zero/nonzero results crossed with carry/no-carry for register, immediate, and memory forms, so following condition-code branches use the operation's actual result class.
1.1.0 SystemZ logical-subtract flag modeling now distinguishes zero/no-borrow, nonzero/borrow, and nonzero/no-borrow outcomes for register, immediate, and memory forms.
1.1.0 SystemZ signed add/subtract flags now distinguish zero, negative, positive, and signed-overflow outcomes for common register, immediate, and memory forms.
1.1.0 SystemZ memory arithmetic now includes signed halfword add/subtract forms (`AH`, `AHY`, `AGH`, `SH`, `SHY`, `SGH`) with destination-width-aware result and condition-code handling.
1.1.0 SystemZ load lifting now distinguishes 32-bit loads that preserve the GPR's upper half from 64-bit sign/zero-extending forms; `LT` and `LTGF` condition codes are evaluated at 32 bits. Compiler-checked; fixture tests were not run for this change.
1.1.0 SystemZ register load-and-test lifting now covers `LTR`, `LTGFR`, and `LTGR` with width-appropriate register writes and signed zero tests.
1.1.0 SystemZ register/immediate moves now preserve the upper half for `LR`/`LHI`, and `LFI` sign-extends its 32-bit immediate to 64 bits, matching their distinct destination widths.
1.1.0 SystemZ register loads now cover signed and logical byte/halfword forms plus signed/logical fullword forms (`LBR`/`LHR`/`LLCR`/`LLHR`, `LGBR`/`LGHR`/`LGFR`, and their logical 64-bit counterparts), respecting each destination width.
1.1.0 The local stdio MCP server now enforces its 4 MiB request-line cap while reading input, preventing an oversized client frame from being fully allocated before rejection.
1.1.0 The local MCP server now provides paginated debug and user-defined struct, union, enum, and alias layouts, including field offsets/bitfields and bounded field/value lists; user types override same-named debug types.
1.1.0 MCP function and export search accepts address fragments with or without a `0x` prefix, consistent with the addresses returned by the tools.
1.1.0 The assistant chat can stop a captured CLI request, also stops it when the chat closes, and kills requests that exceed the 10-minute limit. Shell commands run in their own process group so stop/timeout closes nested Codex or Claude CLI children and their pipes.
1.1.0 Settings can save a chosen Claude Code or Codex executable path separately from its shell command, so GUI launches and paths containing spaces work when the CLI is outside the standard search paths; Test uses the selected CLI too.
1.1.0 The assistant CLI resolver now checks the known ChatGPT.app and Codex.app Codex bundle directories on macOS, so a GUI-launched Lens can find a signed-in Codex CLI without Terminal PATH inheritance or a manual executable selection.
1.1.0 Claude Code chat now reads its newline-delimited stream and appends generated text in the assistant bubble as it arrives; Codex uses its JSON event mode and places the completed agent message in the same live response slot. Untouched saved default commands upgrade to these output modes; custom commands keep their configured behavior.
1.1.0 SystemZ binary-floating-point register and storage-source add/subtract (`AEBR`/`AEB`/`ADBR`/`ADB`/`SEBR`/`SEB`/`SDBR`/`SDB`), multiply/divide (`MEEBR`/`MEEB`/`MDBR`/`MDB`/`DEBR`/`DEB`/`DDBR`/`DDB`), short/long compare (`CEBR`/`CEB`/`CDBR`/`CDB`), and register/storage load/test/sign (`LTEBR`/`LTEB`/`LTDBR`/`LTDB`, `LPEBR`/`LPEB`/`LPDBR`/`LPDB`, `LNEBR`/`LNEB`/`LNDBR`/`LNDB`, `LCEBR`/`LCEB`/`LCDBR`/`LCDB`) now produce typed pseudocode; flag-setting operations snapshot the four condition-code classes (zero, negative/less, positive/greater, unordered/NaN) for subsequent branches.
1.1.0 SystemZ short-to-long BFP multiply (`MDEBR`/`MDEB`) now converts the short operand exactly to long precision before multiplying into the long destination; FPR type inference retains the mixed-width source/destination, and condition codes remain unchanged.
1.1.0 SystemZ BFP multiply-and-add/subtract register and storage forms (`MAEBR`/`MADBR`/`MSEBR`/`MSDBR`, `MAEB`/`MADB`/`MSEB`/`MSDB`) now preserve the fused operation and single rounding step with explicit precision-typed intrinsics; FPR type inference retains the operation precision, and condition codes remain unchanged.
1.1.0 SystemZ signed integer/BFP conversions now lift short/long register forms to typed helper calls: BFP-to-fixed conversions preserve the explicit rounding-mode operand and 32/64-bit result width, with 32-bit results retaining the other GPR half; signed and logical fixed-to-BFP conversions preserve source width and short/long result type.
1.1.0 SystemZ `LDGR`/`LGDR` now preserve the bit reinterpretation between GPR and long BFP registers, while `LDEBR`/`LDEB` widen short BFP values to long BFP without changing condition codes.
1.1.0 SystemZ logical pair multiplies `MLGR` and `MLR` now model the even/odd GPR pair, unsigned product halves, and preserved upper words for the 32-bit form; condition codes remain unchanged.
1.1.0 SystemZ pair divides `DLGR`/`DLR` and signed single divides `DSGR`/`DSGFR` now model their unsigned or signed dividend/divisor widths, quotient/remainder pair writes, and preserved upper words for `DLR`; explicit exception checks retain fixed-point-divide traps even when results are dead, and condition codes remain unchanged.
1.1.0 SystemZ signed pair multiply `MR` now multiplies the low signed words, splits the full 64-bit product across the even/odd pair, and preserves both GPR upper words without changing condition codes.
1.1.0 SystemZ storage pair multiply forms `M`/`MFY`, `MG`, `ML`, and `MLG` now compute 32- or 64-bit signed/unsigned products into even/odd GPR pairs, preserving upper words for 32-bit results and leaving condition codes unchanged.
1.1.0 SystemZ `MGRK` now multiplies its explicit signed 64-bit source registers into the even/odd 128-bit destination pair, with separate low/high product expressions and unchanged condition codes.
1.1.0 SystemZ checked multiply forms `MSRKC` and `MSGRKC` now compute 32/64-bit results and preserve their zero/sign/overflow condition-code classes for following branches; the 32-bit form preserves the destination's upper word.
1.1.0 SystemZ scalar memory multiply forms `MS`/`MSY`/`MSC` and `MSG`/`MSGF`/`MSGC` now read the correct signed operand width, preserve low-word upper bits where required, and propagate checked-multiply condition codes for `MSC`/`MSGC`.
1.1.0 SystemZ distinct-operand integer forms `ARK`/`AGRK`, `SRK`/`SGRK`, `ALRK`/`ALGRK`, `SLRK`/`SLGRK`, and `NRK`/`NGRK`/`ORK`/`OGRK`/`XRK`/`XGRK` now lift with three independent operands, width-correct writes, and signed, carry/borrow, or zero/nonzero condition state.
1.1.0 SystemZ distinct-operand immediate arithmetic `AHIK`/`AGHIK` and logical add `ALHSIK`/`ALGHSIK` now lift from the R3 source and signed 16-bit immediate into R1, preserving high words for 32-bit results and modeling signed overflow or logical carry/borrow condition codes.
1.1.0 SystemZ signed/logical high-word arithmetic `AHHHR`/`AHHLR`/`ALHHHR`/`ALHHLR`/`SHHHR`/`SHHLR`/`SLHHHR`/`SLHHLR` now selects the encoded low or high half of R3, adds or subtracts it from R2's low word, preserves R1's upper word, and sets signed-overflow or logical carry/borrow condition state.
1.1.0 SystemZ high-word compares `CHHR`/`CHLR`/`CLHHR`/`CLHLR` and register/storage forms `CHF`/`CLHF`, plus signed/logical immediate compares `CIH`/`CLIH`, now select the defined 32-bit operands and update signed or unsigned comparison condition state without changing the compared registers.
1.1.0 SystemZ high-word immediate arithmetic `AIH`/`ALSIH`/`ALSIHN` now use signed 32-bit immediates and preserve R1's upper word; `AIH` models signed overflow, `ALSIH` models logical carry/borrow, and `ALSIHN` leaves condition codes unchanged.
1.1.0 SystemZ distinct-operand 32-bit shifts `SLLK`/`SRLK`/`SRAK`/`SLAK` now read the independent R3 source, take the low six shift-count bits from the effective address, preserve R1's upper word, handle counts 32–63, and model the arithmetic forms' condition codes including SLAK overflow.
1.1.0 SystemZ logical add-with-carry (`ALCR`/`ALCGR`/`ALC`/`ALCG`) and subtract-with-borrow (`SLBR`/`SLBGR`/`SLB`/`SLBG`) now preserve the prior PSW carry bit, calculate 32/64-bit carry or borrow, preserve upper GPR words for 32-bit results, and expose result/carry branch conditions.
1.1.0 SPARC `FCMPS`/`FCMPD` and exception-on-unordered `FCMPES`/`FCMPED` now snapshot four-way FCC state independently of integer flags; `FB*` branches evaluate equal, less, greater, unordered, and composite conditions against the selected FCC register.
1.1.0 SPARC floating register memory transfers now propagate `LD`/`ST` single precision and `LDD`/`STD` double precision into the FPR type map when the register operand is an FPR.
1.1.0 SPARC V9 stack-relative memory references now remove the 2047-byte stack bias before local/argument recovery; integer overflow arguments map from the parameter array's first stack slot at unbiased frame offset 176, and call-site stack stores use the matching offsets. V9 `MULX`, `SDIVX`, and `UDIVX` retain their 64-bit architectural operations as explicit intrinsics.
1.1.0 SPARC V9 prototype-backed scalar `float` returns use `%f0`, and `double` returns use `%d0` (Capstone register alias `%f32`). Scalar parameters follow parameter-array slots: singles use the right-hand `%f` register (`%f(2n+1)`), and doubles use `%d(2n)` (Capstone aliases `%f(32+2n)`) for slot `n`. Integer/pointer slots 0–5 use `%i0`–`%i5` in callees and `%o0`–`%o5` at calls; overflow stack parameters use their slot offsets after removing the 2047-byte bias. Aggregate member classification, variadic promotions, and full FP alias dataflow remain unsupported.
1.1.0 SPARC `FADDS`/`FADDD`, `FSUBS`/`FSUBD`, `FMULS`/`FMULD`, `FDIVS`/`FDIVD`, `FMOVS`/`FMOVD`, `FNEGS`/`FNEGD`, `FABSS`/`FABSD`, and `FSQRTS`/`FSQRTD` now lift with instruction-matched single/double-width FPR reads and writes and typed arithmetic, move, negation, absolute-value, or square-root operations.
1.1.0 SPARC single/double and V9 64-bit integer conversions (`FITOS`/`FITOD`, `FSTOI`/`FDTOI`, `FSTOD`/`FDTOS`, `FXTOS`/`FXTOD`, `FSTOX`/`FDTOX`) now retain source/destination FPR types and use explicit intrinsics for FSR rounding and exception semantics.
1.1.0 SPARC `SMUL`/`UMUL` now write the low product word to the destination and the high word to `%y`; on V9, the 32-bit result is sign-extended for `SMUL` and zero-extended for `UMUL`. `SMULcc`/`UMULcc` snapshot zero/sign conditions for subsequent branches. `%y` reads zero-extend and writes retain only 32 bits; SPARC carry-set/clear and always/never branch aliases use their architectural conditions.
1.1.0 SPARC `SDIV`/`UDIV` and `SDIVcc`/`UDIVcc` now combine `%y` with the source word as a 64-bit dividend, preserve signed versus unsigned division, expose quotient-overflow saturation as named intrinsics, and sign/zero-extend results on V9. `SDIVcc`/`UDIVcc` branch conditions use the saturated quotient and overflow state; division invalidates the previously tracked `%y` value, matching the architecture's undefined post-divide state.
1.1.0 SPARC `SLL`/`SRL`/`SRA` and V9 `SLLX`/`SRLX`/`SRAX` now lift with architectural 32-bit or 64-bit shift-count masks and signed or unsigned source interpretation; V9 32-bit `SRA` sign-extends its result while `SLL`/`SRL` zero-extend it.
1.1.0 SPARC `ANDN`, `ORN`, and `XNOR` now lift their inverted-operand boolean operations explicitly instead of falling through to generic unsupported-instruction output.
1.1.0 SPARC `ADDcc` and `SUBcc` now produce width-correct arithmetic results and snapshot signed overflow, carry/borrow, sign, and zero conditions. V9 branches select ICC or XCC from the decoded branch operand; default integer branches use ICC.
1.1.0 SPARC `ADDX`/`SUBX` and V9 `ADDC`/`SUBC` aliases now consume the prior ICC carry/borrow bit; condition-setting variants preserve their new carry and overflow state for subsequent branches.
1.1.0 SPARC `ANDcc`/`ANDNcc`, `ORcc`/`ORNcc`, and `XORcc`/`XNORcc` now snapshot sign/zero state while clearing carry and overflow; subsequent ICC/XCC branches and carry-chain operations use the result conditions.
1.1.0 SPARC V9 integer `MOVcc` aliases (`MOVA`, `MOVN`, signed, unsigned, carry, sign, and overflow forms) now select the source or preserve the prior destination according to ICC/XCC state.
1.1.0 SPARC V9 `MOVr` register-condition moves now handle zero, nonzero, negative, nonpositive, positive, and nonnegative tests against the full-width source register.
1.1.0 SPARC V9 single/double `FMOVcc` supports integer ICC/XCC predicates and ordered/unordered four-way FCC predicates; `FMOVr` uses integer register zero/sign tests. Conditional results retain the source precision and preserve the old FPR when false.
1.1.0 SPARC V9 `BRZ`/`BRNZ` and signed-zero BPr aliases (`BRLZ`, `BRLEZ`, `BRGZ`, `BRGEZ`) now test their full-width source register directly, independent of previously set condition codes.
1.1.0 Annulled SPARC unconditional branches (`BA,a` and `BN,a`) now suppress their delay-slot instruction in CFG traversal; `BN,a` fallthrough resumes after exactly one skipped slot, without dropping the following instruction.
1.1.0 SPARC conditional/jump/return CFG blocks now include their architectural delay instruction before computing successors when the slot is not an independent branch target; pseudocode lifts the slot once, so taken and fallthrough paths observe its effects.
1.1.0 Raw-code analysis offers Capstone's Motorola 6809 decoder through `--arch m6809` and Hex to Code, with branch/call/return flow classification, including `PULS ... PC` returns and `PULU ... PC` indirect jumps. The decompiler now has a GNU-style M6809 ABI model (D return/first argument, S stack, Y frame pointer), A/B/D alias tracking, loads/stores, absolute/indexed and indexed-indirect addresses, LEA (including X/Y zero-flag updates), comparisons, accumulator ALU/unary/shift operations, `MUL`, `SEX`, `ABX`, `DAA`, register transfers, stack-frame tracking, mask-ordered `PSHS`/`PULS`/`PSHU`/`PULU` register save/restore modeling, and explicit `ANDCC`/`ORCC` condition-code writes that invalidate stale branch flags. Long conditional branches are normalized with their short aliases; conditions depending on unsupported arithmetic flag details remain explicit `__m6809_condition(...)` pseudocode. M6809 toolchains do not share one ABI; Lens uses this convention heuristically, and ELF loading, broad instruction semantics, debug-register mapping, and corpus validation remain open.
1.1.0 SystemZ scalar BFP register and storage loads (`LER`/`LE`/`LEY`, `LDR`/`LD`/`LDY`) now produce width-typed pseudocode and leave condition codes unchanged.
1.1.0 SystemZ short and long BFP stores (`STE`/`STEY`, `STD`/`STDY`) now write typed FPR values through the normal memory-store path, including stack-local slots, without modifying condition codes.
1.1.0 SystemZ short and long BFP square-root forms (`SQEBR`/`SQEB`, `SQDBR`/`SQDB`) now lift to typed `sqrtf`/`sqrt` calls; the architecture leaves condition codes unchanged for these instructions.
1.1.0 AArch64 `CCMP`/`CCMN` now model conditional 32/64-bit subtract/add flag updates and the encoded fallback NZCV bits, so following conditional branches and selects use the right flags.
1.1.0 AArch64 bitfield lifts now distinguish extract, insert, and insert-zero aliases, implement wrapped 32/64-bit `UBFM`/`SBFM` forms, and apply the architectural write and top masks for `BFM`/`BFI`/`BFXIL`/`BFC`.
1.1.0 AArch64 instructions with a lane-arranged vector destination now retain the arrangement in a named vector intrinsic, including families whose lane semantics are not lifted yet. Lane-selected source operands (for example `v2.s[1]`) retain their element and lane index in the intrinsic call. Accumulator forms include the old destination as an input.
1.1.0 AArch64 scalar SIMD/FP aliases (`bN`/`hN`/`sN`/`dN`/`qN`) now map to their shared vector register state with operand widths; scalar FP register-type propagation now reaches pseudocode, and signed/unsigned integer↔float plus float-width conversions use the decoded source and destination widths.
1.1.0 AArch64 `FCVTZS/ZU`, `FCVTAS/AU`, `FCVTMS/MU`, `FCVTPS/PU`, and `FCVTNS/NU` now use explicit source-format and destination-width intrinsics, preserving rounding (including nearest-even) and avoiding C casts that misrepresent architectural NaN/out-of-range conversion results.
1.1.0 AArch64 scalar `FRINTN/M/P/Z/A/I/X` now lift with their rounding rules and precision retained (`FRINTN` uses the architecture-specific ties-to-even intrinsic); vector rounding forms remain explicit named intrinsics.
1.1.0 AArch64 scalar half-precision `SCVTF`/`UCVTF`, `FCVT`, `FRINT*`, and unary `FNEG`/`FABS`/`FSQRT` preserve 16-bit FP precision; fixed-point `SCVTF`/`UCVTF` retain the encoded fractional-bit count in an explicit intrinsic.
1.1.0 eBPF signed/unsigned 32-bit and 64-bit divide/modulo pseudocode now preserves the ISA's zero-divisor results and signed minimum/−1 wrap behavior without emitting C undefined division expressions.
1.1.0 eBPF 32-bit and 64-bit left, logical-right, and arithmetic-right shifts now mask register/immediate counts to 5 or 6 bits as specified by the ISA.
1.1.0 eBPF `MOVSX` now recovers its 8/16/32-bit sign-extension width from the raw offset field Capstone omits, then applies the correct ALU32 zero-extension or ALU64 sign-extension to the destination.
1.1.0 eBPF legacy `XADDW`/`XADDDW` now remain explicit atomic 32/64-bit add intrinsics instead of losing atomicity in a load/add/store rewrite; compact Capstone memory operands such as `[r1+0x4]` now parse correctly.
1.1.0 eBPF atomic `ADD`/`AND`/`OR`/`XOR` with optional fetch, plus `XCHG` and `CMPXCHG`, now recover their operation from the raw immediate Capstone omits; fetch forms update the source register, compare-exchange uses `R0`, and 32-bit old values are zero-extended.
1.1.0 eBPF `LOAD_ACQ` and `STORE_REL` recover their raw-immediate subtypes from Capstone, use the correct base/result register roles and little-/big-endian register-nibble ordering, and remain explicit width-specific acquire-load and release-store intrinsics.
1.1.0 AArch64 scalar `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB` now remain fused `fma`/`fmaf` expressions with the correct addend and result sign, retaining one-rounding semantics.
1.1.0 AArch64 scalar `FMIN`/`FMAX` and `FMINNM`/`FMAXNM` now remain distinct width-tagged architecture intrinsics, preserving the ISA's different NaN rules rather than collapsing onto C `fmin`/`fmax` behavior.
1.1.0 AArch64 scalar `FMULX` and `FABD` now use width-tagged architecture intrinsics, retaining extended multiply's special zero/infinity behavior and absolute-difference semantics.
1.1.0 AArch64 `FCMP`/`FCMPE` now preserve the unordered/NaN NZCV outcome as well as less/equal/greater flags, so subsequent conditional branches and selects distinguish NaNs correctly.
1.1.0 AArch64 `FCCMP`/`FCCMPE` now conditionally compare scalar FP operands or install the encoded fallback NZCV bits; later branches and selects use the resulting conditional flag state.
1.1.0 Built-in WinINet prototypes now cover the common ANSI `A` forms alongside Unicode `W` forms for open/connect/request/send/option APIs, preserving narrow string and argument types in import call sites; network triage also recognizes Internet write and option calls.
1.1.0 MCP string search now sorts matches by address and accepts an offset, so clients can page through more than the first 500 matching strings.
1.1.0 MCP function/import/export/segment listings, string searches, and cross-reference results now return a consistent page object with `results`, `total`, `offset`, `limit`, and `has_more`, so clients can determine when traversal is complete. MCP decompiler output now marks its 60,000-character cutoff instead of ending silently.
1.1.0 MCP cross-reference results are now address-ordered and paginated with a 500-reference cap per call.
1.1.0 MCP caller/callee graph results are now deduplicated, address-ordered, and paginated; responses include totals and per-direction continuation flags so clients can traverse large call graphs without silent truncation.
1.1.0 MCP disassembly now stops at marked data and the current segment boundary, so a request beginning near executable data cannot decode into non-code bytes or a neighboring mapping.
1.1.0 The stdio MCP server now supports both the 2026-07-28 stateless request envelope and legacy initialize negotiation, allowing current clients to use modern discovery while preserving backward compatibility.
1.1.0 MCP setup instructions now quote app, checkout, and target paths for shell safety when paths contain spaces, and include `codex mcp list`/`claude mcp list` verification plus the Codex desktop configuration-sharing note.
1.1.0 MCP tool definitions now declare their read-only/idempotent behavior; modern clients also receive machine-readable structured results for JSON-returning analysis tools.
1.1.0 Built-in assistant commands now disable Claude's built-in and configured MCP tools and run Codex in a read-only sandbox; saved, untouched defaults upgrade automatically while custom commands remain unchanged.
1.1.0 SystemZ `RLL`/`RLLG` rotate the selected source register by the low 5/6 bits of the decoded shift amount; the 32-bit form preserves the destination's high fullword and both forms leave condition codes unchanged.
1.1.0 SystemZ `RISBG`/`RISBGN` and high/low variants now model rotated bit-range insertion, wrapping bit numbering, zero-remaining-bits behavior, and the instructions' differing condition-code effects.
1.1.0 SystemZ `RNSBG`, `ROSBG`, and `RXSBG` now lift selected-range AND/OR/XOR, preserve unselected destination bits, model test-only mode, and set zero/nonzero condition state from the selected result.
1.1.0 SystemZ byte-reversing loads (`LRVH`/`LRV`/`LRVG`), stores (`STRVH`/`STRV`/`STRVG`), and register operations (`LRVR`/`LRVGR`) now reverse bytes at the correct width while preserving unaffected register bits; condition codes remain unchanged.
1.1.0 SystemZ storage-to-storage `MVC` now lifts as an architecture-specific byte-copy intrinsic with the encoded 1–256 byte length, preserving MVC's bytewise overlap behavior; `CLC` models unsigned bytewise field ordering through `memcmp` condition codes. Zero-base storage operands are accepted by the SystemZ address parser.
1.1.0 SystemZ `CLI` now compares the addressed storage byte against an 8-bit immediate as an unsigned value, preserving the condition code used by subsequent branches.
1.1.0 SystemZ `NC`, `OC`, and `XC` now emit bytewise storage-operation intrinsics that return the operation's zero/nonzero condition state; `CLC` snapshots its lexicographic comparison result at the compare instruction so later writes cannot change a pending branch condition.
1.1.0 SystemZ `MVN` and `MVZ` now preserve the untouched nibble while moving numeric or zone nibbles bytewise, and `TR` models table-based byte translation; each uses an explicit storage intrinsic with the encoded field length and leaves condition codes unchanged.
1.1.0 SystemZ `TRT` now snapshots a single scan result, conditionally updates GPR1/GPR2 from the first nonzero table byte, and models all three reachable condition-code outcomes (no match, match before end, match at end).
1.1.0 SystemZ `MVI`/`MVIY` now store the low byte of their immediate, and `TM`/`TMY` snapshot the masked-byte test result with the correct CC0/CC1/CC3 states (CC2 is unreachable).
1.1.0 SystemZ register mask tests `TMHH`/`TMHL`/`TMLH`/`TMLL` (and `TMH`/`TML` aliases) now select the correct 16-bit GPR slice and distinguish mixed bits by the leftmost selected bit, including condition code 2.
1.1.0 SystemZ `ICM`/`ICMY`/`ICMH` now insert selected memory bytes into the low or high GPR word while preserving unselected bytes and set CC0/CC1/CC2 from the inserted field; `STCM`/`STCMY`/`STCMH` now store the selected bytes in order without changing flags.
1.1.0 SystemZ `IC`/`ICY` now update only the low byte of a GPR, and storage logical-immediate forms `NI`/`NIY`, `OI`/`OIY`, and `XI`/`XIY` update one memory byte and snapshot its zero/nonzero condition state.
1.1.0 SystemZ `IIHF`/`IILF` and `IIHH`/`IIHL`/`IILH`/`IILL` now insert immediate 32-bit or 16-bit fields into the correct GPR positions while preserving all other bits.
1.1.0 SystemZ 32-bit `SLL`/`SRL`/`SRA` now use the architectural six-bit shift count; counts of 32–63 clear the logical result or sign-fill arithmetic right shifts instead of wrapping modulo 32.
1.1.0 SystemZ `LM`/`LMY` and `STM`/`STMY` now lift wrapped low-word register ranges; `LMH`/`STMH` lift the matching high-word forms. Loads preserve the untouched GPR half and snapshot the load base before updating any register.
1.1.0 SystemZ `LMD` now loads a wrapped GPR range from separate high-word and low-word storage streams, computing both storage addresses before modifying the first register.
1.1.0 SystemZ `STOC`/`STOCG`/`STOCFH` now conditionally update the low word, full GPR, or high word of storage from the current condition-code mask, leaving CC unchanged.
1.1.0 SystemZ `LOCFH`/`LOCFHR` now conditionally insert a memory or register low-word source into the destination GPR high word while preserving its low word and condition code.
1.1.0 Flat jump-table switch structuring now handles cases that conditionally break to a shared continuation or return through a single-entry return block, while the other arm follows a linear case body. Conflicting exits, case-entry overlap, and other conditional flow retain the label/goto fallback.
1.1.0 The decompiler now recovers a conditional-diamond value when one arm assigns a temporary and the other keeps a safe value defined before the branch; missing or side-effecting reaching values retain the prior fallback.
1.1.0 Conditional value recovery now follows forward single-successor arm paths of up to 32 blocks before a two-way merge, requiring no side entries and stable safe values on both paths; source candidates, reaching-state memory, and path-pair search are capped per function.
1.1.0 Conditional-diamond recovery now checks value inputs against writes on the path that selects each value, allowing unrelated writes on the opposite arm while still requiring branch conditions and pre-branch fallback values to remain stable.
1.1.0 Safe temporary values can now reach a conditional block from earlier forward basic blocks when every predecessor agrees; reassignments to the value or its inputs stop propagation, and loop-carried candidates remain conservative.
1.1.0 Pure arithmetic and cast expressions now propagate across unique forward CFG edges, stopping at destination/input reassignment and register writes whose statement order is unavailable; source trees and per-function AST growth are bounded, with deterministic candidate ordering.
- 0.6.529: Mach-O chained-fixup parsing now uses checked table/address arithmetic, bounds segment traversal, decodes multi-start overflow arrays with per-segment limits, and stops malformed pointer chains at page boundaries.
- Expand the existing 200-program system-binary run into a repeatable corpus covering ELF, PE, Mach-O, stripped files, dylibs, and Go/Rust/Swift; fix crashes and incorrect results found by it.
- Performance on 100 MB+ files: after compact listing ranges, GitHub Actions analyzed a 104,865,792-byte synthetic ELF with a 100 MiB file-backed segment and 128 MiB of virtual zero-fill in 3.576 s at 212.82 MiB peak RSS (120-second and 384-MiB limits). The earlier 0.6.505 run measured 134,225,920 bytes in 2.520 s at 267.77 MiB. Lens avoids per-segment zero-fill allocations and reads virtual zeros lazily. In 0.6.521, unexplored bytes use compact ranges with virtual 32-byte display rows; listing/value search also skips virtual byte rows and scans compact records. Background analysis exists, while incremental analysis/rendering and broad real-binary benchmarks remain open. Parsed file-backed sections now share one source image instead of copying every section; benchmark evidence is pending. Call and caller adjacency plus switch destinations are indexed once during analysis; graph expansion uses bounded indexes and retains its visible-neighbor caps, crossing edges, and truncation notices. The 0.6.529 scales graph curve tessellation with zoom and edge density to cut repeated painting at the edge cap. Overview and raw/ASAR size totals now saturate on extreme input; ASAR extraction streams entries and validates their ranges before writing.
- 0.6.556: user-triggered data definitions, pointer-table promotion, array definitions, and function creation now schedule re-analysis on a worker thread. The existing analysis remains navigable while it runs; repeated edits coalesce into one follow-up pass, and the status bar reports background progress. GitHub unit, smoke, golden-analysis, and Apple Silicon packaging gates passed; this is background full re-analysis, not incremental analysis.
- 0.6.559 candidate: bounded per-section entropy evidence is visible in the overview, offers address navigation, and appears in CLI/JSON; the source-based estimate is 50.2%. GitHub Actions run [46315216079](https://github.com/ker0s3ner/Lens/actions/runs/46315216079) passed unit, smoke, golden-analysis, and Apple Silicon packaging; publication was skipped on the draft PR.
- 0.6.558 candidate: dense call-graph edges and arrowheads use shared meshes with zoom-specific allocation; node labels are cached and demangler panics fall back to raw symbols. Static and dynamic malware triage adds crypto/file capability clues, decorated API normalization, bounded read → crypto → file-mutation sequences, call-site navigation, and human-readable UI/JSON labels. GitHub Actions run [46310328236](https://github.com/ker0s3ner/Lens/actions/runs/46310328236) passed unit, smoke, golden-analysis, Apple Silicon packaging, and artifact upload; release publication was skipped on the draft PR. The source-based re-audit estimates 50.1% weighted capability (approximate 46.6–53.6% uncertainty); runtime equivalence remains unverified. No local build or runtime validation was performed.
- 0.6.557 candidate: extend successful step-over output capture to remote-debugger BOOL results and process/thread exit codes, and interpret the three NT process debug-information classes captured in 0.6.556. GitHub Actions run [46306724019](https://github.com/ker0s3ner/Lens/actions/runs/46306724019) passed unit, smoke, golden-analysis, and Apple Silicon packaging; release publication was skipped on the draft PR. The source-based re-audit estimates 49.9% (approximate 46.4–53.4% uncertainty); the 50% target remains unmet.
- 0.6.529: function flow-graph layout now marks cycle edges across disconnected CFG components and assigns longest-path layers with one topological pass, replacing up to 200 full-edge relaxation scans; rendering culls offscreen edges and avoids a duplicate point-buffer allocation per edge.
- Add a repeatable regression suite with golden outputs for disassembly and pseudocode; the repository has targeted unit tests, but not this corpus-level suite.

## Phase 2 - Analysis depth
- 0.6.529: PDB pointer-to-procedure types now use C function-pointer declarators and retain their return pointer depth; struct field sizing recognizes these declarators as pointers.
- 0.6.529: PDB pointer-to-array types now retain valid C declarator precedence and pointer-size layout.
- 0.6.529: PDB prototype extraction now balances nested callback signatures instead of splitting at an inner function-type arrow.
- 0.6.529: Thumb TBB/TBH recovery resolves table bases loaded into registers by ADR, PC-relative ADD/SUB, literal pools, or paired `movw`/`movt` constants.
- 0.6.529: Thumb-2 literal-pool base lookup reads the pointer using target byte order and the aligned architectural PC value.
- 0.6.529: ARM32 indexed `ldr pc` switch tables resolve bases built with ADR, PC-relative ADD/SUB, literal loads, or `movw`/`movt`; absolute and signed-relative table entries retain bounded code validation.
- 0.6.529: Thumb-2 `ldr pc, [base, index, lsl #2]` switch tables now resolve absolute or signed-relative entries with PC-derived ADR/ADD/SUB, literal-pool, and `movw`/`movt` bases; loaded Thumb mode bits are cleared before validating code addresses.
- 0.6.529: x86/x64 indirect jump tables now resolve scaled-index memory forms with RIP-relative LEA or immediate-MOV base setup.
- 0.6.529: x86/x64 indirect tail jumps now resolve targets built by bounded register MOV/LEA chains within the terminal basic block and add those known function/import edges to caller and xref data.
- 0.6.529: ARM32 and Thumb indirect tail jumps now follow bounded MOV/MOVW/MOVT, ADR, PC-relative ADD/SUB, and PC-relative literal-load chains to validated function/import targets.
- 0.6.529: ARM64 indirect tail jumps now resolve bounded ADR/ADRP plus immediate ADD/SUB chains, validating targets against known functions, executable symbols, and import slots.
- 0.6.529: RISC-V indirect tail jumps now resolve bounded AUIPC/LUI plus ADDI chains, apply signed PC-relative offsets and JALR low-bit clearing, and classify JALR with x0/zero as a jump rather than a call.
- 0.6.529: PowerPC `bctr` tails now resolve bounded `lis`/`addis`/`addi` or `lis`/`ori` values loaded into CTR when the result matches a known function, executable symbol, or import slot.
- 0.6.529: single- and double-precision PowerPC and RISC-V `fmadd`, `fmsub`, `fnmadd`, and `fnmsub` instructions now remain explicit fused `fmaf()`/`fma()` expressions in pseudocode, preserving fused rounding semantics and correct operand/result negation.
- 0.6.529: RISC-V `fmin`/`fmax` and Zfa `fminm`/`fmaxm` now render as explicit calls, retaining the base and NaN-propagating operation semantics plus signed-zero ordering.
- 0.6.529: flat switch structuring now retains adjacent forward fallthrough between case blocks rather than falling back to raw gotos.
- Extend switch/jump-table recovery beyond x86, ARM64 and basic Thumb TBB/TBH tables to additional ARM/Thumb patterns, RISC-V, MIPS and PowerPC; common absolute-table forms and Thumb register-based PC tables are implemented, while more compiler idioms and corpus validation remain.
- Vtable, RTTI and Objective-C / Swift metadata recovery. Itanium RTTI names are available; 0.6.521 names simple MSVC PE vftables using validated Complete Object Locator and type-descriptor records. Template and other unsupported decorated names remain open.
- Extend function-boundary recovery beyond ELF `.eh_frame`, PE `.pdata` and Mach-O `LC_FUNCTION_STARTS` / `__unwind_info`; add more robust malformed-table handling and additional format-specific tables. The 0.6.529 release also reads uncompressed ELF DWARF `.debug_frame` FDEs, including DWARF32/64 record lengths, target endianness/address size, and bounded section-relative CIE references; relocatable objects and nonzero segment-selector layouts remain excluded.
- Improve constant propagation and broaden no-return, tail-call and thunk detection beyond the current known names/prototypes and direct-target cases.
- Function-level no-return inference now follows reachable CFG exits and propagates known terminal calls to a fixed point; a non-returning call on one branch no longer classifies a function with another returning branch as no-return.
- Better data-vs-code discrimination and string / array / pointer-table typing.
- 0.6.554 candidate: recognize valid NUL-terminated UTF-8 and target-endian UTF-16 strings in file-backed non-executable segments, including Unicode surrogate pairs; discard malformed encodings and skip decoded outputs above 1 MiB.
- Debug info: DWARF names, prototypes and supported type layouts are available, with adjacent dSYM lookup. DWARF C++ classes now import known non-virtual base subobjects as nested fields at their recorded offsets; virtual-base layouts, broader C++/Rust/Swift type support, and PDB coverage remain incomplete.
- DWARF fixed member offsets accept both `DW_OP_plus_uconst` and equivalent nonnegative constant-plus expressions; dynamic or unsupported expressions remain excluded from recovered layouts.
- DWARF class DIEs now import as struct layouts, with known non-virtual base subobjects represented as nested fields after record-bound validation. Virtual inheritance remains excluded because runtime vbtable adjustment is not resolved.
- DWARF array declarations retain all direct dimensions and calculate bounds with signed lower indices. Fixed dimension counts also contribute checked element byte sizes when importing array members; unknown or overflowing extents are rejected.

## Phase 3 - Decompiler
- 0.6.554 candidate: recover typed indexes into standard C flexible-array members from byte offsets, including member paths for struct-valued elements; the runtime extent stays unknown.
- 0.6.554 candidate: structure header-tested counting loops with multiple back-edge blocks as C-style `for` loops when every latch applies the same safe induction updates; preserve unrelated preheader statements and fall back for mismatched or unsafe updates.
- 0.6.554 candidate: recover every fixed array dimension in struct-member pseudocode paths from validated byte offsets, including nested arrays of structs; malformed or size-inconsistent declarations remain unresolved.
- 0.6.554 candidate: read `EF_ARM_ABI_FLOAT_HARD` from ELF metadata and use prototype-backed scalar AAPCS32 VFP argument/return locations for ARM32/Thumb; align doubles to even single-register slots, spill exhausted candidates to the stack, and preserve base AAPCS for soft-float/unspecified files. HFA, variadic VFP, and full S/D alias dataflow remain unsupported.
- 0.6.554 candidate: map supported DWARF register-resident local names/types into the shared pseudocode path for AArch64, ARM32/Thumb, RISC-V, MIPS, PowerPC, M68k, and eBPF; match supported non-x86 frame-pointer-based stack locals against observed generic-decompiler slots. Import supported base ELF BTF aliases, layouts, enums, and mapped globals with bounded parsing. Conflicting records and unsupported registers remain generated/unknown; CFA-only/moving stack locations, CO-RE, and split BTF are not imported.
- 0.6.549: resolve missing function, parameter, and local names/types plus frame bases through bounded same-compilation-unit DWARF abstract-origin and specification references.
- 0.6.548: import supported DWARF frame-based x86 local names and types into pseudocode declarations, retaining fallbacks for ambiguous and optimized locations.
- 0.6.529: calls inherit explicit or body-inferred return types through a bounded post-order slice of the callee graph (12 functions, depth 4, 8 callees per function, 256 instructions per function); this removes the requirement to open each short-chain callee manually while keeping first-render work capped.
- 0.6.529: prototype and user-assigned parameter types now seed the ABI's actual argument-register or stack-slot variables before inference, fixing enum/type seed mismatches such as a RISC-V `a1` register colliding with the pseudocode name `a1`; inferred pointer/scalar types also appear in unprototyped parameter declarations.
- 0.6.529: MIPS Release 6 `min`/`max` now render as explicit `fmin`/`fmax` operations, preserving IEEE `minNum`/`maxNum` NaN suppression and signed-zero behavior instead of selecting with a comparison ternary.
- 0.6.529: MIPS `$f0`–`$f31` now have independent tracked register identities; single/double instruction forms seed type propagation and typed declarations, while mixed-width use stays conservative.
- 0.6.529: MIPS `movt`/`movf` now consume the same selected FCC state as `bc1t`/`bc1f`, preserving conditional GPR value flow after a floating-point compare.
- 0.6.529: MIPS `mfc1`/`mtc1`, `dmfc1`/`dmtc1`, and `mfhc1`/`mthc1` preserve floating/general-register bit transfers, including MIPS64 word sign extension and low-word retention on high-half writes.
- 0.6.529: signature lookup follows typed dereferenced function-pointer slots, pointer-offset targets, conditional targets, and pointer-returning calls, so both return and argument types reach pseudocode; pointer-to-function-pointer declarators are accepted.
- 0.6.529: enum type recovery now follows final CFG-edge register definitions as well as ordinary statements, and includes those definitions in its bounded propagation passes.
- 0.6.529: inferred function return types now merge compatible scalar return paths using target-aware C conversions, while enum, pointer, and incompatible return types remain conservative.
- 0.6.529: convergent constant propagation now updates final register definitions in the merge block, preserving the same agreed value for downstream blocks unless an assignment barrier intervenes.
- 0.6.529: convergent copy propagation now admits pure conditional expressions when all branches are side-effect-free; loads, calls, and opaque expressions remain blocked from duplication.
- 0.6.529: iterative pseudocode type recovery now bounds fixed-point rounds by distinct destination variables, avoiding redundant passes proportional to repeated writes.
- 0.6.529: natural-loop detection now uses immediate dominators with linear CFG storage instead of disabling loop structuring above 512 blocks; loop-region scans are capped, and irreducible, unsafe, or over-budget regions remain explicit gotos.
- 0.6.529: final CFG-edge register definitions now participate in expression type inference, giving downstream member access and cast formatting the same recovered register types as ordinary assignments.
- Type recovery and propagation across calls is expanding; consistent repeated assignments, conservative null-pointer branch merges, and newly compatible signed/unsigned scalar merges now keep more local declarations typed. Arithmetic follows known integer widths and signedness across assignments and conditional values while pointer/integer conflicts remain unknown. 0.6.528 resolves target-model `long`, pointer-sized aliases, and Windows scalar/pointer aliases for known binary formats, and carries the normalized widths through expression and return inference. `long double` and fixed-width C++ character types retain scalar semantics. When no prototype is available, consistent typed return expressions now infer the function return type, allowing null exits for pointer returns. Typed prototype returns, recursive enum returns, struct-field access, fixed-array indexing, nested records, pointer typedefs, normalized indexed struct-array paths, nested array members, and prototype casts for unknown call arguments are implemented. Jump-table switches with standalone cases now also structure when every case returns; broader SSA-based propagation, variable-length arrays, and more complex loop/switch reconstruction remain.
- Pointee types now survive dereferences through integer pointer offsets, including offsets propagated through prototype-typed parameters, local pointer variables, and conditional pointer expressions; known pointer-valued offsets are rejected.
- Conservative temporary-copy and constant propagation now flow through forward single-predecessor blocks in one address-ordered pass, while skipping backward edges and stopping at reassignment barriers. Pseudocode now removes dead generated temporary chains to a fixed point within a function; broader CFG-aware SSA, dead-code elimination, and more complex loop/`switch` structuring remain planned.
- Floating point, SIMD / NEON / SSE, 64-bit arithmetic idioms, and broader calling-convention inference. Unreleased work now preserves unsigned comparisons, arithmetic, and logical shifts across the covered RISC-V, ARM, MIPS, and PowerPC instructions; RV64 word arithmetic and shifts explicitly sign-extend 32-bit results. M68k LINK/A6 frames now recover stack parameters from the correct first-argument offset. Call-site stack-argument collection now covers x86 cdecl/stdcall, System V x64, Windows x64, and AArch64; other conventions remain planned.
- Thumb/Thumb-2 in the main loader and additional PPC extras.
- Interactive pseudocode variable renaming and validated local retyping are available and persist per function; navigation and synchronization with disassembly still need improvement.

## Phase 4 - Type system and libraries
- 0.6.554 candidate: parse standard trailing C flexible-array members only as the final member of a nonempty struct; calculate the fixed header size and member alignment without inventing an extent. Reject unions, leading flexible arrays, and later members.
- 0.6.547: add typed Objective-C runtime and dyld signatures to improve Mach-O call-site context; deeper Objective-C/Swift metadata and message-send type recovery remain open.
- 0.6.532: CodeView multidimensional and strided arrays retain every valid dimension and reject inconsistent byte extents; unsigned enum values through `u64` are preserved in declarations; PDB virtual inheritance exposes the fixed `vbptr` but leaves dynamically adjusted base placement unresolved.
- 0.6.529: fixed and multidimensional array typedefs now receive checked element counts, total sizes, and element alignment, including pointer-element arrays; record fields retain every dimension and applied array aliases expand into navigable offsets.
- Expand the C-like type parser: structs, unions, basic enums, scalar/pointer/function-pointer aliases, bounded fixed and multidimensional array typedefs, nested records, bounded field arrays, scoped `#pragma pack` and simple packed integer bitfields are supported; compiler-specific bitfield ABI/layout rules remain.
- 0.6.560 candidate: extend Windows registry prototypes across ANSI, Unicode, and native Nt/Zw key/value APIs, improving static pseudocode and debugger argument interpretation; expand configuration-removal import evidence.
- Extend the built-in/user prototype library and improve type propagation from prototypes into variables, memory accesses, and pseudocode. Built-in entries now cover Windows service management/status and driver loading, Unicode registry enumeration and value access, WinHTTP/WinINet request/download flows, and Credential Manager read/write/delete APIs with typed pointer arguments.
- Generate and ship broader versioned signature/type libraries from system libraries (libSystem, libc, MSVC CRT and platform frameworks); the current built-in prototype set is not a complete type library.

## Phase 5 - Debugger
- 0.6.560 candidate: correlate bounded observed registry key-open activity with later value/key removal; preserve ordered call sites and trace steps, and show a readable dynamic-trace label. The correlation does not prove key identity or API success.
- 0.6.547: dynamic behavior review now labels Objective-C runtime reflection separately, normalizes Mach-O leading underscores across API families, and keeps labels heuristic rather than verdicts.
- 0.6.529: typed Mach VM read/write/allocate/map/protect/region calls, task/thread status and lifecycle APIs, and reported Mach return-status summaries extend macOS runtime call review.
- 0.6.529: native Linux debugging reads the AArch64 `NT_PRSTATUS` register set and up to 128 bytes of paused target memory for local children and attached processes.
- 0.6.529: native macOS debugging captures x86_64 or AArch64 general registers from paused local-child and attached sessions; attached snapshots travel through the isolated helper, and capture errors are added to debugger events.
- 0.6.529: native macOS local-child and attached sessions read up to 128 bytes from a paused target through a Mach task port and `mach_vm_read_overwrite`; task-port permission errors are surfaced, and reads are unavailable while the process is running.
- A native tracer handles local launches on macOS/Linux and has shipped macOS process attach and Linux single-PID/TID attach in 0.6.527, subject to host ptrace policy. The 0.6.529 attaches every existing Linux thread after bounded stable enumeration, follows later thread clones plus fork/vfork child processes, and provides Linux x86_64/AArch64 register snapshots plus bounded paused-target memory reads. macOS local-child and attach sessions expose x86_64/AArch64 register snapshots and bounded paused-memory reads; remote sessions, process-tree selection, and Windows debug API support remain open.
- Improve target/session management, platform coverage, reconnect/error recovery, and debugger UI synchronization.
- Debugger startup now rejects zero/overflowing process IDs and malformed host/port endpoints before launching LLDB; bracketed IPv6 and nonzero 16-bit ports are accepted.
- Correlate runtime traces with static capabilities, imports, protections, packing/entropy clues, and suspicious behavior categories; keep every signal explainable and clearly labeled as heuristic triage rather than a malware verdict. 0.6.521 adds static and dynamic triage coverage for Windows process/thread/module enumeration and thread-control APIs with typed signatures and API-specific outcomes. Toolhelp flags, process/thread access rights, remote-memory protections, remote-thread flags, suspend counts, and native system/process/memory information classes are symbolized beside their raw values; system-information queries have a separate category. 0.6.527 highlights bounded remote-allocation → write → thread-control call sequences; 0.6.528 adds an observed memory-protection-call stage before thread control, without claiming the protection flags or API effects succeeded.
- 0.6.554 candidate: connect import-based triage signals to bounded direct-call and import-slot callsites in the overview; normalize platform symbol decoration, identify the containing function, navigate to disassembly, and keep lookup off the UI frame path. Dynamically resolved APIs and unresolved indirect targets remain outside this static evidence list.
- 0.6.554 candidate: opt-in local-launch behavior tracing previews up to 64 bytes from selected file, remote-process-memory, registry-value, and network write buffers. The captured input bytes stay attached to the call event and JSON/TSV exports; they do not prove a write succeeded. Stack-passed arguments now account for x86/x64 entry return addresses and Windows x64 shadow space.
- 0.6.554 candidate: apply AAPCS64 floating-point argument and return placement from known prototypes in generic decompilation; use v0–v7 before stack overflow and preserve the separate x0–x7 integer/pointer bank, select v0 for floating-point returns, and conservatively invalidate whole vector registers across calls.
- 0.6.529: correlate bounded observed write APIs with a later process launch or runtime code load, and export both ordered call sites. Generic `write` may target a socket or other descriptor; temporal correlation does not identify a file path, prove the write succeeded, or establish causation.
- 0.6.529: interpret `WriteFile` and `WriteProcessMemory` BOOL results separately from output byte counts; preserve NT write status and completion/byte-count output distinctions; identify `WriteFileEx` as asynchronous; distinguish stdio element counts from POSIX write byte counts.
- 0.6.529: classify Linux `process_vm_writev`, macOS `mach_vm_*`/`task_*_for_pid`, and native remote-thread APIs in the process-injection event family, while keeping cross-process read APIs under memory inspection.
- 0.6.529: type `CheckRemoteDebuggerPresent`, `Nt/ZwSetInformationThread`, and `OutputDebugStringA/W`; summarize the `IsDebuggerPresent` result and separate remote-check API success from its debugger-presence output.
- 0.6.529: type and dynamically flag `Nt/ZwQueryInformationThread`; symbolize common information classes such as `ThreadHideFromDebugger` and `ThreadBreakOnTermination`.
- 0.6.529: import typed process-image path APIs and summarize BOOL success separately from returned character counts during runtime review.
- 0.6.529: symbolize process-image path format flags as Win32 or native device paths.
- 0.6.529: correlate observed process enumeration with later targeted process-control calls inside bounded trace windows; highlight and export both call sites, while labeling the match heuristic because PID identity and API success are not established.
- 0.6.529: highlight bounded image-unmap → memory-map/write → thread-context → resume API sequences as process-hollowing heuristics, and type NT unmap calls; ordering does not establish target identity or API success.
- 0.6.529: symbolize Linux `ptrace` request codes and report request-dependent return semantics, including PTRACE_PEEK data results and errno ambiguity for -1.
- 0.6.529: Linux attach follows fork and vfork child processes alongside clone-created threads; pause, kill, memory reads, and orderly detach account for all followed process groups.
- 0.6.529: orderly Linux attach-helper shutdown waits for running traced threads and fork/clone children to stop before detaching.
- Watched API events record whether the analyst stepped over the call; when its prototype is non-void, Lens captures the ABI return register only after execution reaches the validated next instruction.
- Dynamic trace review now correlates adjacent PCs at call instructions to known callees, matches those callees to explainable static behavior signals, and highlights observed caller-to-callee transitions in order for defensive review.
- 0.6.523: correlate observed memory-write APIs followed within 256 trace instructions by remote-thread/APC-control APIs; highlight both call sites in the debugger and export the sequence with PCs/steps as explicitly heuristic evidence.
- 0.6.527: add bounded remote-allocation → memory-write → thread-control correlation, ordered API names, first/last steps and PCs, clickable navigation, and backward-compatible JSON fields; matches remain call-site heuristics rather than proof of successful behavior.
- 0.6.528: correlate bounded memory-write → memory-protection-call → thread-control sequences and add the same call stage to allocation/write/control matches; legacy sequence names and JSON fields remain available.
- The LLDB debugger can opt in to temporary breakpoints at up to 64 direct or import-slot API call sites linked to static behavior clues; live hits show the caller, imported API, matching heuristics, and effective severity. These watchpoints are limited to local launches and may change execution timing.
- Extend structured runtime events beyond debugger stops and statically flagged API call sites to capture completed process, filesystem, registry, memory, anti-debugging, and network activity alongside the instruction trace. Current API-family labels include cryptography, credential-store access, persistence, process-injection primitives, and sandbox; they are name-based labels for watched calls, not operating-system event telemetry. Behavior call-site events retain ABI register arguments for x64 System V/Windows and AArch64, plus prototype-labeled stack arguments for x86 cdecl/stdcall and stack-passed arguments for the other supported ABIs. Known API flags/modes are symbolized with OS-specific tables next to their raw values. Explicit opt-in previews are bounded for narrow C strings and common Windows UTF-16 aliases; generic platform-specific wide-string encodings remain open.
- 0.6.529: watched-call events expose their captured raw registers, stack words, and bounded string previews in expandable event details, trace JSON, and copied event JSON so the analyst can inspect original evidence alongside decoded arguments.
- Decode hardware processor trace streams (such as Intel PT) and connect them to static analysis; the current instruction trace is bounded LLDB single-stepping, not hardware trace decoding.

## Phase 6 - Scripting and plugins
- Expand and document the existing Rhai script API to cover annotations, types, xrefs, decompiler output, and safe UI actions.
- Improve the existing `.rhai` plugin workflow with examples, discovery/management, error reporting, and a compatibility/versioning story. A basic embedded runtime and load/on-open hooks already exist; there is no stable native plugin ABI or package manager.

## Phase 7 - Formats and CPUs
- 0.6.529: Mach-O chained-fixup import recovery now covers 32-bit, 64-bit, and ARM64e pointer formats, with checked multi-start page traversal; compressed symbol pools remain unsupported.
- Firmware, raw flash dumps, kernels, Android DEX / APK, Java class, .NET IL, WebAssembly, Mach-O fileset.
- More processors: deepen SPARC register-window/annul handling and SystemZ condition-code/prototype coverage; add AVR, 6502, Z80, SuperH, and TriCore. Basic Motorola 68000 decode and core arithmetic semantics are implemented via Capstone; more instruction families and corpus validation remain.
- Proper per-CPU semantics for each, not just text classification.

## Phase 8 - Workflow and UI
- Promote the new versioned per-file annotation container into a user-managed project database with project naming, migration, and multi-file sessions. Per-file annotations, undo/redo for supported edits, bookmarks, multiple views, and a function graph already exist.
- Extend xrefs consistently across pseudocode, graph and all data references; xref lists, listing comments, segment pointer scans, and pointer members in applied types already produce xrefs.
- Add a dedicated synchronized structure/data pane; top-level inferred arrays and pointer-table definitions can now be persisted and browsed from Lists, while fixed arrays inside applied types already expand into individually navigable elements and pointer-array entries produce xrefs. Improve local/global search.
- Improve collaboration and interchange; IDC/Ghidra script and JSON/map exports and partial IDC/Ghidra import already exist, but richer database import remains.

## Done so far (toward parity)
- 0.6.521: store unexplored byte ranges compactly and materialize their 32-byte listing rows on demand; expose virtual display-row counts separately in analysis JSON.
- 0.6.521: search listing text and values directly from compact analysis records, avoiding scans over virtual rows that contain no searchable text.
- 0.6.521: structure standalone jump-table case blocks when every case returns, even when there is no common continuation block.
- 0.6.521: type common Toolhelp and PSAPI process/thread/module enumeration calls, flag them under dedicated explainable behavior categories, and interpret snapshot handles and BOOL enumeration results in runtime events.
- 0.6.521: symbolize Toolhelp snapshot combinations, OpenProcess/OpenThread access masks, VirtualAllocEx/VirtualProtectEx protections, and CreateRemoteThread flags.
- 0.6.521: classify Nt/ZwQuerySystemInformation calls separately and decode system, process, and virtual-memory information-class arguments.
- 0.6.521: recover simple MSVC PE vftable class names using validated x86 absolute-VA or x64 image-relative RTTI structures.
- 0.6.520: import PDB global data type spellings alongside names; surface them in the Data list and address comments, use direct struct/union fields for listing names, and add pointer-member xrefs from validated layouts.
- 0.6.520: expose imported PDB global types and debug layouts through the script snapshot and CLI JSON handoff.
- 0.6.520: feed recovered PDB scalar, pointer, and qualified global types into automatic data-width and pointer classification.
- 0.6.520: seed decompiler type propagation from PDB global symbols so dependent local values and dereferences can retain known types.
- 0.6.520: distinguish Registry status returns, registration atoms/handles, and BOOL results; summarize common Unix descriptor, mapping, allocation, process, I/O, and zero-status conventions.
- 0.6.519: runtime events now appear inline beside their exact instruction-trace step, with severity-based color, API/category labels, message tooltips, and click-through to mapped event addresses.
- 0.6.519: unaligned pointer-table discovery scans each shifted alignment once, avoiding quadratic rescans and excessive overlapping table records on long pointer runs.
- 0.6.519: trace records, copied event JSON, and event TSV share stable runtime-event IDs for direct cross-export correlation.
- 0.6.519: the runtime-event panel shows each stable ID, matching the trace and clipboard exports.
- 0.6.519: inline trace badges identify event severity in text as well as color for easier scanning.
- 0.6.519: process triage matches generic `system` calls exactly, avoiding false process-execution labels on unrelated APIs.
- PE PDB ingestion now imports validated global data symbols into Lens's existing data-name path alongside function and public symbols.
- Add WinINet open/connect/request/send/read/option/close and URL download prototypes; classify their call sites as network behavior so static clues can arm runtime review.
- Windows Credential Manager write/delete APIs now join read/enumeration calls in static credential-store clues and dynamic event categories, with typed credential and target arguments.
- Static behavior clues now recognize Windows registry enumeration and service start/configuration/driver-load APIs; built-in prototypes expose their typed names, buffers, handles, status outputs, and service configuration arguments to pseudocode and runtime triage.
- Watched behavior API calls now retain their expected return address; Step over records completion only when the debugger stops there and captures the architecture's ABI return register for non-void prototypes, carrying both details into JSON/TSV event exports.
- Dynamic events recorded during active tracing now link to a one-based UI trace step and a zero-based `trace_step` export position; the position is cleared when the user clears the trace.
- Stepped-over Windows behavior events now pair raw ABI return values with conservative BOOL, registry status, NT status, HRESULT, or handle-result hints in the debugger and JSON/TSV exports; unrecognized conventions remain uninterpreted, and hints describe reported results rather than proof of system effects.
- Debugger stop and behavior events now retain their trace position when captured during an active trace; JSON/TSV handoffs can align call outcomes with the bounded instruction sequence.
- Dynamic API triage now groups Windows service start/delete and driver-loading calls with persistence, and includes native registry enumeration/deletion calls in registry events.
- Functions without prototypes now infer a return type from consistent typed return expressions, while conflicting or untyped returns conservatively retain the architecture-width integer fallback.
- Call graph edge rendering now draws its bounded curve samples and arrowheads directly, avoiding per-edge heap-vector allocations on every frame.
- Call graphs now read pre-indexed function callers and switch destinations, avoiding per-expansion xref and instruction scans while keeping depth, node, neighbor, and edge bounds.
- Debugger attach and remote startup validate positive platform-range PIDs, hostnames/IP addresses, bracketed IPv6, and nonzero ports before invoking LLDB.
- Prototype-seeded local types now carry pointer parameters through callback typedefs into call arguments and pointer-return inference; callback null constants render with C-compatible function-pointer casts.
- Malware triage now distinguishes explicit persistence mechanisms from ordinary registry/preferences access and flags credential-store imports with explainable evidence; runtime call matching parses the API evidence list independently of explanatory text.
- M68k LINK frames now account for the saved frame pointer and map the first stack parameter at the correct A6-relative offset, with a pseudocode fixture guarding the result.
- Motorola 68000 arithmetic now follows source,destination operand order, writes effective-address destinations, and carries result/compare state into condition-code reconstruction.
- Generic RISC-V, MIPS, and PowerPC decompilation now uses the selected 32-bit or 64-bit architecture width for native registers.
- JSON analysis reports now declare the `lens.analysis.v1` schema, and the smoke corpus validates human-readable plus JSON output for every discovered executable.
- Call graph expansion now bounds high-fanout neighborhoods and visibly reports when a graph is truncated for responsiveness.
- Imported indirect calls now contribute explicit call-graph edges, with regression coverage separate from forwarding-thunk analysis.
- ELF dynamic `DT_INIT` and `DT_FINI` entries now seed executable-range-validated function discovery.
- ELF dynamic init/fini arrays now seed bounded executable-range-validated constructor and destructor roots when section names are unavailable.
- ELF `DT_PREINIT_ARRAY` entries now seed the same bounded executable-range-validated function discovery path.
- Mach-O filesets now open the first parseable embedded image through the normal Mach-O loader and fail closed when none is parseable.
- Mach-O fileset entries can be selected by name with `--slice`, with a recorded fallback when the requested entry is unavailable.
- The runtime smoke corpus now includes discovered shared-library/dylib candidates alongside executable programs.
- CLI reports expose selected image slices and embedded file bases for universal binaries and filesets.
- RISC-V switch recovery now accepts validated signed relative-offset tables as well as absolute pointer tables.
- MIPS switch recovery now accepts validated signed relative-offset tables as well as absolute pointer tables.
- PowerPC switch recovery now accepts validated signed relative-offset tables as well as absolute pointer tables.
- ARM32 switch recovery now accepts validated signed relative-offset tables as well as absolute pointer tables.
- Thumb PC-indexed switch recovery now accepts validated signed relative-offset tables as well as absolute pointer tables.
- Data-reference recovery now validates native pointers at unaligned offsets in packed data.
- Packed pointer-table discovery now recognizes complete native-stride runs at unaligned starts.
- Typed struct-pointer arithmetic now renders known field names in pseudocode when the type and offset are unambiguous.
- Known fixed-array members now render bounded indexed accesses in typed pseudocode.
- Known nested struct members now render chained field access in typed pseudocode.
- Known scalar pointer arithmetic now renders bounded indexed accesses in typed pseudocode.
- Typed pointer-returning calls now participate in known struct-field resolution.
- Explicit function-pointer casts now contribute conservative prototypes to indirect calls.
- Function-pointer typedef aliases now resolve to full callable parameter and return prototypes.
- Function-pointer typedef aliases resolve through bounded alias chains without unbounded parser recursion.
- Applied C type layouts now retain chained function-pointer typedef aliases.
- Prototype parsing recognizes common GCC/Clang `__attribute__((noreturn))` and C++ `[[noreturn]]` declarations.
- No-return status now propagates through known wrapper and thunk call chains to a fixed point.
- Prototype parsing also accepts GNU and compiler-qualified no-return attribute spellings.
- Imported indirect calls to known no-return symbols now mark the containing function as no-return.
- CLI JSON analysis reports now expose no-return, forwarding-thunk, and recovered switch-table counts.
- CLI JSON analysis reports now expose per-function boundaries, calls, no-return status, and thunk targets.
- Decompiler output folds safe adjacent temporary-to-register copies within a basic block.
- Decompiler expression folding now simplifies boolean truthiness identities and full-width bitmask identities.
- Decompiler constant folding now preserves signed right-shift semantics and recognizes unit remainders.
- Decompiler now inlines safe single-use call temporaries while retaining separate values when later uses exist.
- JSON function records now expose normalized caller and callee function addresses for graph consumers.
- JSON callee records are deterministic and deduplicated while raw call-site records remain available.
- The runtime smoke corpus now gates releases on the presence of normalized JSON callers/callees.
- Decompiler folds constant ternary conditions while preserving non-constant branch structure.
- Decompiler folds constant conditional terminators into direct jumps, removing impossible branches.
- Decompiler type inference now propagates return and pointee types through cast function-pointer calls.
- Typed field rendering now follows those indirect pointer-returning calls into known struct members.
- Roadmap status is maintained against the latest shipped Fourier patch and its verified regression suite.
- Script call-graph expansion is bounded and deterministic for large-binary automation.
- Decompiler lifting now distinguishes logical and arithmetic right shifts, including rotate expressions.
- Return expressions now also fold safe adjacent temporary-to-register copies.
- CLI JSON analysis reports now expose recovered switch-table locations and targets.
- Decompiler expression folding now simplifies deterministic constant division, remainder, and comparisons.
- Decompiler expression folding now simplifies constant boolean conjunctions and disjunctions.
- Decompiler expression folding now simplifies constant unary negation, bitwise-not, and logical-not.
- CLI JSON analysis reports now expose typed source/target cross-reference records.
- Raw-binary CLI analysis now supports an explicit entry address separate from the load base.
- Raw-binary JSON entry-point reporting is regression-tested end-to-end by the smoke corpus.
- Raw-binary architecture selection accepts common x64/amd64 and i386/i686 aliases.
- JSON analysis reports expose address, length, encoding, and text records for discovered strings.
- JSON analysis reports expose mapped segment ranges, permissions, file sizes, and offsets.
- JSON analysis reports expose detailed import slots and export symbol records.
- JSON analysis reports expose named internal function and data symbol records.
- JSON function records expose matched symbol names and recovered function kinds.
- JSON function records identify the mapped segment containing each function.
- JSON analysis reports expose structured imported-library records.
- JSON analysis reports expose conservative inferred scalar, pointer, and string data records.
- JSON analysis reports expose recovered pointer-table and vtable records with their targets.
- JSON analysis reports expose compact per-instruction flow, operand-reference, and memory-access records.
- JSON analysis reports expose basic-block boundaries, instruction membership, and typed successor edges.
- JSON analysis reports expose explicit call-edge and entry-point records for graph consumers.
- JSON analysis reports expose a unified name stream for function, data, and export symbols.
- JSON analysis reports expose pseudocode records generated by the shared decompiler.
- JSON pseudocode records retain each function's matched name, kind, and mapped segment.
- JSON pseudocode records include their structured decompiler line count.
- JSON string records include their incoming reference addresses.
- JSON data records include their incoming reference addresses.
- JSON function records include their incoming reference addresses.
- JSON pointer-table and vtable records include their incoming references.
- JSON vtable records now retain owning segment and file-offset source context.
- Desktop JSON database exports preserve the same vtable source context as analysis reports.
- Rhai vtable snapshots expose the same optional source-location fields.
- The Lists vtables view shows the owning segment alongside entry and xref counts.
- JSON analysis reports expose compact classified listing-line records.
- JSON analysis reports expose recovered debug struct, union, enum, and alias layouts.
- JSON analysis reports expose recovered debug prototypes from DWARF and CodeView data.
- JSON switch-table records include references to their indirect-branch instructions.
- JSON function records distinguish symbol-backed functions from inferred boundaries.
- JSON import records include incoming references to each imported API slot.
- JSON export records include incoming references to each exported symbol.
- JSON call records retain the analyzer's call-edge classification.
- JSON library records include the imported symbol names associated with each dependency.
- JSON entry records include loader-provided function-start hints.
- JSON entry records are deterministically sorted and deduplicated.
- Thumb indexed absolute jump tables (`ldr pc, [pc, index, lsl #2]`) recover bounded, validated switch targets.
- ARM64 scaled switch-table offsets and halfword entries honor the binary's declared endianness.
- Stripped functions ending in an architectural stop/trap instruction are conservatively inferred as no-return.
- ARM/Thumb long multiply and accumulate instructions preserve both halves of their wide result in pseudocode.
- MIPS HI/LO multiply results flow through `mult*` and `mfhi`/`mflo` in the generic decompiler.
- MIPS signed and unsigned division preserve quotient/remainder through the same HI/LO flow.
- RISC-V signed and unsigned high-half multiply instructions preserve their semantic result.
- PowerPC signed and unsigned high-half multiply instructions preserve their semantic result.
- ARM/Thumb multiply-accumulate and multiply-subtract instructions lift to readable arithmetic.
- MIPS conditional moves preserve register-dependent selections in pseudocode.
- MIPS branch, jump, call, and return delay slots now remain in the current basic block during control-flow analysis.
- ARM/Thumb count-leading-zero and byte-reversal idioms decompile to named operations.
- PowerPC conditional selection preserves both candidate values and the condition operand.
- x86/x64 BMI2 `mulx` and flag-independent `rorx` preserve their wide arithmetic semantics.
- ARM/Thumb saturating arithmetic preserves `usat`/`ssat` value and limit semantics.
- RISC-V signed and unsigned min/max instructions preserve conditional value semantics.
- RISC-V count-leading-zero, count-trailing-zero, and population-count instructions preserve named semantics.
- RISC-V complementing bitwise operations preserve `andn`, `orn`, and `xnor` semantics.
- PowerPC 32-bit and 64-bit count-leading-zero instructions preserve named semantics.
- x86/x64 `adcx` and `adox` preserve multi-precision carry-chain operations.
- RISC-V rotate and byte-reverse instructions preserve named bitmanip semantics.
- RISC-V bit extract/deposit instructions preserve named `bext`/`bdep` family semantics.
- x86/x64 BMI2 variable shifts preserve `shlx`, `shrx`, and `sarx` semantics.
- AArch64 count, bit-reverse, and byte-reversal idioms preserve named semantics.
- AArch64 CRC32 and CRC32C instructions preserve named checksum semantics.
- AArch64 AES and PMULL instructions preserve named cryptographic semantics.
- AArch64 signed and unsigned min/max instructions preserve conditional value semantics.
- AArch64 SHA-1 and SHA-256 instructions preserve named cryptographic semantics.
- AArch64 NEON table lookup, zip/unzip, and transpose instructions remain visible as named intrinsics.
- AArch64 NEON pairwise/reduction and saturating add/subtract instructions remain visible as named intrinsics.
- AArch64 NEON integer and floating-point comparison families remain visible as named intrinsics.
- AArch64 NEON widening, narrowing, and high-half vector operations remain visible as named intrinsics.
- AArch64 NEON variable, rounded, and narrowing shift operations remain visible as named intrinsics.
- AArch64 NEON floating/integer conversion and rounding families remain visible as named intrinsics.
- AArch64 NEON reciprocal and reciprocal-square-root estimate/refinement families remain visible as named intrinsics.
- AArch64 NEON complex add/multiply families remain visible as named intrinsics.
- AArch64 NEON `bsl`, `bit`, and `bif` bit-select/mask-combine operations now lift to explicit expressions; other lane-arranged destination-vector operations remain visible as named intrinsics with arrangement metadata, while their lane-by-lane semantics remain planned.
- AArch64 SHA-512 round and schedule instructions remain visible as named intrinsics.
- AArch64 SHA-3/SM3-style Boolean and rotate-combine families remain visible as named intrinsics.
- AArch64 SM4 round and key-schedule instructions remain visible as named intrinsics.
- RISC-V, MIPS and PowerPC jump-table recognizers are now connected to live indirect-branch traversal.
- Lens JSON import now restores exported pointer-table entries as persistent native pointer definitions.
- AArch64 direct 32/64-bit pointer switch tables now recover bounded targets alongside offset tables.
- ARM32 register-relative jump tables now recover bounded targets alongside PC-relative tables.
- ARM32 register-relative switch recovery is covered by a deterministic raw-binary regression fixture.
- Go runtime panic/throw and additional Rust bounds-panic symbols are recognized as no-return functions.
- Version-specific Go runtime panic helpers now match by family, including `runtime.panicIndex` and `runtime.panicSlice*`.
- No-return regression coverage now includes Go bounds/slice panic and goroutine-exit helpers.
- DWARF structs with supported `DW_AT_data_bit_offset` bitfields now import into the native type database.
- DWARF callback types now retain return and formal-parameter types when imported into function-pointer fields.
- Named DWARF callback parameters are retained in imported function-pointer signatures when available.
- DWARF variadic callback signatures now retain their `...` parameter marker.
- PE files now import global procedure/public and data symbols from an adjacent CodeView PDB; global data names feed the existing listing and data analysis path.
- PDB discovery now honors a valid embedded absolute path before local executable-directory fallbacks.
- PE analysis also imports procedure/public and global data symbols from PDB module streams, not only the global symbol table.
- PDB procedure records now contribute conservative primitive/pointer prototypes to the decompiler.
- PDB prototypes are retained even when their symbol names were already known from PE exports.
- Inline CodeView primitive PDB type indices now resolve to concrete prototype types.
- Inline primitive and pointer-indirected PDB type decoding is covered by deterministic tests.
- PDB `LF_BITFIELD` records preserve their underlying scalar type when used by recovered prototypes.
- CodeView/PDB procedure flags now preserve explicit never-returning functions for PE analysis.
- PDB no-return metadata now terminates both analysis traversal and pseudocode call lifting.
- PDB no-return matching in pseudocode has exact-name regression coverage.
- CodeView/PDB enum records now import named members into the existing Types and pseudocode enum pipeline.
- CodeView/PDB struct records now import conservative scalar/pointer member layouts with compiler offsets.
- CodeView/PDB union records now import supported overlapping scalar/pointer members.
- CodeView field-list continuation records are reconstructed for large PDB structs, unions, and enums.
- CodeView procedure-type members in PDB layouts now survive as pointer-sized callback fields.
- CodeView LF_BITFIELD members now preserve bit positions and widths in imported PDB layouts.
- CodeView fixed-array members now retain supported element counts and storage sizes in PDB layouts.
- CodeView PDB fixed-array layout sizing now uses the PE target pointer width and recognizes `wchar_t`, `char16_t`, `char32_t`, and `HRESULT` element sizes.
- CodeView array size recovery now carries byte extents for struct, union, enum, pointer, and nested-array element types into imported PDB layouts.
- PDB member extents are checked against their owning record size before a recovered layout is accepted.
- PE ARM32, Thumb, and ARM64 function-boundary recovery now reads their 8-byte packed-unwind `.pdata` entries; x64 retains its 12-byte begin/end/unwind records.
- CodeView const/volatile modifiers now survive PDB prototype and layout recovery.
- Enum-typed CodeView members now retain their underlying storage widths in imported PDB layouts.
- CodeView C++ class/interface records now contribute supported explicit data members to imported layouts.
- PDB class layouts retain validated direct members and statically located virtual-base pointers; runtime-adjusted virtual-base offsets remain unresolved.
- Direct nested struct/union members now use recovered PDB record sizes during layout import.
- Typed enum return values now propagate into named constants in pseudocode.
- Import-slot forwarding thunks now contribute caller edges to the call graph.
- Typed enum parameters now propagate named constants into decompiler conditional expressions.
- Enum propagation now survives transparent scalar casts around typed parameters.
- Enum-typed switch expressions now render named members for recovered jump-table cases.
- Enum-aware constant propagation now folds multiplication, division, and remainder in typed comparisons.
- Thumb indexed `ldr pc` tables can now recover a table base prepared by `add reg, pc, #imm`.
- Thumb register-based switch tables accept signed PC-relative base immediates.
- ARM32 register-based switch tables accept signed PC-relative base immediates.
- ARM32 and Thumb register-based switch tables also recognize `sub reg, pc, #imm` backward-base idioms.
- RISC-V switch-table address reconstruction accepts signed `auipc` and load offsets.
- ARM64 switch-table address reconstruction accepts signed `adrp`/`adr` and immediate `add` adjustments.
- Bitfield layout validation now normalizes redundant cv-qualified qualifiers before matching signed storage types.
- Enum propagation now retains type identity through safe constant `+`/`-` arithmetic.
- x86 switch case-index recovery now handles both add and subtract normalization idioms.
- Enum propagation now retains type identity through safe constant bitwise transformations.
- Enum propagation now retains type identity through safe constant shift transformations.
- Enum propagation now retains type identity through matching enum branches in conditional expressions.
- Enum propagation now retains type identity through bitwise-not flag-mask expressions.
- No-return analysis now recognizes compiler unreachable helpers and panic-family symbols.
- Enum constant propagation now folds C-style logical `&&` and `||` expressions.
- C enum parsing now accepts logical `&&`, `||`, and unary `!` constant expressions, including parenthesized forms.
- Enum constant propagation now folds constant ternary expressions in typed comparisons.
- Enum local type recovery now survives conditional branch merges and safe constant transformations.
- Enum local type recovery now recognizes typed prototype call returns and recursive enum-return calls.
- Typed pointer reconstruction now renders variable-index scalar accesses when the element stride is explicit.
- Variable-index pointer reconstruction accepts either multiplication operand order.
- Known struct-pointer arrays now reconstruct variable-index nested field paths.
- Variable-index pointer reconstruction recognizes power-of-two shift scaling.
- Shift-scaled struct-pointer arrays now preserve variable-index nested field paths.
- SSA-style copy propagation and dereference analysis now handle owned cast expressions.
- Decompiler reference tracking, expression sizing, and variable-use counting now handle owned casts.
- Variable-index pointer and struct-array reconstruction now handles reverse-index forms.
- Enum constant propagation now handles transparent borrowed and owned casts.
- Enum constant folding and type propagation now handle transparent unary-plus wrappers.
- Enum type propagation now handles unary-minus wrappers as well as unary-plus.
- C enum parsing now accepts unary-plus constants consistently with decompiler folding.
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
- Decompiler copy and constant propagation now flow through forward chains of unambiguous single-predecessor basic blocks in one address-ordered pass and still stop at backward edges or reassignment barriers.
- Cross-block propagation preserves source and destination reassignment barriers with regression coverage.
- Decompiler copy propagation now folds identical temporary copies through converging control-flow edges.
- Merge-block propagation remains conservative and requires matching incoming assignments before rewriting uses.
- Decompiler dead-temporary cleanup now uses bounded CFG liveness to remove values overwritten on every path before their remaining uses, while preserving observable calls and memory reads; functions above 512 blocks retain the conservative function-wide cleanup.
- Call-graph caller neighborhoods now deduplicate functions before applying the large-graph cap.
- Added a repeatable runtime-discovered smoke corpus for headless loader/analysis validation.
- GitHub release workflow now gates packaging on locked tests and the analysis smoke corpus.
- Enum comparison rendering through transparent casts now has direct expression-level regression coverage.
- AArch64 NEON dot-product and widening multiply-accumulate families remain visible as named intrinsics.
- AArch64 NEON fixed-point saturating and rounded multiply families remain visible as named intrinsics.
- AArch64 NEON saturating rounded multiply-accumulate/subtract families remain visible as named intrinsics.
- AArch64 NEON numeric min/max and horizontal reduction families remain visible as named intrinsics.
- AArch64 NEON pairwise-long and absolute-difference accumulation families remain visible as named intrinsics.
- x86/x64 VNNI and 4-way fused multiply-add dot-product families remain visible as named intrinsics.
- x86/x64 AVX-512 ternary-logic instructions remain visible as named intrinsics.
- README decompiler coverage now reflects the latest AArch64 NEON semantic families.
- x86/x64 AVX2 packed logical, arithmetic, and variable shift families remain visible as named intrinsics.
- x86/x64 AVX2 packed absolute-value and signed/unsigned min/max families remain visible as named intrinsics.
- x86/x64 AVX2 high-half, multiply-add, and saturating multiply families remain visible as named intrinsics.
- x86/x64 AVX-512 mask-register logical, move, shift, and inversion families remain visible as named intrinsics.
- x86/x64 AVX2 packed widening, narrowing, saturation, and mask-extraction moves remain visible as named intrinsics.
- AArch64 NEON floating/integer conversion and rounding families remain visible as named intrinsics.
- x86/x64 AVX/FMA3 packed and scalar fused multiply-add/subtract instructions remain visible as named intrinsics.
- x86/x64 AVX/FMA3 negated fused multiply-add/subtract instructions remain visible as named intrinsics.
- x86/x64 AVX/SSE blend, shuffle, permute, and lane-reordering instructions remain visible as named intrinsics.
- x86/x64 packed integer AVX2 add/subtract, bitwise, and multiply families remain visible as named intrinsics.
- x86/x64 packed integer and floating-point comparison families remain visible as named intrinsics.
- x86/x64 AVX2 integer permute and gather families remain visible as named intrinsics.
- AArch64 NEON floating/integer conversion and rounding families remain visible as named intrinsics.
- AArch64 absolute and absolute-difference operations preserve signedness.
- RISC-V carry-less multiply instructions preserve named cryptographic semantics.
- MIPS immediate and register-count rotate-right instructions preserve named semantics.
- x86/x64 BMI1 low-bit isolation and mask operations preserve named semantics.
- x86/x64 BMI1 bit-field extraction preserves `bextr` control semantics.
- MIPS count-leading-zero and count-leading-one instructions preserve named semantics.
- MIPS sign-extension and byte-shuffle instructions preserve named semantics.
- MIPS `ext`/`ins` bitfield extraction and insertion preserve explicit operand semantics.
- PowerPC population-count instructions preserve named semantics.
- C-like union definitions with overlapping fields, persisted alongside existing struct definitions.
- Basic C enum definitions with implicit and explicit decimal/hex values; applying an enum to data resolves the stored integer to a named member.
- Scalar, pointer and previously defined type aliases via `typedef`; aliases are checked against known layouts, and cyclic or unknown alias targets fail clearly. Duplicate fields and zero/overflowing array layouts are rejected.
- Applied enum values are shown in data cross-reference comments as `EnumName::MemberName`.
- Debugger expression watches are evaluated by lldb and refreshed whenever the process stops.
- Breakpoint conditions can be set per address, persist with annotations and are applied by lldb both to existing breakpoints and when a debug session starts.
- Debugger can attach to a local PID, connect to a GDB remote host:port, request hardware breakpoints, inspect 128-byte memory windows, and record instruction PCs in capped 100- or 1,000-step traces.
- ELF relocatable object files load alloc sections and defined function/data symbols at synthetic addresses; common x86/x64, AArch64 absolute and call/jump, ARM/RISC-V absolute data, 68k absolute/PC-relative, MIPS absolute/PC-relative, and PowerPC absolute/PC-relative relocations are applied. GOT/PLT and paired instruction relocations remain.
- Mach-O relocatable object files map sections and defined symbols at synthetic addresses and apply common x86-64 unsigned/PC-relative and ARM64 unsigned/branch relocations. GOT, paired, and other architecture-specific relocation forms remain.
- Mach-O loader recognizes Motorola 68000 and PowerPC 32/64 CPU types, in addition to the existing x86 and ARM families.
- Raw binaries can use an x86 16-bit decoder mode in addition to x86 32/64-bit.
- Motorola 68000 instructions decode through Capstone, with basic call, branch and return flow classification.
- Data pointers from non-executable segments now produce cross-references to any mapped address and use binary endianness when read.
- Applied pointer fields in the Types window can be followed directly to their mapped targets; xref deduplication now preserves different relationship kinds from the same instruction.
- Simple integer bitfields (1–64 bits) are parsed into shared storage units, displayed/extracted with target byte order, and labeled with their bit numbering direction; compiler-specific bitfield ABI variants still need validation.
- The Types window supports user-defined struct/union/enum/alias declarations, application to addresses, nested field values, enum resolution, and import of supported DWARF/PDB layouts with compiler-provided offsets. Nested member names propagate into the listing; full C declaration coverage remains unsupported.
- Embedded struct/union member names propagate into the listing as dotted paths; bounded fixed arrays of nested records, primitive values and pointer slots expand into indexed fields.
- Known direct tail jumps now appear as call-graph edges and are counted among the destination function's callers.
- Calls and jumps through imported function slots are classified as call/jump xrefs, so import caller views and cross-reference lists include them.
- Undo / redo for names, notes, bookmarks, structs and functions (Cmd+Z, Cmd+Shift+Z).
- Lists window: functions, names, imports, exports, entry points, bookmarks, sortable and filterable.
- Binary diff: compare two versions of a program by function name and shape.
- Export: IDA script (.idc), Ghidra script (.py), JSON database (including function metadata and discovered pointer tables), and map file.
- Chat with AI inside the app (Claude Code, Codex or any command), with conversation history.
- Function map: scroll to zoom, drag to pan, zoom buttons.
- Import names and notes from Lens JSON, IDA .idc or Ghidra .py scripts.
- Lens JSON import restores exported import-slot and recovered-vtable names alongside functions, exports, comments, types, and prototypes.
- Lists window also covers strings (with use counts) and sections.
- Switch / jump-table recovery on x86 (position-independent and absolute tables): cases become real graph edges and a `switch` in pseudocode.
- Function starts from Mach-O LC_FUNCTION_STARTS, ELF .eh_frame and PE .pdata, so stripped programs get far fewer missed functions.
- Mach-O `__unwind_info` regular and compressed second-level pages now contribute bounded, validated function-start hints for stripped binaries.
- Crash safety: a failure while analysing or decompiling is reported instead of freezing or closing the app.
- Corpus run: 200 system programs decompiled end to end with no crashes or timeouts (found and fixed a runaway-memory bug on stack offsets).
- Export the listing as text and the call graph as Graphviz.
- Function prototypes (type library): ~220 built-in libc / POSIX / sockets / threads / Win32 / macOS signatures plus your own. Calls get the exact argument count, noreturn functions end paths, call results get real types (`char *v5`), and a function with a prototype is printed with its types and parameter names.
- Known prototype return types now survive unambiguous temporary copy chains and explicit casts in pseudocode; conflicting or unknown repeated assignments stay conservative.
- Rhai scripts can read a snapshot of functions, names, strings, segments, imports/exports, types, xrefs, pointer tables, vtables, bytes and disassembly, and queue changes such as renames, comments, marks, patches, navigation, function creation, and type definitions/application. `.rhai` plugins can run manually or on file open.
- Scripts can query outgoing as well as incoming xrefs; command-line and GUI script snapshots expose the same additions.
- Thumb TBB/TBH indirect branches recover bounded case targets when a nearby compare supplies a usable bound.
- Per-file annotation storage now wraps data in a versioned project-database envelope, writes via a temporary file, and still reads legacy annotation JSON.
- Versioned `.lensproj` manifests can group multiple binaries, choose an active file, and open it through the normal analysis pipeline while retaining per-file annotation stores.
- File > Save Project creates or updates a `.lensproj` manifest from the current analysis session.
- File > Add File to Project appends another binary with duplicate detection and manifest persistence.
- Opening a project member keeps the workspace active and records that binary as the manifest’s active file.
- Relative project members resolve from the `.lensproj` directory for portable projects.
- Resolved absolute paths continue to match relative project members when switching files.
- Save Project serializes in-project members as relative paths for portability.
- Decompiler branch structuring now detects loop headers inside forward conditional regions.
- The Overview displays project members and opens them directly, including relative-path resolution.
- The active project indicator resolves relative manifest paths correctly.
- The debugger can restart the current launch/attach/remote configuration after the target exits.
- ARM64 switch tables (both the 4-byte-offset and byte/halfword-scaled forms), so the Apple Silicon side of Mach-O files gets real switch edges.
- Constant names in call arguments per OS (open flags, mmap, sockets, signals, Win32 memory/file) and short string arguments recovered.
- FindCrypt-style detection of AES, SHA, MD5, CRC, Blowfish, ChaCha, Base64 and other constants (Lists > Crypto, overview).
- Conservative vtable-like table discovery: validated runs of consecutive executable pointers in non-executable data are retained in the analysis result and reported in the analysis summary.
- Vtable-like tables are available in the Lists window with entry counts and code-xref counts, and can be opened at their data address.
- Validated mapped-pointer runs are also retained as generic pointer tables and exposed in Lists, covering global/data pointer arrays as well as vtables.
- Direct one-instruction jumps to known functions are classified as forwarding thunks and shown with their destination.
- ARM32 absolute `ldr pc, [pc, index, lsl #2]` switch tables are recovered with bounded compare-derived case counts.
- Common RISC-V `auipc` + `lw/ld` + `jr/jalr` absolute switch tables are recovered with bounded case counts.
- Common MIPS `lui`/address-build + `lw` + `jr` absolute switch tables are recovered with bounded case counts.
- Common PowerPC `lis`/`addi` + `lwz` + `mtctr`/`bctr` absolute switch tables are recovered with bounded case counts.
- Discovered pointer tables can be promoted into persistent native-pointer definitions in one action.
- JSON export now preserves no-return/thunk function metadata and discovered vtable/pointer-table entries.
- JSON export now includes explicit source/target/kind cross-reference records.
- JSON export preserves persisted data definitions and applied types.
- JSON import restores exported annotations, data definitions, applied-type references and function starts.
- JSON import also restores names embedded in exported function records.
- JSON import restores exported symbol names as well.
- JSON export/import preserves user-defined struct, union, enum and alias definitions.
- JSON export/import preserves user-authored function prototypes and reinstalls them for decompilation.
- JSON export/import preserves user-authored names without persisting generated analysis labels.
- Exported analysis JSON is distinguished from legacy annotation JSON before import, preserving the richer database fields.
- Exported JSON carries schema version 2 for explicit database-format evolution.
- Contiguous matching data elements can be promoted to persistent inferred arrays in one action.
- Lists includes an Arrays tab for persisted inferred data runs.
- Rhai snapshots expose discovered pointer tables and vtables through `pointer_tables()` and `vtables()`.
- Rhai scripts can promote discovered pointer tables and inferred arrays with `define_pointer_table` and `define_array`.
- Prototype parsing preserves named function-pointer parameters and emits valid callback signatures.
- Known prototype return types now propagate through simple temporary-to-temporary assignments in pseudocode declarations.
- No-return recognition covers additional C++, Rust and Swift panic/trap entry points.
- Common C function-pointer field declarations such as `int (*callback)(int)` now parse as pointer-sized typed fields.
- Data definitions now include an IDA-style `O` action for explicitly marking a native-width pointer, with persistence and re-analysis.
- Added a deterministic pseudocode golden regression fixture for a simple x86-64 function; corpus-scale golden coverage remains planned.
- Added a deterministic JSON interchange regression covering function, export, import-slot, vtable, and explicit name records.
- JSON name restoration now uses one shared importer path for all exported name collections.
- Scalar SSE/XMM temporaries now get float/double declarations, and packed single/double move/arithmetic families get vector declarations and binary expressions in pseudocode.
- Common VEX `vadd*`, `vsub*`, `vmul*`, `vdiv*` and vector-move forms now share the SIMD lifting path with XMM/YMM/ZMM declarations.
- ARM64 generic lifting now tracks `v0`-`v31` NEON operands as 128-bit registers, preserving unsupported vector instructions as visible intrinsic assignments instead of dropping them.
- Recovered indirect switch targets now produce explicit `switch case` xrefs in the listing, xref views and JSON export, distinct from direct jump edges.
- Common ARM64 scalar/NEON `fadd`, `fsub`, `fmul`, `fdiv`, `fmla`, `fmls`, `fneg`, `fabs` and `fsqrt` instructions now lift to visible arithmetic expressions or calls.
- Itanium C++ vtable discovery now recognizes the two-word offset-to-top/typeinfo header before validating the executable method-pointer run.
- ARM and Thumb switch recovery now also recognizes bounded PC-indexed inline jump tables formed by `add pc, pc, rN, lsl #2`.
- One-instruction jumps through imported function slots are now classified as forwarding thunks alongside direct known-target jumps.
- ARM64 `fmov`, `fcmp`/`fcmpe` and `fcsel` now preserve floating-point values and comparison conditions in generic pseudocode.
- ARM64 `ubfm`/`sbfm`/`bfm` and common `ubfx`/`sbfx`/`bfi`/`bfxil` aliases now render ordinary bitfield extraction and insertion as readable mask/shift expressions.
- ARM64 `extr` and immediate `ror` idioms now render as composed shifts and ors for common 32/64-bit forms.
- ARM64 integer `csel`, `cset`, `csetm`, `csinc`, `csinv` and `csneg` now preserve conditional value semantics in pseudocode.
- x86/x64 immediate `rol` and `ror` instructions now render as composed shifts and ors instead of opaque intrinsics.
- x86/x64 register-count `rol` and `ror` instructions now preserve variable rotate semantics in pseudocode.
- x86/x64 `shld` and `shrd` now render common immediate and register-count double-precision shifts as composed expressions.
- x86/x64 `popcnt`, `tzcnt`, `lzcnt`, `bsf` and `bsr` now render as named bit-count/index operations.
- x86/x64 BMI2 `pext`, `pdep` and `bzhi` now render as named bit-manipulation calls with preserved operands.
- x86/x64 `bswap` now renders as a named byte-swap operation.
- ARM64 NEON registers in pseudocode declarations now use the 128-bit `uint8x16_t` type instead of falling back to the architecture-wide integer type.
- Known pointer-typed prototypes now preserve casts for constant call arguments in pseudocode without forcing casts onto uncertain inferred variables.
- C-like type parsing now preserves nested function-pointer depth, including pointer-to-callback fields and typedef aliases.
- Itanium vtables now retain an associated typeinfo symbol when the binary exposes one, and Lists/JSON surface that RTTI-derived name.
- Mach-O Objective-C method/property-name sections now receive selector-aware `sel_` names during string analysis.
- Mach-O Objective-C class-name sections now receive stable `objc_class_` names during string analysis.
- Mach-O Swift reflection and type-reference string sections now receive `swift_` names during string analysis.
- Common Swift `$s` symbols now retain readable module and declaration components through basic demangling.
- ELF GNU IFUNC symbols now seed function discovery and navigation alongside ordinary function symbols.
- PE TLS callbacks now seed function discovery before the entry point, with a loader note recording the callback count.
- Zero-width C bitfields now force a fresh ABI storage unit using the declared integer alignment.
- Signed C bitfields now sign-extend when their applied values are displayed in the Types view.
- x86 `cdq`, `cqo` and `cwd` now preserve sign-extension into the high half of integer division in pseudocode.
- PE delay-import descriptors now populate delayed API names and IAT slots alongside ordinary imports.
- Mach-O `LC_DATA_IN_CODE` ranges now exclude marked embedded data from executable discovery and record the range count in analysis notes.
- C enum parsing now accepts common binary/octal literals and constant bitwise, shift, addition and subtraction expressions.
- User-defined enum definitions now propagate into typed pseudocode call arguments as scoped constants when the integer value matches.
- Simple Itanium RTTI names such as `_ZTI3Foo` and `_ZTIN3Foo3BarE` are rendered as `Foo` and `Foo::Bar` for discovered vtables.
- Rhai `vtables()` results now include the optional recovered RTTI name under `type`.
- Rhai scripts can query typed incoming xrefs with `xrefs_to_details(addr)` without losing the relationship kind.
- Rhai scripts can query typed outgoing xrefs with `xrefs_from_details(addr)` for symmetric call, jump, switch-case, data, and pointer analysis.
- Rhai scripts can query normalized function-level callers and callees with `callers(addr)` and `callees(addr)`.
- Script call queries normalize interior addresses and filter to call/jump relationships rather than data-only xrefs.
- Rhai scripts can retrieve bounded structured call-graph edges with normalized function addresses and relationship kinds.
- Script call-graph neighborhoods now expand symmetrically through callers and callees with explicit direction labels.
- Script outgoing-call queries now aggregate instruction-level xrefs across each containing function.
- Recovered switch-case xrefs now feed the call graph as outgoing control-flow edges, keeping graph navigation aligned with the listing.
- Rhai scripts can retrieve typed C-like pseudocode with `decompile(addr)` for automated audits and reports.
- The Rhai API exposes a compatibility version through `script_api_version()`, allowing plugins to guard newer capabilities.
- Rhai scripts can now read the explainable static malware-triage signals, including severity, category and evidence, for defensive review workflows.
- CLI reports and JSON analysis exports now expose the same triage signals for repeatable defensive review and CI pipelines.
- Smoke and golden-analysis gates now protect the triage export contract across supported fixture architectures.
- Lens database JSON exports now preserve triage evidence alongside analyst annotations and function data.
- Dynamic trace exports now include per-address hit counts for basic hot-path and loop triage.
- Analysts can copy a compact triage summary from the Overview for defensive case handoff.
- Static triage now highlights co-occurring behavior categories as a prioritization clue with explicit evidence text.
- Static triage now calls out runtime code loading as an explainable unpacking and late-bound-execution clue.
- Static triage now distinguishes general filesystem activity from persistence behavior.
- Static triage now distinguishes system-information discovery as a reconnaissance behavior.
- Static triage now includes threading/timing and cryptographic activity as separate evidence-backed clues.
- Static triage now distinguishes desktop and UI interaction imports as a separate behavior category.
- Static triage now highlights unusually broad capability profiles for cross-category review.
- The Overview triage card now summarizes signal severity counts for faster analyst scanning.
- Protection triage now distinguishes ASLR-disabled posture from ASLR-enabled hardening context.
- Protection triage now distinguishes DEP/NX-disabled posture as an executable-memory hardening clue.
- Protection triage now distinguishes disabled stack protection as another conservative hardening clue.
- Protection triage now distinguishes control-flow-guard-disabled posture as an indirect-control-flow hardening clue.
- Protection triage now surfaces unavailable code-signature validation as a separate provenance clue.
- Protection triage now surfaces RELRO-disabled and unavailable runtime-fortification posture.
- Protection triage now surfaces PIE-disabled posture as a separate hardening clue.
- The Overview supports focused clipboard handoff of high-severity heuristic signals.
- The Overview supports a combined medium-and-high escalation handoff.
- Structured dynamic-trace JSON export now supports downstream defensive tooling without text parsing.
- The debugger can filter its visible trace list to heuristic-matched entries for faster behavior triage.
- Dynamic-trace JSON now preserves the names of matching heuristic signals for explainable downstream review.
- Dynamic-trace JSON now includes entry-volume and unique-address metrics for downstream behavior analysis.
- Dynamic-trace JSON now includes distinct flagged-address metrics for triage breadth analysis.
- Dynamic-trace JSON now separates total heuristic matches from distinct flagged-address breadth.
- Dynamic-trace JSON now exposes deduplicated observed signal names for compact reporting.
- Dynamic-trace JSON now reports hot-address count and maximum hit count for loop-intensity analysis.
- The debugger supports clipboard handoff of deduplicated observed signal names.
- Dynamic summaries distinguish repeated flagged executions from distinct flagged addresses.
- Runtime hotspot navigation now shows the resolved function name beside each address and hit count.
- Runtime hotspot lists support clipboard handoff as tab-separated analyst records.
- Rhai scripts can read saved analyst notes with `comment_at(addr)` and bookmark addresses with `bookmarks()`.
- Rhai scripts can inspect persisted byte/word/dword/qword, pointer, string and undefinition choices through `data_at(addr)` and `data_definitions()`.
- Rhai scripts can search names, strings, comments, and generated pseudocode through a single case-insensitive `search(query)` API.
- Rhai scripts can resolve arbitrary addresses to containing functions through `function_at(addr)`.
- Common packed C declarations using `__attribute__((packed))` now use byte alignment when computing applied field offsets.
- Common `#pragma pack(1)` declarations now use byte alignment when computing applied field offsets.
- Anonymous C typedef forms such as `typedef struct { ... } Name;` and `typedef enum { ... } Name;` now preserve the alias name and layout.
- Thunk classification now tolerates straight-line `nop`/`endbr32`/`endbr64` prefixes before a known direct or imported-slot jump.
- Release notes now have a shared source: the current codename and What's New list are shown in-app, attached to GitHub releases, and archived on the GitHub Pages version-history page.
- Release builds now allow up to 30 minutes for the Apple Silicon cross-target build, avoiding premature cancellation on cold runners.
- SIMD declaration width is inferred from the actual XMM/YMM/ZMM operand, avoiding blanket `__m256` labels for 128-bit VEX instructions.
- Rename variables in pseudocode (double-click), remembered per function and undoable.
- First unit tests (regression suite is still to be built out).
- Data definition keys like IDA: D cycles byte / word / dword / qword, A makes a C string, U undefines; saved per file and re-analysed.
- IDA-style stack slots in the listing for frame-pointer functions: `[rbp+var_8]`, `[rbp+arg_0]`; pseudocode variable renames show up in the listing too.

## Next implementation queue
1. **Reliability and scale:** expand the corpus beyond the current smoke targets, validate 100 MB+ binaries, and continue toward incremental analysis/rendering. Manual annotation-driven re-analysis now runs in the background from 0.6.556.
2. **Analysis quality:** validate tail-call/thunk classification across optimized compilers; add more ARM/Thumb switch idioms; improve data-vs-code discrimination and malformed-table handling.
3. **Decompiler depth:** broaden SSA-style propagation, loop/switch structuring, floating-point/SIMD semantics, calling-convention inference, and complex pointer/array reconstruction.
4. **Type system:** validate bitfield layouts across compiler ABIs, expand compiler-specific packed layouts, and grow the versioned prototype/signature libraries.
5. **Debugger:** deepen LLDB synchronization and reconnect behavior, add broader platform coverage, and investigate hardware trace integration. The 0.6.498 build adds opt-in, static-evidence-ranked behavior API call-site watchpoints for local launches.
6. **Formats and CPUs:** deepen eBPF semantics, CO-RE/BTF recovery, and kernel-aware analysis; add firmware/raw-dump workflows and processors (AVR, 6502, Z80, SuperH, SPARC, s390x, TriCore) with real semantic lifting.
7. **Projects and interchange:** promote per-file annotations into user-managed multi-file project databases; document Rhai/plugin compatibility; improve IDC/Ghidra database import beyond the current JSON interchange.

Current published GitHub release: 1.0.0 — Stokes. GitHub Actions run 46364078176 passed and published the Apple Silicon artifact. The release packages the first-launch overlay with the accumulated 0.6.554–0.6.562 feature set. The latest complete source estimate is 50.3% weighted feature coverage (46.8–53.8% approximate range) through 0.6.561; 1.0.0 has not been scored. This is not runtime equivalence. The category table and audit trail above remain current through 0.6.561.

0.6.529: type inspection now labels bitfield value positions with the target's bit order, making big-endian offsets explicit. Further compiler ABI validation remains in the type-system queue.

## Current boundaries
- Lens is an analysis and disassembly workbench, not yet a replacement for IDA's mature debugger, decompiler, type system, processor modules or database ecosystem.
- ARM64/ARM/RISC-V/MIPS/PowerPC/SPARC/SystemZ decoding is available, but CPU-specific analysis and pseudocode semantics still vary in depth.
- C type parsing remains deliberately small; declarations that are not understood should produce a clear error rather than silently inventing a layout.
- Existing repository edits may be in progress. Update status only after confirming the corresponding behavior in source.

## Releasing
Bump `version` in Cargo.toml and Cargo.lock, commit, push, then `git tag vX.Y.Z && git push --tags`. CI checks the version, builds Apple Silicon, and publishes release notes plus the app asset. The release workflow can also be manually dispatched from `main` with the existing `release_tag` input to attach a GitHub-built asset to its tag. Installed apps update themselves from Settings or Tools > Check for updates.
