# Lens 2.0.0 — Cauchy

Cauchy expands type recovery and decompilation, and gives agents more ways to work in the live Lens workspace.

## New
- Let MCP clients open or reuse Lens windows, navigate listings and pseudocode, inspect menus and activate workspace actions.
- Expose function variables, debug locations, signatures and decompilation quality through MCP.
- Expand recovery of aggregate arguments and returns across SysV and Win64, including packed records and stack-passed values.

## Fixed
- Improve handling of supported DWARF and PDB type layouts and debug information.
- Refine native menus with grouped actions and workspace selection state.

## Removed
No user-facing capabilities were removed in this release.

# Lens 1.1.2 — Stokes

Lens 1.1.2 turns the assistant into a docked side panel that can work with the open program, and fixes copying to the clipboard.

## New
- Dock the assistant chat on the right side of the window; show or hide it with Cmd+L or the Chat button.
- Connect Claude Code and Codex chat requests to the open program: they can look up code, see your current position, move your view, and rename, comment, and type items in your notes (Cmd+Z undoes).
- Render headings, lists, tables, code blocks, and bar or line charts in replies, with clickable addresses.
- Tell the assistant about Lens views, shortcuts, and the debugger so answers point to features in the app.

## Fixed
- Copy buttons, including Copy last answer, now use the system clipboard.
- Prefer the CLI in ~/.local/bin over older copies installed elsewhere.
- Stop reporting an assistant as not installed when its error only mentions something "not found".

## Removed
The floating Chat with AI window is replaced by the side panel. No analysis capabilities were removed. Raw binary imports do not get the assistant tools.

# Lens 1.1.1 — Stokes

Lens 1.1.1 adds live process activity views and lets MCP clients persist more of their analysis into Lens's local project notes.

## New
- Sample a matching running macOS process while it is active, or refresh one-second samples from a local LLDB target; inspect bounded per-window functions, instruction PCs, threads, and game/library stack relationships.
- Overlay sampled PCs and exact LLDB step/stop PCs in the assembly listing, function graph, and address-backed pseudocode; browse sample windows and navigate activity records to disassembly.
- Save bounded live profiles by executable identity and export activity data as JSON.
- Add MCP tools to rename functions, set comments, create ABI-aware C types, and apply saved user types at mapped addresses; these update Lens annotations without changing executable bytes.

## Fixed
- Preserve named cross-image stack symbols and prioritize game/library edges within bounded sample windows.
- Recover `sample` hot-path stack depth when report rows contain branch markers and aligned sample counts.

## Removed
No user-facing analysis capabilities were removed in this release.

# Lens 1.1.0 — Stokes

Lens 1.1.0 expands the local analysis workflow with a stdio MCP server, signed-in local AI CLI support, and broader processor semantics. The release's provisional source-based IDA Pro feature estimate is 55.4%; see the roadmap for the method and uncertainty.

## New
- Add a local, read-only MCP server for Codex and Claude Code, with paginated analysis tools, memory and pointer reads, type layouts, and modern plus legacy MCP handshakes.
- Connect the assistant panel to the user's signed-in Claude Code or Codex CLI without a separate API key; stream replies, stop running requests, choose CLI paths, and send an explicit live connection check.
- Expand pseudocode and control-flow support for SPARC, SystemZ, and Motorola 6809; improve AArch64 scalar/vector floating-point, RISC-V ABI handling, and eBPF atomic and shift semantics.
- Recover additional SPARC jump tables and safer conditional-diamond values; retain architecture-specific behavior explicitly when generic C would be misleading.
- Improve MCP search and graph pagination, memory inspection, user/debug type layouts, and setup guidance for Codex and Claude Code.

## Fixed
- Prevent stale condition flags and incorrect direct-branch classification at address zero.
- Bound assistant and MCP input/output, isolate live assistant probes from the current project, and terminate nested CLI processes on stop or timeout.
- Improve CLI discovery from GUI launches and handle paths containing spaces.
- Keep decompiler propagation conservative around side effects, reassignment, conflicting paths, and unsupported architecture behavior.

## Removed
No user-facing analysis capabilities were removed in this release.

# Lens 1.0.0 — Stokes

Lens 1.0.0 is the first major release. It brings the accumulated analysis, type recovery, debugger, and malware-triage work from the 0.6 series into the Stokes release line. The release overlay appears the first time this version starts and can be reopened from **Help → What’s New**.

## New
- Add a first-launch release overlay with separate New, Fixed, and Removed sections.
- Remember the last release whose notes were dismissed, so the overlay appears once per version.
- Type Windows ACL and security-descriptor APIs for pseudocode and watched-call arguments.
- Add static access-control evidence and a dedicated dynamic trace category.
- Highlight bounded object-security setter calls followed by process creation, with call-site and trace-step evidence.
- Add typed Windows token and privilege APIs with static import evidence and bounded runtime correlation.
- Add typed Windows registry APIs and correlate observed key activity with later removals.
- Analyze ELF eBPF files with selected relocations, control flow, calling convention, and pseudocode support.
- Name 20 common eBPF helper calls and recover supported base BTF types and globals.
- Import supported DWARF and CodeView/PDB names and types into pseudocode.
- Recover supported frame-based locals and floating-point argument locations across more processor ABIs.
- Improve switch-table recovery and safe control-flow merge expressions.
- Recover nested fixed-array indexes, flexible-array records, and compiler-scaled pointer indexes.
- Scan file-backed sections for bounded entropy evidence and link static malware clues to import call sites.
- Expose bounded section entropy measurements in overview, CLI text, and JSON output.
- Link static capability signals to bounded import call sites and containing functions.
- Add aligned debugger memory read/write watchpoints and retain watched-call registers, stack values, and bounded string previews.
- Correlate bounded read, cryptography, file-change, memory-write, execution-control, token-change, and access-control events in dynamic traces.
- Reduce dense call-graph drawing work by batching edges and caching labels.
- Read ELF, PE, and Mach-O file-backed sections through shared storage, copying data only when an edit needs it.
- Expand the GitHub Pages release archive and keep the same release sections in GitHub and in the app.

## Fixed
- Keep dense call-graph rendering responsive by reducing per-edge drawing submissions and label allocations.
- Fall back to raw bounded symbol names when demangling fails.
- Bound trace correlation searches and preserve uncertainty about API success, target identity, and malicious intent.
- Preserve user annotations and settings across app updates.

## Removed
- No user-facing analysis capabilities were removed in this release.

The source-based IDA Pro estimate remains 50.3% through the 0.6.561 audit (approximate 46.8–53.8% range). The 1.0.0 additions have not received a separate parity audit. This estimate measures feature coverage, not runtime equivalence.
# Lens 0.6.562 — Fourier

Windows ACL and security-descriptor APIs now have typed prototypes for pseudocode and watched-call arguments. Static triage groups descriptor inspection and modification APIs; dynamic review adds an access-control category and highlights bounded object-security changes followed by process creation. Temporal order does not establish that the same object was changed, that an API succeeded, or that the activity is malicious.

- Type `GetNamedSecurityInfoA/W` object names, object kinds, security flags, and returned descriptor components.
- Type `SetNamedSecurityInfoA/W` object names, security flags, owner/group SIDs, and ACL arguments.
- Type handle-based `GetSecurityInfo` and `SetSecurityInfo` calls.
- Type `SetEntriesInAclA/W` explicit-entry arrays and old/new ACL pointers.
- Type `AccessCheck` token, requested access, privilege-set buffers, granted mask, and result outputs.
- Type `PrivilegeCheck` required-privilege input and result output.
- Type ACL initialization, validation, information query, and ACE lookup APIs.
- Type access-allowed and access-denied ACE insertion, including the extended flag variants.
- Type `DeleteAce` ACL and entry-index arguments.
- Type ANSI and wide SDDL-to-security-descriptor conversion APIs.
- Type ANSI and wide security-descriptor-to-SDDL conversion APIs.
- Type ANSI and wide SID-to-string and string-to-SID conversion APIs.
- Type `GetFileSecurityA/W` descriptor-buffer and required-size outputs.
- Type `SetFileSecurityA/W` security flags and descriptor inputs.
- Type `SetKernelObjectSecurity` object handle, security flags, and descriptor.
- Type native `Nt/ZwSetSecurityObject` object handles, flags, and descriptor pointers.
- Type security-descriptor initialization and validation calls.
- Type descriptor DACL, owner, and group getters/setters with presence/defaulted outputs.
- Type relative/absolute descriptor conversion APIs and their size buffers.
- Type generic access-mask mapping, well-known SID creation, and SID equality.
- Add a dedicated static capability group and explainable access-control triage signal.
- Categorize observed ACL, SID, and security-descriptor APIs in debugger trace review.
- Correlate bounded object-security setter calls followed by process creation, retaining call-site and trace-step evidence.
- Bound the new sequence to 32 intervening API calls and 256 trace steps.
- Keep the sequence heuristic and preserve ambiguity about target-object identity and API success.
- Keep descriptor/ACL structures as typed pointers; bounded string previews still require the existing opt-in.

GitHub Actions run [46322768066](https://github.com/ker0s3ner/Lens/actions/runs/46322768066) passed unit tests, the analysis smoke corpus, deterministic golden analysis, and Apple Silicon packaging; release publication is skipped on draft PR #26. No local build or installation was performed. The last full source-based IDA estimate is 50.3% through 0.6.561; 0.6.562 awaits re-scoring.

# Lens 0.6.561 — Fourier

Windows access-token and privilege APIs now have typed signatures for pseudocode and watched-call argument inspection. Static triage surfaces token security imports, and dynamic traces categorize observed token calls and correlate token-state changes followed by process creation. These are capability and timing clues; they do not prove privilege elevation, successful token changes, or causation.

- Type `OpenProcessToken` and `OpenThreadToken` handle, access-mask, and output arguments.
- Type `GetTokenInformation` input class, output buffer, byte size, and returned length.
- Type `SetTokenInformation` input class, structure pointer, and size.
- Type `AdjustTokenPrivileges` state, previous-state, and length arguments.
- Type `AdjustTokenGroups` state, previous-state, and length arguments.
- Type ANSI and wide `LookupPrivilegeValueA/W` system and privilege-name pointers.
- Type ANSI and wide `LookupPrivilegeNameA/W` LUID and output-name buffers.
- Type ANSI and wide `LookupPrivilegeDisplayNameA/W` name, display buffer, size, and language output.
- Type `CheckTokenMembership` SID and membership output.
- Type `CheckTokenMembershipEx` flags and membership output.
- Type `CreateRestrictedToken` SID and privilege array inputs plus returned token handle.
- Type `DuplicateToken` impersonation level and returned token handle.
- Type `DuplicateTokenEx` access, security attributes, impersonation level, token type, and returned handle.
- Type `ImpersonateLoggedOnUser` and its token handle.
- Type `ImpersonateSelf` and its impersonation level.
- Type `RevertToSelf` and its Boolean result.
- Type `SetThreadToken` optional thread pointer and token handle.
- Type `CreateProcessAsUserA/W` and `CreateProcessWithTokenW` token, command, environment, startup, and process-information arguments.
- Type native `Nt/ZwOpenProcessToken` output token, process, and access arguments.
- Type native `Nt/ZwOpenThreadToken` thread, access, self-open flag, and output token.
- Type native `Nt/ZwQueryInformationToken` information class, output buffer, and lengths.
- Type native `Nt/ZwSetInformationToken` information class, input structure, and size.
- Type native `Nt/ZwAdjustPrivilegesToken` privilege state, previous-state buffer, and lengths.
- Type native `Nt/ZwDuplicateToken` output handle, access, object attributes, and token mode.
- Type native `Nt/ZwImpersonateThread` thread handles and security-quality-of-service pointer.
- Add a dedicated static capability group for Win32 and native token and privilege imports.
- Show an explainable token-operation triage signal while acknowledging legitimate security-tool use.
- Categorize observed token APIs under a dedicated debugger trace category.
- Highlight bounded token-state-change → process-creation sequences in dynamic trace review.
- Retain ordered API names, steps, and call-site addresses for the sequence and JSON export.
- Bound correlation to 32 intervening API calls and 256 trace steps.
- Keep sequence matching explicitly heuristic; timing does not prove a shared security context or causal relationship.

GitHub Actions run [46321607022](https://github.com/ker0s3ner/Lens/actions/runs/46321607022) passed unit, smoke, golden-analysis, and Apple Silicon packaging; publication was skipped on draft PR #26. No local build or installation was performed. The cumulative source-based estimate through 0.6.561 is 50.3% weighted feature coverage (approximate 46.8–53.8% uncertainty); runtime equivalence remains unverified.

# Lens 0.6.560 — Fourier

Windows registry analysis now covers more ANSI, Unicode, and native APIs. The built-in prototypes improve imported-call pseudocode and debugger argument previews, while dynamic trace review correlates registry key activity with observed value or key removal. These are bounded heuristics: the trace does not establish key identity or API success.

- Type ANSI and wide-character `RegOpenKeyExA/W` calls.
- Type ANSI and wide-character `RegCreateKeyExA/W` calls, including output handles and disposition.
- Type ANSI `RegSetValueExA` and `RegQueryValueExA` buffers alongside the existing wide variants.
- Type ANSI `RegDeleteValueA` and `RegDeleteKeyA` calls.
- Type ANSI `RegDeleteTreeA` calls.
- Type ANSI and wide `RegDeleteKeyExA/W` calls.
- Type ANSI `RegEnumKeyExA` output buffers and lengths.
- Type ANSI `RegEnumValueA` names, data, and output lengths.
- Type ANSI `RegGetValueA` path, name, flags, type, and output buffer arguments.
- Type ANSI and wide `RegQueryInfoKeyA/W` metadata outputs.
- Type ANSI and wide `RegSetKeyValueA/W` paths, names, data, and byte counts.
- Type `RegOpenCurrentUser` access and output-handle arguments.
- Type ANSI and wide `RegConnectRegistryA/W` machine names and output handles.
- Type `RegFlushKey`.
- Type ANSI and wide `RegLoadKeyA/W` and `RegSaveKeyA/W` paths.
- Type native `NtDeleteKey` and `ZwDeleteKey` calls.
- Type native `NtDeleteValueKey` and `ZwDeleteValueKey` calls.
- Expand static registry capability evidence to native query, enumeration, load/save, and key-management imports.
- Include native key/value deletion APIs in configuration-removal clues.
- Correlate bounded key-open activity followed by observed registry value or key removal.
- Bound each registry correlation to 32 intervening calls and 256 trace steps.
- Retain ordered API names, trace steps, and call-site addresses in sequence evidence.
- Show a readable registry-removal sequence label in dynamic trace review.
- Capture bounded `RegSetKeyValueA/W` input data when watched-buffer capture is enabled.
- Keep correlation heuristic: the sequence does not prove the same key was affected or that either API succeeded.

GitHub Actions run [46318863644](https://github.com/ker0s3ner/Lens/actions/runs/46318863644) passed unit, smoke, golden-analysis, and Apple Silicon packaging; publication was skipped on draft PR #26. No local build or installation was performed. The combined candidate estimate is reported for 0.6.561.

# Lens 0.6.559 — Fourier

Static malware triage now measures entropy by file-backed section and gives analysts bounded, navigable evidence. Large sections are sampled evenly with a strict per-section byte cap; executable and writable flags remain visible so high-entropy data is not presented as a malware verdict.

- Calculate Shannon entropy separately for each file-backed section.
- Skip sections smaller than 1 KiB to avoid noisy tiny samples.
- Sample large sections evenly across their full byte range.
- Cap the entropy sample at 64 KiB per section and analysis at 128 eligible sections.
- Report sampled bytes separately from total file-backed bytes.
- Retain each section's virtual address and file offset.
- Expose executable and writable permission flags with each measurement.
- Add explainable triage evidence for sections of at least 4 KiB above 7.2/8 entropy.
- Distinguish high-entropy executable sections from high-entropy data sections.
- Give high-entropy writable executable sections a separate higher-severity heuristic.
- Keep compression, encryption, and packing explanations explicitly probabilistic.
- Show per-section entropy bars and permission flags in the app overview.
- Navigate from a section measurement directly to its disassembly address.
- Include section entropy records in CLI JSON analysis output.
- Report when the 128-section cap omits additional eligible sections in the overview, CLI, and JSON.
- Print section measurements in CLI report output.

GitHub Actions run [46315216079](https://github.com/ker0s3ner/Lens/actions/runs/46315216079) passed unit, smoke, golden-analysis, and Apple Silicon packaging; release publication was skipped on draft PR #26. No local build or installation was performed. The current cumulative source-based estimate through 0.6.561 is **50.3%** weighted feature coverage (approximate **46.8–53.8%** uncertainty); 0.6.559 remains historically scored at 50.2%, and runtime equivalence remains unverified.

# Lens 0.6.558 — Fourier

Dense call graphs now render zoomed-out edges and arrowheads from shared meshes, cache shortened labels, and fall back safely when symbol demangling fails. Dynamic traces also flag a bounded read → crypto → file-mutation sequence as a heuristic, with linked call-site evidence. Static triage reports crypto imports alongside file activity or removal APIs and links those clues to their import call sites. API order does not prove a shared file, successful encryption, or malicious intent.

- Batch zoomed-out call-graph edges into one mesh, reducing per-edge painter submissions on dense views.
- Keep antialiased strokes when batching those zoomed-out graph edges.
- Batch visible call-graph arrowheads into a shared mesh instead of allocating one polygon per edge.
- Reserve edge-mesh storage only for the active zoom mode.
- Precompute shortened call-graph labels when the graph is built, avoiding per-frame label allocation.
- Fall back to the raw bounded symbol when demangling a call-graph name panics.
- Recognize Windows `ReadFile` output and its supported A/W/Ex spellings in runtime traces.
- Recognize `NtReadFile` and `ZwReadFile` as read stages.
- Recognize POSIX `read`, `pread`, `readv`, and positional/vector variants as data-read stages.
- Recognize Windows `CryptEncrypt`, `BCryptEncrypt`, and `NCryptEncrypt` families in runtime crypto stages.
- Recognize OpenSSL EVP, CommonCrypto, mbed TLS, libsodium, and Libgcrypt crypto calls.
- Treat observed file-write APIs as file-mutation stages.
- Treat deletion, unlink, truncation, and end-of-file changes as file-mutation stages.
- Treat rename and replacement APIs as file-mutation stages.
- Highlight bounded read → crypto → file-mutation sequences in the dynamic trace.
- Choose the nearest earlier crypto call and read call for each qualifying later mutation.
- Limit sequence lookback to 32 observed API calls.
- Reject sequences whose observed trace-step span exceeds 256 steps.
- Retain the ordered API names, trace steps, and first/last call-site addresses for navigation and export.
- Make each sequence button navigate to the final observed call site.
- Show a readable behavior-pattern label alongside each sequence in the debugger.
- Include the readable behavior-pattern label in dynamic-trace JSON exports.
- Match runtime heuristic signals case-insensitively after removing module, import, and stdcall decoration.
- Add a low-severity static clue when crypto and file APIs coexist in one binary.
- Add a separate static clue when crypto and file-removal APIs coexist.
- Link the new static crypto/file clues to bounded matching import call sites.

GitHub Actions run [46310328236](https://github.com/ker0s3ner/Lens/actions/runs/46310328236) passed unit, smoke, golden-analysis, Apple Silicon packaging, and artifact upload; release publication was skipped on the draft PR. No local build or installation was performed. The source-based re-audit estimates 50.1% weighted IDA Pro capability (approximate 46.6–53.6% uncertainty); the 50% feature-coverage target is met provisionally, not as a runtime-equivalence claim.

# Lens 0.6.557 — Fourier

Live debugger events now preserve and interpret more bounded post-call output values. After an explicit step-over, Lens captures outputs from `CheckRemoteDebuggerPresent`, `GetExitCodeProcess`, and `GetExitCodeThread`, alongside the supported `Nt/ZwQueryInformationProcess` debug classes added in 0.6.556. Event outcomes distinguish debugger-presence results, debug-port/object/flags values, process/thread exit codes, and `STILL_ACTIVE`. Win32 BOOL and NTSTATUS rules gate reads separately; failed and pending calls do not trigger output reads.

- Capture the `CheckRemoteDebuggerPresent` output BOOL after an explicit successful step-over.
- Interpret that BOOL as the API's reported debugger-present or debugger-absent result.
- Capture the output DWORD from `GetExitCodeProcess` after an explicit successful step-over.
- Capture the output DWORD from `GetExitCodeThread` after an explicit successful step-over.
- Identify process exit code 259 as the reported `STILL_ACTIVE` value.
- Identify thread exit code 259 as the reported `STILL_ACTIVE` value.
- Preserve other process exit codes as their reported hexadecimal value.
- Preserve other thread exit codes as their reported hexadecimal value.
- Interpret zero and nonzero `ProcessDebugPort` values in the event outcome.
- Interpret zero and nonzero `ProcessDebugObjectHandle` values in the event outcome.
- Explain the debugger indication represented by zero and nonzero `ProcessDebugFlags` values.
- Gate remote-debug and exit-code output reads using Win32 BOOL success semantics.
- Gate process-information output reads using NTSTATUS success semantics.
- Skip output reads when the selected API reports failure.
- Skip NT process-information output reads for `STATUS_PENDING`.
- Require a non-null output pointer and the supported query's declared output size.
- Bound post-call scalar reads to the supported one-, four-, or eight-byte width.
- Resolve output pointers from the x86/x64 argument registers and stack slots.
- Interpret a scalar only when the complete expected number of bytes was read.
- Keep raw bytes and their interpretation with the originating event for event details and JSON/TSV export.

Candidate checks are tracked on [draft PR #26](https://github.com/ker0s3ner/Lens/pull/26). No local build or installation was performed. The source-based re-audit of built candidate 0.6.557 estimates 49.9% weighted IDA Pro capability (approximate 46.4–53.4% range). The 50% target remains unmet; this estimate measures feature coverage, not runtime equivalence or reliability.

# Lens 0.6.556 — Fourier

Lens now keeps manual code/data re-analysis off the interface thread and retains the current listing while the new analysis runs. When a watched `NtQueryInformationProcess` or `ZwQueryInformationProcess` call is explicitly stepped over, Lens can also capture the bounded output value for `ProcessDebugPort`, `ProcessDebugObjectHandle`, or `ProcessDebugFlags` after an NT-success result. These output bytes stay linked to their event in the debugger and exports; failed and pending calls do not trigger output reads.

- Run D/A/U data-definition re-analysis on a worker thread.
- Run pointer-table promotion re-analysis on a worker thread.
- Run array-definition re-analysis on a worker thread.
- Run manual function-creation re-analysis on a worker thread.
- Keep the previous listing and analysis available until replacement analysis completes.
- Coalesce repeated edits during analysis into one follow-up analysis.
- Build that follow-up from the latest saved function and data annotations.
- Show the background function-discovery count in the status bar.
- Show elapsed re-analysis time without blocking navigation.
- Request regular UI frames while background re-analysis is active.
- Catch analysis-worker panics and report them in the message log.
- Report re-analysis failures while retaining the last usable analysis.
- Report completion time and the resulting analysis statistics.
- Capture `ProcessDebugPort` output after an explicit step-over of a watched NT query.
- Capture `ProcessDebugObjectHandle` output after an explicit step-over of a watched NT query.
- Capture `ProcessDebugFlags` output after an explicit step-over of a watched NT query.
- Read only the documented scalar width for each supported information class, capped at eight bytes.
- Require a successful NT status before reading post-call output memory.
- Skip output reads when the call is pending, failed, malformed, or uses an unsupported information class.
- Keep captured output bytes attached to the originating dynamic event.
- Show post-call output bytes in the debugger event details.
- Include captured output bytes in copied event JSON.
- Add an `output_preview` column to copied event TSV.

GitHub Actions run [46302921607](https://github.com/ker0s3ner/Lens/actions/runs/46302921607) passed unit tests, the analysis smoke corpus, deterministic golden analysis, Apple Silicon app packaging, and artifact upload. PR-only release publication and version-tag steps were skipped. No local build or installation was performed. The last scored candidate remains 0.6.555 at 49.7% (approximate 46.2–53.2% range); 0.6.556 has not been re-scored.

# Lens 0.6.555 — Fourier

Static control-flow analysis now resolves additional optimized forwarding paths. MIPS32 and MIPS64 `jr`/no-link `jalr` tails can follow bounded `lui`/`addiu`, `lui`/`ori`, and register-copy sequences to validated function or import targets. Address arithmetic respects 32-bit wrapping, MIPS64 sign extension, and signed immediate widths; unsupported mixtures and unresolved targets remain unknown. Tail edges feed caller/xref and no-return analysis.

Return classification now handles numeric return-register aliases (`$31` and `x1`), MIPS no-link `jalr` returns, AArch64 `br x30`, and ARM32 `bx r14`. No-link RISC-V jumps through `x1` are returns; other `jalr x0` instructions remain jumps. This keeps returns, indirect tail calls, and ordinary calls distinct in CFG traversal.

Validated single-block forwarding stubs can now be labeled as thunks when their setup instructions are limited to supported address materialization and register copies. Recognition covers x86/x64, ARM/Thumb, AArch64, RISC-V, MIPS, and PowerPC; MIPS accepts only a recognized no-op delay-slot block. Functions containing other instructions or unsupported address chains retain ordinary function labels.

- Resolve MIPS32 indirect tail targets from bounded `lui`/`addiu` sequences.
- Resolve MIPS64 indirect tail targets from bounded `lui`/`daddiu` sequences.
- Resolve MIPS `lui`/`ori` absolute address construction.
- Follow MIPS register-to-register forwarding copies before `jr` and no-link `jalr`.
- Handle immediate-only MIPS address materialization from the zero register.
- Apply MIPS32 modulo-32 address arithmetic without host-width leakage.
- Sign-extend MIPS64 `lui` results and 32-bit `addiu` results correctly.
- Reject mixed MIPS OR/add arithmetic chains that cannot be reconstructed safely.
- Bound MIPS target setup walks to 16 preceding instructions.
- Require recovered MIPS targets to match known code, symbols, or import slots.
- Classify MIPS `jalr $zero, target` as an indirect jump rather than a call.
- Classify MIPS no-link `jalr` through `$ra`/`$31` as a return.
- Recognize MIPS `$31`/`$ra` return aliases without substring matching.
- Recognize RISC-V `jr x1` and zero-link `jalr` return forms.
- Recognize AArch64 `br x30` and ARM32 `bx r14` return aliases.
- Mark multi-instruction x86/x64 register-forwarding stubs as thunks when setup is safe.
- Mark resolved ARM/Thumb, AArch64, RISC-V, MIPS, and PowerPC forwarding stubs as thunks.
- Require one straight-line block and a bounded setup sequence for thunk labels.
- Restrict thunk setup to architecture-specific address-forming/copy instructions.
- Accept MIPS delay-slot thunks only when the separate delay block contains a no-op.
- Carry validated tail-call targets into existing caller, xref, and no-return propagation.

GitHub Actions candidate checks are pending. No local build or installation was performed. Provisional source estimate: 49.7% weighted IDA Pro capability (approximate 46.2–53.2% range); the 50% target remains unmet.

# Lens 0.6.554 — Fourier

Lens now recognizes eBPF ELF objects and brings their instruction flow into the existing static analysis pipeline. The first pass covers common control flow, relocatable subprogram calls, global-data addresses, the BPF calling convention, and core register/stack pseudocode. Supported base ELF `.BTF` metadata now supplies function prototypes, named layouts, and mapped global-data types. Pseudocode also names 20 common Linux helper IDs, uses their typed argument lists, and models endian conversion and 32/64-bit min/max instructions. LLDB can set aligned read, write, or read/write data watchpoints at 1, 2, 4, or 8 bytes from the debugger's memory view. CO-RE relocation and kernel runtime verification remain outside this release.

When opt-in watched API tracing stops at a local-launch call entry, Lens previews up to 64 bytes from selected file, remote-process-memory, registry-value, and network write buffers. Captures remain with the event and JSON/TSV exports. They represent requested input data; they do not prove API success. Stack-passed API arguments now account for x86/x64 entry return addresses and Windows x64 shadow space.

ELF, PE, and Mach-O segments now reference one shared source-file image by validated offsets instead of copying section bytes. Reads, search, and static analysis use that shared backing, while a section is copied only when a patch writes to it. Raw binary handling remains unchanged. The Linux large-file GitHub gate analyzed a 104,865,792-byte synthetic ELF with 128 MiB zero-fill in 4.624 seconds at 212.57 MiB peak RSS (384 MiB limit); this is one synthetic workload, not a broad performance guarantee.

String discovery now decodes valid UTF-8 and target-endian UTF-16 (including surrogate pairs) in file-backed data segments. It rejects malformed encodings, preserves decoded Unicode text and exact byte lengths, and caps each stored string at 1 MiB to bound per-string memory use on unusually large inputs.

Struct-member pseudocode now recovers all dimensions of fixed multidimensional arrays from checked byte offsets, including nested struct array elements. Header-tested loops with multiple unconditional back-edge blocks now render as C-style `for` loops when all latches share the same safe induction updates; unrelated setup stays before the loop and mismatched/unsafe latches retain conservative output. User-defined records also accept standard trailing flexible-array members with correct alignment and known header size, while the element count remains unknown; pointer offsets resolve to indexed elements and nested struct fields. Typed pointers to fixed arrays also render compiler-scaled variable address terms as nested subscripts such as `matrix[row][column]`. Unknown dimensions, overflowing extents, and layouts that disagree with the recorded field size remain unresolved.

Hard-float ARM32 ELF files now use prototype-backed scalar VFP argument locations: doubles consume aligned register pairs, exhausted VFP slots spill to the shared stack argument area, and known floating-point returns use `s0`/`d0`. Soft-float files retain base AAPCS core-register placement. Homogeneous aggregates, variadic VFP placement, and full single/double register alias tracking are not claimed.

- Recognize ELF machine type `EM_BPF` as 64-bit eBPF.
- Add eBPF to the architecture selector and CLI raw-architecture list.
- Decode eBPF instructions through Capstone's extended BPF mode.
- Use the fixed eight-byte instruction slot for eBPF code scanning and recovery.
- Color BPF `r0`–`r10` operands as registers in the listing and hex disassembly view.
- Classify `exit` as a function return in control-flow analysis.
- Recover unconditional and conditional BPF jump destinations from signed instruction offsets.
- Respect ELF byte order when decoding BPF jump offsets and call immediates.
- Keep helper IDs out of the direct-address call/reference path.
- Name 20 stable Linux helper IDs, including map access, time/random, task identity, packet reads, perf output, and ring-buffer operations.
- Render known helper calls with their helper names and typed BPF ABI arguments; leave unknown IDs as raw calls.
- Resolve BPF pseudo-calls to mapped function addresses in linked and relocatable code.
- Apply `R_BPF_64_32` relocations for global and section-symbol subprogram calls.
- Apply `R_BPF_64_64` relocations to validated `lddw` wide-immediate pairs.
- Keep unresolved map or external symbols conservative when their target is absent.
- Model the BPF ABI with `r0` return, `r1`–`r5` arguments, `r6`–`r9` callee-saved, and `r10` frame pointer.
- Lift `lddw` assignments into register values so relocated global-data addresses can be named.
- Lift common `mov`, arithmetic, bitwise, shift, division, remainder, and negation operations.
- Lift 16/32/64-bit big- and little-endian conversion instructions according to the ELF byte order.
- Lift unsigned and signed 32/64-bit minimum and maximum operations with matching comparison types.
- Preserve 32-bit ALU zero-extension and distinguish signed comparisons and arithmetic shifts.
- Recover byte, halfword, word, and doubleword stack loads and stores.
- Retain safe fallback behavior for unsupported BPF instructions and unresolved relocations.
- Leave patching and native debugging unavailable for eBPF targets.
- Map supported AArch64 DWARF general/vector registers to the generic pseudocode register identities.
- Map supported ARM32/Thumb DWARF general registers to generic pseudocode variables.
- Map RISC-V DWARF integer and floating-point registers to their ABI-backed pseudocode variables.
- Map MIPS and PowerPC DWARF general/floating-point register locals where the generic lifter tracks them.
- Map Motorola 68000 DWARF data/address register locals to typed pseudocode variables.
- Map eBPF DWARF `r0`–`r10` register locals to the BPF ABI variables.
- Preserve a DWARF local name/type only when every recovered record for that register agrees.
- Reject unmapped architecture registers and conflicting local names without replacing generated variables.
- Carry accepted non-x86 DWARF local types into pseudocode declaration and expression type inference.
- Recover DWARF stack locals from supported x86 and non-x86 frame-pointer locations when the decompiler independently observes the matching stack slot.
- Keep CFA-only, moving-location, conflicting, or unobserved stack slots on generated conservative paths.
- Parse bounded base ELF `.BTF` headers, string tables, and supported type records.
- Import supported BTF function signatures with parameter names/types and return types into decompiler prototypes.
- Import named BTF integer aliases and typedefs into the existing type database.
- Import supported BTF structure and union member layouts.
- Preserve validated BTF bitfield storage offsets, widths, and target byte order.
- Import signed and unsigned BTF enum constants, including representable 64-bit values.
- Resolve BTF pointers, arrays, qualifiers, typedef chains, and forward declarations conservatively.
- Read BTF `DATASEC` and `VAR` records for defined global variables.
- Map BTF global data records only into validated non-executable ELF segments.
- Reuse recovered global names and types in existing data navigation, analysis, and pseudocode paths.
- Preserve DWARF layouts on duplicate type names while retaining non-conflicting BTF definitions.
- Expose imported debug-global types in CLI JSON while retaining the older PDB-named field for compatibility.
- Bound BTF section size, type count, string access, recursion depth, and all file/address ranges.
- Keep unsupported BTF kinds and invalid or unmapped records out of imported type data.
- Leave CO-RE relocations, `.BTF.ext`, split BTF, verifier semantics, and kernel runtime debugging unsupported.
- Set LLDB data watchpoints for aligned 1/2/4/8-byte addresses in read, write, or read/write mode.
- Validate hexadecimal addresses, alignment, size, and paused-target state before issuing a watchpoint command.
- Surface target watchpoint-slot and resource errors in the debugger console and stop-event flow.
- Structure header-tested loops when the preheader ends in a trailing sequence of safe constant induction-variable initializers; earlier setup stays before the loop.
- Link import-based malware triage signals to bounded direct-call and import-slot callsites, labeled with their containing function.
- Navigate from a signal to its disassembly callsite; normalize module-qualified, Mach-O underscore, PE import-thunk, and stdcall-decorated API names.
- Build the callsite index during background analysis, cap per-import and per-signal results, and explain when no static import callsite resolves.
- Use the AArch64 AAPCS64 v0–v7 register bank for prototype-backed floating-point parameters and returns, with overflow floating-point arguments on the stack. Keep x0–x7 for integer and pointer values.
- Use v0 for prototype-backed AArch64 floating-point returns and invalidate SIMD registers conservatively across calls because the lifter tracks whole vectors, not preserved low lanes.
- Recover every fixed multidimensional struct-array index from validated member byte offsets, including member paths inside nested struct arrays.
- Render compiler-scaled variable indexes through typed pointers to fixed arrays as nested C subscripts.
- Read the ARM ELF hard-float flag and route prototype-backed scalar AAPCS32 floats/doubles through the VFP argument bank.
- Align AAPCS32 double arguments to even single-register slots, spill exhausted scalar candidates to stack, and use the VFP result register for known floating returns.
- Keep AAPCS32 homogeneous aggregates, variadic VFP argument placement, and complete S/D register alias tracking unsupported.
- Keep parsed ELF, PE, and Mach-O section data in a shared source image and detach only a section being edited.
- Discover valid NUL-terminated UTF-8 strings in non-executable file-backed data, preserving Unicode scalars and exact source byte lengths.
- Decode target-endian UTF-16 strings including surrogate pairs; discard malformed encodings and cap decoded strings at 1 MiB.
- Provisional IDA Pro parity estimate is 49.5% weighted capability coverage (approximate uncertainty range 46.0–53.0%); the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local app build or installation is performed.

# Lens 0.6.553 — Fourier

Safe two-arm CFG merges now recover conditional values from pure expressions, not just literal constants. Lens substitutes a C-style conditional only when both branch expressions and the original condition read variables that neither arm changes.

- Recover a merge when each arm assigns the same generated temporary.
- Support literal constants after checked constant folding.
- Support unchanged parameter and register copies on either arm.
- Support pure unary expressions on either arm.
- Support pure binary arithmetic and comparison expressions on either arm.
- Support safe casts and nested pure ternary expressions.
- Preserve the original taken/fallthrough order in each conditional expression.
- Require a direct two-arm diamond with exactly two merge predecessors.
- Require both incoming edges to be forward edges.
- Require both arms to reach the merge block directly.
- Verify that branch conditions remain unchanged across both arms.
- Verify that variables referenced by either branch value remain unchanged across both arms.
- Check statement writes and register definitions when validating unchanged inputs.
- Keep loads, dereferences, calls, and opaque expressions out of moved values.
- Reject partial assignments when either arm has no safe reaching value.
- Reject branch values that conflict or collapse to the same expression.
- Stop substitution at a write to the merged destination.
- Substitute recovered values through merge statements, register definitions, returns, indirect branches, and branch conditions.

# Lens 0.6.552 — Fourier

The decompiler now recovers differing constant values assigned on both sides of a direct conditional diamond and substitutes a C-style conditional expression at the merge. This produces a readable merged value while rejecting loop edges, extra predecessors, reassignment barriers, and conditions changed by either arm.

- Detect direct two-arm conditional diamonds with one shared merge block.
- Preserve the condition's taken and fallthrough arm ordering in the reconstructed expression.
- Require both branch blocks to reach the same merge directly.
- Require exactly two incoming predecessors at the merge.
- Require both arm edges to move forward in address order.
- Read the last safe reaching assignment from each branch block.
- Fold supported constant arithmetic and unary expressions before comparing branch values.
- Recover different constant values as a C-style conditional expression.
- Keep identical incoming constants on the existing convergent-constant path.
- Require a generated temporary destination before replacing a merged value.
- Avoid moving calls, memory reads, or opaque expressions across the branch boundary.
- Keep the original merge when either branch does not provide a supported constant value.
- Preserve the merge when a prior predecessor write clobbers a value used by its reaching assignment.
- Preserve the merge when either branch changes a variable used by the branch condition.
- Stop substitution at a reassignment of the merged destination.
- Update downstream statements, register definitions, returns, indirect branches, and conditions.
- Skip loops, backward edges, additional predecessors, and non-diamond control flow.
- Leave unused merge temporaries for the existing bounded dead-temporary cleanup.

# Lens 0.6.551 — Fourier

PE files with an adjacent PDB now import supported frame-relative and register-resident x86/x64 local names and types into pseudocode. Local records are associated with their containing procedure and use the existing conservative storage-conflict handling.

- Import PDB `S_REGREL32` locals from module symbol streams.
- Associate frame-relative locals with their containing PDB procedure.
- Stop associating locals when the PDB procedure scope ends.
- Recover x86 stack locals only when CodeView identifies EBP as the frame base.
- Recover x64 stack locals only when CodeView identifies RBP as the frame base.
- Preserve negative frame offsets as local stack slots.
- Skip positive frame offsets that correspond to parameters rather than locals.
- Skip frame-relative symbols based on unsupported registers.
- Resolve CodeView primitive local type indices.
- Resolve named PDB local types through the existing CodeView type table.
- Import PDB `S_REGISTER` locals from supported procedure scopes.
- Map x86 EAX, ECX, EDX, EBX, ESP, EBP, ESI, and EDI locals to decompiler registers.
- Map x64 RAX, RDX, RCX, RBX, RSI, RDI, RBP, RSP, and R8–R15 locals to decompiler registers.
- Map x86 XMM0–XMM7 locals to the existing x86 vector-register identities.
- Map x64 XMM0–XMM15 locals to the existing x64 vector-register identities.
- Carry PDB local types into the shared pseudocode declaration and expression-inference path.
- Keep generated declarations when multiple PDB locals conflict for one storage slot.
- Report the number of imported PDB locals in binary analysis notes.

# Lens 0.6.550 — Fourier

DWARF local recovery now reads supported stack/register locations from direct expressions and bounded location lists. x86 pseudocode imports locals when every supported range agrees on one storage location; locals that move between unsupported or conflicting locations keep conservative generated names and types.

- Read legacy `.debug_loc` stack-local location lists.
- Read DWARF 5 `.debug_loclists` entries.
- Resolve DWARF 5 `loclistx` location-list indexes.
- Resolve address-indexed and base-address-relative location ranges through gimli.
- Reuse supported frame-offset and frame-register-plus-offset stack expressions in location lists.
- Recover x86 register-resident locals described by direct register expressions.
- Map x86-64 DWARF general-purpose register numbers to Lens register identities.
- Map i386 DWARF general-purpose register numbers to Lens register identities.
- Map x86-64 DWARF XMM registers to Lens vector-register identities.
- Map i386 DWARF XMM registers to Lens vector-register identities.
- Preserve a local only when all supported location-list entries agree on its storage.
- Reject location lists that move a local between conflicting stack slots or registers.
- Bound location-list traversal to 256 entries per local.
- Emit recovered types on register-backed local declarations.
- Keep argument-register names when a local location conflicts with an ABI parameter.
- Retain frame-pointer checks for stack locals and generated fallbacks for unsupported expressions.

# Lens 0.6.549 — Fourier

DWARF import now follows bounded same-compilation-unit abstract-origin and specification references when optimized concrete DIEs omit declaration attributes. Function signatures and supported frame-based locals can retain source names and types from their abstract declarations. Direct concrete-DIE attributes keep precedence; unsupported cross-unit references and malformed chains retain existing fallbacks.

- Resolve function names through `DW_AT_abstract_origin` references.
- Resolve function names through `DW_AT_specification` references.
- Recover function return types from referenced declarations.
- Recover formal-parameter names from referenced declarations.
- Recover formal-parameter types from referenced declarations.
- Recover local-variable names from referenced declarations.
- Recover local-variable types from referenced declarations.
- Reuse referenced frame-base expressions when a concrete subprogram omits them.
- Prefer attributes present directly on the concrete DIE before inherited values.
- Follow chained declaration references with a fixed depth bound.
- Stop cyclic or malformed reference chains without unbounded traversal.
- Preserve current fallbacks when attributes are absent or references are not same-unit references.

# Lens 0.6.548 — Fourier

DWARF-backed x86 pseudocode now uses supported stack-local names and types instead of generic `var_XX` integer declarations. Import is limited to unambiguous frame-pointer locations; optimized-out, register-only, reused-slot, and unsupported locations retain conservative pseudocode.

- Read simple register-based DWARF frame bases.
- Read `DW_OP_call_frame_cfa` frame bases for recognized frame-pointer functions.
- Resolve `DW_OP_fbreg` stack-local locations.
- Resolve direct register-plus-offset locations when they use the declared frame register.
- Require a single supported location operation instead of guessing through composite expressions.
- Collect local-variable DIEs from nested lexical scopes within a function.
- Associate each local with the owning subprogram address.
- Ignore compiler-generated artificial local variables.
- Ignore non-stack, optimized-out, and nonnegative frame locations.
- Apply imported names only to stack slots actually discovered in the function body.
- Show imported local types in pseudocode declarations.
- Carry local DWARF types into expression inference and member access formatting.
- Preserve pointer spelling in imported local declarations.
- Format fixed-array local declarations with the name before array dimensions.
- Keep generated names and inferred types when lexical scopes reuse one slot for different locals.
- Avoid C keywords, invalid identifiers, and parameter-name collisions when renaming locals.
- Preserve explicit user variable types over imported DWARF types.
- Retain the existing generated-name and inferred-integer fallback when debug locations are unsupported.

# Lens 0.6.547 — Fourier

Mach-O analysis now recognizes common Objective-C runtime and dyld APIs with typed prototypes, and runtime traces classify reflective class, method, and selector activity separately. This improves call-site context for Objective-C programs while keeping behavior labels descriptive rather than treating reflection as malicious.

- Add typed Objective-C metaclass lookup alongside existing class lookup.
- Add Objective-C protocol lookup and class-pair allocation prototypes.
- Add class-pair registration and disposal prototypes.
- Add superclass and class-name lookup prototypes.
- Add instance and class method lookup prototypes.
- Add method-list and ivar-list enumeration prototypes.
- Add instance-variable lookup prototypes.
- Add method selector and type-encoding lookup prototypes.
- Add method return-type copy and buffer-query prototypes.
- Add selector name and UID lookup prototypes alongside existing selector registration.
- Add autorelease and autorelease-pool push/pop prototypes.
- Add strong-slot storage and autoreleased-return-value helper prototypes.
- Add retain-autorelease, retain-autorelease-return, and block-retain helper prototypes.
- Add associated-object get and set prototypes.
- Add dyld image count, image name, and image header prototypes.
- Add dyld image VM slide lookup.
- Add dyld image add/remove callback registration prototypes.
- Add `dlopen_preflight` prototype with its boolean result.
- Classify Objective-C class, method, selector, and ownership calls as `runtime-reflection` in behavior review.
- Keep runtime-reflection as its own filterable event category in debugger trace review.
- Classify dyld image callbacks and preflight checks with runtime-code-loading evidence.
- Preserve opaque Objective-C and dyld objects as pointers instead of inventing record layouts.
- Keep runtime categories heuristic and descriptive; they are not a malware verdict.

# Lens 0.6.546 — Fourier

Dense call graphs now use a smaller edge budget and cached edge geometry, reducing the work required to open and repaint the view. When the graph is truncated, relationships to the selected function are kept ahead of surrounding links.

- Limit dense call graphs to 768 rendered edges and report when the edge limit is reached.
- Keep direct outgoing edges from the selected function before surrounding relationships.
- Keep direct incoming caller edges to the selected function before surrounding relationships.
- Precompute each call-graph curve's four control points when the graph is built.
- Precompute each curve's clipping bounds when the graph is built.
- Reuse cached curve geometry across repaints.
- Apply pan transforms to cached graph-coordinate points without rebuilding routes.
- Apply zoom transforms to cached graph-coordinate points without rebuilding routes.
- Draw straight edges instead of cubic curves below 55% zoom.
- Skip arrowhead polygons in the simplified zoomed-out rendering mode.
- Use shared node-size and layer-spacing constants for node rectangles and edge anchors.
- Preserve endpoint hover highlighting with cached edge geometry.
- Keep viewport culling so offscreen edges are skipped before painting.
- Preserve the existing node and neighbor caps for unusually large call graphs.
- Continue to show explicit truncation feedback when relationships are omitted.

# Lens 0.6.545 — Fourier

Jump-table switches now structure cases whose bodies span straight-line basic blocks. The decompiler retains case fallthrough and shared exits when their control flow is unambiguous, and leaves branching or overlapping regions in the existing goto form.

- Follow unconditional jumps through consecutive blocks within a case body.
- Follow explicit fallthrough edges through consecutive blocks within a case body.
- Emit statements from every recovered block in the original execution order.
- Keep case labels attached to their original jump-table targets.
- Structure a case that returns from its final block rather than its entry block.
- Structure mixed switches where some cases return and others reach a shared continuation.
- Recognize a shared continuation immediately following a case body.
- Require all case exits to agree on the same shared continuation.
- Stop case-body collection at a shared continuation with multiple incoming edges.
- Preserve fallthrough from a multi-block case into the immediately following case.
- Add `break` only when a case exits the switch to the shared continuation.
- Keep return values and return statements on the actual terminal case block.
- Reject case bodies that overlap or converge into another case's interior.
- Reject external entries into the middle of a recovered case body.
- Reject conditional branches inside a case body and preserve the goto fallback.
- Reject indirect control flow inside a case body and preserve the goto fallback.
- Reject backward, non-linear intra-case jumps instead of changing their execution order.
- Keep non-case blocks outside the switch body available to the enclosing CFG walk.
- Preserve conservative label/goto output whenever case ownership or exit behavior is ambiguous.

# Lens 0.6.544 — Fourier

The decompiler now renders eligible header-tested counting loops as C-style `for` loops. It preserves the original initialization, update order, and conservative control-flow fallbacks when it cannot prove the transformation safe.

- Render header-tested counting loops as `for` statements instead of `while` blocks.
- Place a constant loop initializer in the first clause when a unique unconditional preheader assigns the loop variable.
- Keep the initializer in its original location when the preheader is shared, labeled, side-effecting, or non-constant.
- Preserve the loop's actual condition polarity for either exit-branch direction.
- Recover positive constant increments of any supported scalar size.
- Recover negative constant decrements.
- Recognize commuted constant addition such as `1 + i`.
- Collect multiple pure scalar updates into one comma-separated `for` update expression.
- Preserve the original order of statement updates before final register updates.
- Recover updates represented as ordinary decompiler assignments.
- Recover updates materialized from final register definitions at the block edge.
- Remove moved updates from the loop body so they execute only once per iteration.
- Require a unique latch so every path back to the loop condition performs the update.
- Require at least one update variable to participate in the loop condition.
- Decline zero-step, side-effecting, unsupported, and multiply materialized updates.
- Retain the existing `while` representation for loops with header statements or unsafe step expressions.
- Restore nested loop suppression state after structuring an inner loop.

# Lens 0.6.543 — Fourier

Decompiler conditionals now retain compatible object-pointer qualifiers, and debugger watch evaluation and console history have explicit bounds. These changes improve typed pointer expressions while keeping long tracing sessions responsive.

- Merge simple conditional pointers to the same base object type.
- Preserve `const` when either branch's pointee is const-qualified.
- Preserve `volatile` when either branch's pointee is volatile-qualified.
- Preserve `restrict` when either branch's pointee carries that qualifier.
- Combine pointee qualifiers from both arms regardless of branch order.
- Recover a qualified `void *` for compatible object-pointer/void-pointer conditionals.
- Keep callback and function-pointer conditional merges conservative.
- Keep pointer-to-pointer conditional merges conservative.
- Keep typedef-based pointer conversions on the conservative fallback path.
- Reuse the conditional type for local declarations and return-type inference.
- Limit debugger watch lists to 32 expressions per session.
- Reject watch expressions longer than 256 bytes.
- Reject control characters in watch expressions.
- Ignore duplicate expressions while preserving the original order.
- Bound watch normalization so it stops after the configured limit.
- Explain rejected, duplicate, and over-limit watches in the debugger console.
- Keep the latest 1,000 debugger console lines in a rolling buffer.
- Evict the oldest console entry when the buffer reaches its limit.
- Route LLDB output and command feedback through the bounded console buffer.
- Retain recent trace output and errors while preventing unbounded console growth.
- Cap displayed watch results at 512 bytes while retaining a readable preview.

# Lens 0.6.542 — Fourier

Lens now validates complete file-backed ranges before accepting loader sections and metadata. Truncated or overflowing ranges are skipped with bounded diagnostics instead of being silently clipped into partial segments.

- Reject ELF section ranges that overflow or extend beyond the input file.
- Reject ELF load-segment ranges that are incomplete instead of decoding truncated bytes.
- Reject ELF load segments whose declared file size exceeds their memory size.
- Preserve valid ELF zero-fill sections without requiring file-backed bytes.
- Reject incomplete PE raw-section data instead of silently shortening the section.
- Keep zero-length PE raw sections valid as virtual-only sections.
- Check universal Mach-O slice offsets before slicing the source file.
- Skip out-of-range Mach-O fileset entries with an analysis note.
- Ignore malformed Mach-O data-in-code tables rather than reading partial records.
- Ignore malformed Mach-O function-start tables rather than deriving partial function hints.
- Bound repeated invalid-range notes so corrupt section tables cannot flood analysis output.
- Convert 64-bit file offsets and lengths to host indexes with checked conversions.
- Use checked range-end arithmetic for all newly validated loader paths.

# Lens 0.6.541 — Fourier

Pseudocode now recovers typed array subscripts from flattened pointer arithmetic with scaled indexes and constant byte displacements. Recovery supports byte arrays, large known element sizes, and both ascending and descending index expressions while retaining conservative fallbacks for ambiguous offsets.

- Flatten nested pointer addition and subtraction before recognizing an array access.
- Combine constant byte displacements with checked arithmetic.
- Recognize `index * stride` when the index appears on either side of multiplication.
- Recognize power-of-two strides expressed as left shifts.
- Recover implicit unit-stride indexes for typed byte pointers.
- Render accesses with positive constant byte bias as adjusted element indexes when aligned.
- Render accesses with negative constant byte bias as adjusted element indexes when aligned.
- Recover subtraction-based descending array indexes.
- Combine mixed addition and subtraction terms into one index and displacement.
- Support known element strides larger than 255 bytes.
- Recognize shift-derived strides through 2^31 when they match a known pointee size.
- Follow pointer typedefs when checking the pointee element size.
- Require the inferred stride to equal the known element size.
- Require constant byte displacements to land on element boundaries.
- Reject multiple pointer bases and multiple variable index terms as ambiguous.
- Keep unknown, mismatched, and unaligned accesses in the existing dereference form.

# Lens 0.6.540 — Fourier

Decompiler type recovery now follows C integer promotions for unary expressions, handles extended integer and enum ranges, and recognizes common Windows and POSIX scalar aliases throughout annotations, prototypes, layouts, and bitfields.

- Recover signed `__int128` values in arithmetic and nested expressions.
- Recover unsigned `__uint128` values and preserve their signedness in common arithmetic results.
- Carry 128-bit expression types into return and local type inference.
- Recognize 128-bit integer pointees in compatible pointer-difference recovery.
- Apply integer promotions to narrow signed operands used with unary `+`.
- Apply integer promotions to narrow signed operands used with unary `-`.
- Apply integer promotions to narrow signed operands used with bitwise complement.
- Preserve floating types for unary plus and minus.
- Leave floating bitwise complement unresolved instead of assigning it a numeric type.
- Infer signed 32-bit enum arithmetic when every declared value fits `int`.
- Infer unsigned 32-bit enum arithmetic when values exceed `INT_MAX` but fit `uint32_t`.
- Use a conservative 64-bit signed class for enum ranges that exceed 32-bit integer types.
- Add fixed-width Windows and POSIX scalar names to decompiler arithmetic recovery.
- Parse these scalar names in user prototypes and type annotations.
- Apply the correct byte size and alignment to the added scalar aliases in record layouts.
- Accept supported Windows scalar aliases as integer bitfield storage types.

# Lens 0.6.539 — Fourier

Pointer-difference expressions now recover their signed result type when both operands point to a compatible, known complete object type. CFG merge-value discovery also uses a single reverse block scan for reaching definitions.

- Infer `ptrdiff_t` for compatible pointer subtraction over supported scalar targets.
- Infer pointer differences for complete enum targets.
- Infer pointer differences for complete struct and union targets with known layouts.
- Follow pointer typedef aliases before comparing the target types.
- Ignore target `const`, `volatile`, and `restrict` qualifiers when checking compatible pointees.
- Normalize `ptrdiff_t` to the binary's target pointer width in typed pseudocode.
- Carry recovered pointer-difference types into typed local declarations and return inference.
- Keep `void *` subtraction unresolved.
- Keep function-pointer subtraction unresolved.
- Keep incomplete records and unknown pointee layouts unresolved.
- Keep differences between incompatible target types unresolved.
- Scan predecessor statements once in reverse to collect the latest reaching assignments.
- Reuse the reaching-value map for both convergent copy and constant propagation.
- Allow unrelated trailing assignments while rejecting values whose source variables are overwritten later.
- Preserve side-effect, self-reference, and expression-size guards during merge propagation.

GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, artifact upload, and release publication. No local app build or installation was performed.

# Lens 0.6.538 — Fourier

Decompiler dataflow and pointer typing now retain more valid information across control-flow merges while rejecting stale or qualifier-unsafe values.

- Propagate convergent copies when unrelated statements follow the reaching assignment in each predecessor.
- Find the last assignment to a merged temporary instead of requiring it to be the predecessor's final statement.
- Reject propagation when a later predecessor statement overwrites any source variable used by the reaching value.
- Keep copy propagation conservative for self-references, loads, calls, and opaque expressions.
- Carry matching safe expressions through every incoming edge into the merge block.
- Carry equal constants through merge edges even when unrelated predecessor statements follow them.
- Continue propagation through dependent CFG merges using the existing fixed-point pass.
- Merge conditional object pointers when their recovered pointee types match.
- Recognize the C conditional pointer conversion between `void *` and a similarly qualified object pointer.
- Preserve `const`, `volatile`, and `restrict` distinctions when comparing pointer targets.
- Keep incompatible pointer targets unresolved instead of guessing a common pointee.
- Merge conditional function pointers only when return type, parameter types, and variadic status match.
- Infer pointee types from the shared expression type resolver, including typed variables and indirect calls.
- Recover typed dereferences through conditional pointer expressions.
- Recover return types for calls through conditional function-pointer expressions when both signatures agree.

GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, artifact upload, and release publication. No local app build or installation was performed.

[GitHub release](https://github.com/ker0s3ner/Lens/releases/tag/v0.6.538)

# Lens 0.6.537 — Fourier

Cross-platform dynamic triage now connects observed network transfer, file staging, file-permission changes or renames, and later process execution. Static analysis also labels these filesystem capabilities and keeps their correlation language at the API-capability level.

- Add static capability categories for filesystem permission changes and file replacement/rename APIs.
- Add explainable threat signals for permission changes and file replacement.
- Correlate those filesystem capabilities with process-related APIs while labeling the relationship as import co-presence.
- Recognize POSIX `chmod`, `fchmod`, `fchmodat`, and `lchmod` call sites.
- Recognize Windows file-attribute updates and MoveFile/MoveFileEx/ReplaceFile variants.
- Recognize POSIX `rename`, `renameat`, `renameat2`, and macOS `renamex_np` call sites.
- Add typed prototypes for the newly covered Windows file replacement, attribute, and network-write APIs.
- Add typed prototypes for `lchmod` and `renamex_np`.
- Classify WinHTTP and WinINet write operations as filesystem/network behavior events.
- Expand process-launch recognition to `fexecve`, `vfork`, `CreateProcessInternal`, and `NtCreateUserProcess`.
- Interpret Windows move, replace, and attribute APIs using BOOL success semantics.
- Interpret POSIX rename and permission APIs using status-code semantics.
- Highlight observed file-write → permission-change → process-execution sequences.
- Highlight observed file-write → rename → process-execution sequences.
- Highlight observed network-activity → file-write → process-execution sequences.
- Preserve ordered PCs, steps, and API names for each stage so existing navigation and trace exports expose the new evidence.
- Extend network-write recognition to `sendto`, `sendmsg`, `WSASend`, `WinHttpWriteData`, `InternetWriteFile`, and CoreFoundation stream writes.
- Keep correlations bounded to a 32-call search window, 256 trace steps, and the existing global sequence cap.

These are analyst-triage heuristics. API order does not prove that calls share a file, socket, or process, and reported return values do not prove system effects. GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, artifact upload, and GitHub release publication. Apple Silicon artifact SHA-256: `26b1504b78bd0ddbb719297b17a5746926b9c8d5f9d847a43a103021605b4a4c`. No local app build or installation was performed.

# Lens 0.6.536 — Fourier

Dynamic behavior sequences now retain call-site addresses and ordered per-stage completion/return evidence, support clickable stages and full TSV export, and preserve the existing JSON endpoint fields. Flat jump-table switches can span unrelated CFG blocks, and unsupported wide RISC-V integer argument layouts are rejected safely.

- Preserve the existing `first_pc` and `last_pc` sequence fields as callee-entry addresses for consumers of the v1 trace JSON schema.
- Add separate `first_call_site_pc` and `last_call_site_pc` fields for the actual observed call instructions.
- Navigate from a behavior-sequence summary to its final call instruction instead of the callee entry.
- Export every matched sequence stage with its trace step, call-site address, and API name.
- Keep sequence stage ordering aligned with the observed API call order.
- Make individual sequence stages clickable in the debugger so analysts can navigate to intermediate evidence.
- Mark whether each watched sequence API was stepped over, stopped before completion, or has no captured completion event.
- Show captured API return outcomes in stage tooltips without treating a pre-call stop as a completed action.
- Include the matching runtime event ID, completion state, return value, and return outcome in per-stage JSON evidence when available.
- Add a TSV copy action for sequence stages, including stages beyond the eight displayed inline.
- Structure flat jump-table switches when unrelated reachable blocks appear between the dispatch and the shared continuation, while retaining those blocks in the outer CFG walk.
- Decline typed RISC-V integer argument layouts wider than XLEN until split-register placement is modeled, avoiding guessed single-register and undersized stack assignments.

Dynamic API correlations remain heuristic; a stopped-before-call event does not establish that the API ran, and a stepped-over result does not establish target identity or malicious intent. GitHub Actions passed unit tests, smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, artifact upload, and GitHub release publication. Apple Silicon artifact SHA-256: `57f163ebf0a00fec7b9b3bb5824f2c2474fa20a85beeda00b73c9ad28c25f090`. No local app build or installation was performed.

[GitHub release](https://github.com/ker0s3ner/Lens/releases/tag/v0.6.536)

# Lens 0.6.536 — Fourier

- Preserve the existing `first_pc` and `last_pc` sequence fields as callee-entry addresses for consumers of the v1 trace JSON schema.
- Add separate `first_call_site_pc` and `last_call_site_pc` fields for the actual observed call instructions.
- Navigate from a behavior-sequence summary to its final call instruction instead of the callee entry.
- Export every matched sequence stage with its trace step, call-site address, and API name.
- Keep sequence stage ordering aligned with the observed API call order.
- Make individual sequence stages clickable in the debugger so analysts can navigate to intermediate evidence.
- Mark whether each watched sequence API was stepped over, stopped before completion, or has no captured completion event.
- Show captured API return outcomes in stage tooltips without treating a pre-call stop as a completed action.
- Include the matching runtime event ID, completion state, return value, and return outcome in per-stage JSON evidence when available.
- Add a TSV copy action for sequence stages, including stages beyond the eight displayed inline.
- Structure flat jump-table switches when unrelated reachable blocks appear between the dispatch and the shared continuation, while retaining those blocks in the outer CFG walk.
- Decline typed RISC-V integer argument layouts wider than XLEN until split-register placement is modeled, avoiding guessed single-register and undersized stack assignments.

Dynamic API correlations remain heuristic; a stopped-before-call event does not establish that the API ran, and a stepped-over result does not establish target identity or malicious intent. This release is built and verified by GitHub Actions; no local app build or installation is performed.

# Lens 0.6.535 — Fourier

- Track SP-relative outgoing stack stores within a basic block for typed RISC-V calls.
- Recover nested frame-plus-displacement expressions with checked addition and subtraction so stack operands resolve to stable offsets.
- Assign supported scalar arguments beyond the available RISC-V integer and floating-point register banks to aligned stack slots.
- Preserve the typed prototype's argument order while reading values from integer registers, FPRs, and stack slots.
- Render incoming RISC-V hard-float stack parameters from a dedicated stack-argument variable namespace.
- Keep stack parameter variables distinct from register parameter names when mixed signatures consume both register banks.
- Apply prototype names and types to recovered stack parameters in pseudocode.
- Clear cached outgoing stack values after each call so later calls cannot reuse stale arguments.
- Keep variadic named parameters type-mapped and collect trailing variadic register arguments using the integer convention.
- Recognize nested SP-relative offsets with checked arithmetic instead of losing nonzero displacements.
- Omit guessed call arguments and emit an explanatory pseudocode comment when a typed scalar layout needs unsupported multi-register placement.
- Decline automatic aggregate placement until imported field layouts are available to the ABI classifier.

The mapper still does not reconstruct split multi-register scalars, homogeneous floating aggregates, stack arguments set up in predecessor blocks, or indirect-call prototypes. GitHub Actions passed unit tests, smoke corpus, golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `87060b46b59fbd7cc6b140f7762226e3308115a6b884704e328587b9f0c8ed58`. No local app build or installation was performed.


# Lens 0.6.534 — Fourier

- Read the RISC-V floating-point ABI selection from the ELF `e_flags` field.
- Distinguish soft-float, single-float, double-float, and quad-float ABI declarations.
- Keep soft-float function arguments and results in the integer ABI registers.
- Route typed scalar floating-point parameters through the RISC-V `fa0`–`fa7` register bank when the ELF ABI allows their width.
- Keep `double` arguments in integer registers for the single-float ABI instead of assigning them to too-narrow FPRs.
- Allocate floating-point and integer argument registers independently in mixed typed parameter lists.
- Fall back to integer argument registers after the available floating-point argument registers are exhausted.
- Resolve `f0`–`f31` names back to their physical FPR indices when renaming typed parameters.
- Render typed hard-float function parameters from their actual integer or floating-point argument registers.
- Pass known hard-float call arguments to callees in prototype order across both register banks.
- Map fixed parameters of variadic functions by type and collect trailing variadic values from integer argument registers.
- Return supported hard-float scalar results through `fa0`.
- Keep integer call results in `a0` even when the calling function itself returns a floating-point value.
- Preserve the existing integer-only behavior for non-RISC-V architectures and RISC-V soft-float binaries.
- Avoid guessing register assignments for typed signatures that exceed currently modeled register capacity.

Homogeneous aggregate classification, stack-passed typed arguments, indirect-call prototype recovery, and compiler-generated hard-float corpus validation remain roadmap work. GitHub Actions passed unit tests, smoke corpus, golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `3797ffc01ace9d754437cdaab2d7c80291a0292b816e56a1febbdf0dc629ec1a`. No local app build or installation was performed.


# Lens 0.6.533 — Fourier

- Track RISC-V floating-point registers f0–f31 as independent decompiler state rather than dropping their writes.
- Resolve RISC-V floating register ABI aliases ft0–ft7 and ft8–ft11 to their architectural registers.
- Resolve RISC-V saved-register aliases fs0–fs11 to their architectural registers.
- Resolve RISC-V argument aliases fa0–fa7 to their architectural registers.
- Treat RISC-V floating registers as caller-clobbered across calls until ABI-specific preservation is modeled.
- Preserve single- versus double-precision identity in RISC-V add, subtract, multiply, and divide expressions.
- Retain explicit RISC-V rounding-mode operands for arithmetic and conversion instructions.
- Lift RISC-V fused multiply-add, multiply-subtract, negated multiply-add, and negated multiply-subtract operations without losing fused semantics.
- Lift RISC-V floating equality, less-than, less-or-equal, and Zfa quiet comparison forms.
- Preserve precision and NaN behavior distinctions in RISC-V minimum and maximum operations, including Zfa minm/maxm.
- Preserve precision in RISC-V sign-injection, negated sign-injection, and XOR sign-injection operations.
- Lift RISC-V square root and retain its rounding mode.
- Lift RISC-V floating classification as a 32-bit integer result.
- Lift Zfa floating immediate loads as named floating constants instead of integer conversions.
- Lift Zfa round-to-integral and round-to-integral-exact operations with their rounding mode.
- Preserve bit-transfer semantics for RISC-V floating/integer moves, including RV64 high-half and paired-double forms.
- Load RISC-V single- and double-precision values from memory at their correct widths.
- Store RISC-V single- and double-precision values to memory at their correct widths.
- Seed recovered RISC-V floating register types from the instruction precision and register aliases.
- Retain existing MIPS floating-register type recovery while sharing the cross-architecture type-seeding path.

Hard-float ABI parameter placement and full prototype recovery remain roadmap work. GitHub Actions passed unit tests, smoke corpus, golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `2891bb4c2967b52878827a1752ce08815179163324d289fd14e51684ae4fb337`. No local app build or installation was performed.


# Lens 0.6.532 — Fourier

- Recover every dimension from CodeView arrays, including non-square shapes whose byte extents are cumulative.
- Use `LF_STRIDED_ARRAY` element spacing when deriving declared element counts.
- Preserve total byte extents for imported PDB arrays so field bounds and storage sizes stay consistent.
- Reject PDB array shapes with zero extents instead of emitting incomplete declarations.
- Reject non-divisible cumulative array extents rather than rounding element counts.
- Reject array strides smaller than the recovered element storage size.
- Render multidimensional PDB types with all recovered C array dimensions instead of flattening them to one bound.
- Retain unsigned CodeView enum values through the full `u64` range in generated enum declarations.
- Keep PDB enum members whose values exceed `i64::MAX` instead of silently dropping those entries.
- Recover the fixed `vbptr` member location from PDB virtual-base records.
- Deduplicate a shared inherited `vbptr` at the same offset while preserving distinct virtual-base pointers.
- Keep virtual base object placement dynamic; imported layouts do not invent a fixed base-subobject offset.

GitHub Actions passed unit tests, the analysis smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Apple Silicon artifact SHA-256: `6fa2a43713ae2972fe3abaae7087ee87f9389531317ec1b767bbdac4254de396`. No local app build or installation was performed. The 44.2% provisional IDA Pro estimate is from the 0.6.529 source review and has not been re-audited for this release; the 50% goal remains unmet.


# Lens 0.6.531 — Fourier

- Lift compressed RISC-V `c.not` as a bitwise complement of the destination's current value.
- Lift compressed RISC-V `c.neg` as two's-complement negation of the destination's current value.
- Lift Zcb `c.zext.b` with an explicit eight-bit mask.
- Lift Zcb `c.zext.h` with an explicit sixteen-bit mask.
- Lift Zcb `c.zext.w` with an explicit 32-bit mask for RV64 semantics.
- Lift Zcb `c.sext.b` with an explicit signed eight-bit cast.
- Lift Zcb `c.sext.h` with an explicit signed sixteen-bit cast.
- Lift Zcb `c.sext.w` with an explicit signed 32-bit cast.
- Lift compressed RISC-V `c.mul` with implicit-destination and explicit three-register operand forms.
- Keep RV32 behavior correct for zero-extending word forms by applying a mask at the destination width.
- Cap call-graph symbol demangling at 4 KiB and bound stored node labels to 96 characters.
- Bound call-graph thunk labels and node subtitles so binary-provided symbols cannot create oversized UI text.
- Make shared UI text truncation scan only the requested prefix instead of traversing the full input string.
- Draw each visible call-graph curve as one cubic shape rather than several separately submitted line segments.
- Draw call-graph arrowheads as a single filled triangle instead of three line segments.
- Hide call-graph node names below 0.5× zoom, where labels are too small to read.
- Hide call-graph subtitles and no-return labels below 0.75× zoom to reduce dense-view drawing work.
- Keep a useful bounded function name in hover tooltips when the on-box label is shortened.

GitHub Actions passed unit tests, the analysis smoke corpus, deterministic golden analysis, tag/version validation, Apple Silicon packaging, and release upload. Artifact SHA-256: `6a90cbdbf69f1878cc961f9060c857c9b9b29b237871f61b098201a1286f4022`. No local app build or installation was performed.

The provisional 44.2% IDA Pro estimate is from the 0.6.529 source review and has not been re-audited for this release. The 50% goal remains unmet.


# Lens 0.6.530 — Fourier

- Lift common RISC-V compressed integer ALU forms (`c.sub`, `c.and`, `c.or`, `c.xor`, and `c.andi`) into expressions using the destination's current value where the ISA uses a two-operand form.
- Recover compressed `c.addw`, `c.subw`, and `c.addiw` with explicit 32-bit arithmetic and sign extension on RV64.
- Resolve `c.addi4spn` from the architectural stack pointer, including disassemblers that omit the implicit source operand.
- Lift compressed `c.lui` as a RISC-V upper-immediate load.
- Lift compressed `c.slli`, `c.srli`, and `c.srai` with XLEN-specific shift masks and signed right-shift behavior.
- Correct RISC-V arithmetic-right-shift widths for RV32 versus RV64 instead of always treating the input as 64-bit.
- Render `csrrw`, `csrrs`, and `csrrc` as named CSR write, set-bit, and clear-bit operations while preserving the returned old CSR value.
- Preserve immediate CSR variants with explicit immediate-operation names and values.
- Handle CSR aliases such as `csrr`, `csrw`, `csrs`, and `csrc`, including side effects when the destination is `zero`.
- Render cycle, time, and retired-instruction counter reads, including RV32 high-half aliases.
- Track MIPS `mthi` and `mtlo` writes so later HI/LO reads and multiply-accumulate operations use the assigned values.
- Invalidate MIPS HI/LO values across calls because the ABI treats these implicit registers as caller-clobbered.
- Recognize PDB pointer-to-array declarators as pointers in type classification and pointer-member navigation.
- Preserve PDB pointer-to-array pointee types through decompiler dereferences, conditional merges, and pointer arithmetic.
- Include pointer-to-array members in pointer xref discovery for PDB and analyst-applied layouts.
- Lift PowerPC `add.` and `addic.` results into condition state for following branches.
- Preserve PowerPC `subf.` operand order and compare its result for following conditional branches.
- Preserve condition state from PowerPC `and.`, `andi.`, and `andis.` record forms.
- Preserve condition state from PowerPC `or.` and `xor.` record forms.
- Lift PowerPC `nor.` and retain its result in condition state.
- Keep raw CSR names and values visible in pseudocode helper calls so unsupported CSR semantics are not silently discarded.
- Continue to use conservative fallbacks for unsupported instruction families and unknown pointer layouts.

# Lens 0.6.529 — Fourier

- Import fieldless DWARF variant-part enums with explicit discriminant values; skip payload-bearing or incomplete variant layouts.
- Import named DWARF typedefs, including fixed and multidimensional array aliases, into the Types database with their recovered storage sizes.
- Resolve array typedef sizes and element alignment through alias chains when laying out user-defined records.
- Add paused native macOS general-register snapshots for x86_64 and AArch64 local-child and attached sessions, using the matching Mach thread-state flavor.
- Surface native register-capture failures in debugger events instead of silently showing an empty register pane.
- Preserve each watched-call event's captured registers, stack words, and string previews in an expandable event detail and both JSON export paths.
- Follow fork and vfork child processes in Linux native attach sessions; process-wide pause, termination, paused-memory reads, and detach include followed child process groups.
- Highlight ordered image-unmap, memory-replacement, thread-context, and thread-resume calls as heuristic process-hollowing evidence; add typed NT unmap APIs and process-injection triage labels for the sequence stages.
- Normalize runtime API names before dynamic sequence matching, so module-qualified, import-decorated, and case-varied APIs still correlate; include process-hollowing stages in targeted-process-control highlighting.
- Add bounded paused-target memory reads to native macOS local-child and attach sessions using Mach task ports and `mach_vm_read_overwrite`; report task-port permission failures to the analyst.
- Model MIPS64's N64 eight-register argument convention and register aliases, while retaining MIPS32's four-register o32 convention for decompiler parameters and calls.
- Correct MIPS and PowerPC decompiler stack-parameter numbering: stack home/linkage areas no longer get counted twice, so overflow parameters retain their ABI argument indices.
- Lay out function flow graphs in a linear topological pass after classifying cycle edges across every CFG component, avoiding up to 200 full-edge relaxation scans; cull offscreen edges before painting and avoid a duplicate per-edge point allocation.
- Resolve signatures through typed dereferenced function-pointer slots, pointer-offset targets, conditional targets, and pointer-returning calls; render their return and argument types, and accept pointer-to-function-pointer declarators.
- Seed prototype and user-assigned parameter types onto ABI argument registers or stack slots before inference, preserving typed dereferences, enum identity, and readable parameter declarations across architectures with overlapping register and parameter names.
- Propagate side-effect-free conditional expressions through convergent CFG merges while continuing to reject expressions that duplicate loads, calls, or opaque values.
- Bound iterative pseudocode type recovery by distinct destination variables rather than raw assignment count, limiting redundant rounds in functions with repeated writes.
- Structure natural loops in larger functions with immediate-dominator analysis using linear CFG storage and a bounded loop-region scan; irreducible, unsafe, and over-budget regions remain explicit gotos.
- Correlate observed process enumeration with later targeted process-control APIs within bounded trace windows, highlight both call sites, and export the sequence as heuristic evidence.
- Symbolize common Linux <code>ptrace</code> requests and avoid treating every nonzero return as failure; PTRACE_PEEK results are data and a -1 result needs errno context.
- On debugger-helper shutdown, wait for running Linux tracees and fork/clone children to stop before detaching, avoiding a stop/detach race that could leave the target paused.
- Cancel queued LLDB target commands, pending step-over results, and active trace stepping after the target exits or launch/resume fails, preventing stale stop-context reads against a dead process.
- Preserve unnamed nonzero-width C bitfields as occupied storage in user-defined layouts while keeping them out of decompiler member-name recovery and symbol labels.
- Display anonymous bitfield rows as `<unnamed>` in the type inspector without exposing them as selectable field labels or xref destinations; omit empty names when flattening nested record layouts.
- Show bitfield values with an explicit LSB-first or MSB-first label based on the target byte order, so offsets on big-endian binaries are not mistaken for little-endian positions.
- Scope GCC `__attribute__((packed))` and `__attribute__((__packed__))` on individual fields to that member's alignment instead of incorrectly packing the entire record; record-level packed attributes remain record-wide.
- Cap call-graph expansion work at 128 recovered switch tables per function, and report when additional tables are omitted by the responsiveness limit.
- Highlight bounded service creation/reconfiguration → startup call sequences, optionally prefixed by `OpenSCManager`, as heuristic Windows persistence evidence; traces do not prove API success or shared service-handle identity.
- Highlight bounded registry key open/create → value write call sequences for review; traces omit key/value arguments, so they do not identify persistence locations or prove the write succeeded.
- Parse `long`/`long int` as 32-bit for PE targets and 64-bit for LP64 targets; size pointer-width typedefs from the target, and persist record alignment/long width through aliases, nested layouts, debug types, and saved annotations.
- Parse Windows `wchar_t` as 16-bit and ELF/Mach-O `wchar_t` as 32-bit, retaining the target width through nested and aliased layouts.
- Resolve ARM32 and Thumb indirect tail jumps through bounded MOV/MOVW/MOVT, ADR, PC-relative ADD/SUB, and literal-pool address setup when the target matches a known function or import.
- Follow ARM-state inline `add pc, pc, index, lsl #2` branch-table stubs to validated case destinations instead of exposing each branch instruction as a separate switch case.
- Reuse explicit or inferred return types across short call chains during pseudocode generation, with limits on depth, function count, and function size; unknown architecture-width fallbacks are not propagated.
- Resolve ARM32 indexed `ldr pc` table bases materialized by ADR, PC-relative ADD/SUB, PC-relative literal loads, or paired `movw`/`movt` constants.
- Resolve Thumb `TBB`/`TBH` table bases built by `movw`/`movt`; retain the existing ADR, PC-relative arithmetic, and literal-pool paths.
- Recover Thumb-2 `ldr pc, [base, index, lsl #2]` switch tables with PC-relative ADR/ADD/SUB, literal-pool, or `movw`/`movt` bases; validate absolute and signed-relative entries and normalize the Thumb mode bit before code checks.
- The native Linux debugger now captures AArch64 general registers and reads up to 128 bytes from paused targets for both local-child tracing and isolated process attach; x86_64 retains the same register and memory views.
- Preserve RISC-V `fmin`/`fmax` and Zfa `fminm`/`fmaxm` as explicit pseudocode calls, retaining their distinct NaN behavior and the architectural `-0.0 < +0.0` rule instead of approximating them with comparison ternaries.
- Preserve MIPS Release 6 `min`/`max` as explicit `fmin()`/`fmax()` operations, including NaN suppression and signed-zero selection instead of using comparison ternaries.
- Preserve all 16 standard MIPS floating-point compare predicates in named FCC values and make `bc1t`/`bc1f` branches consume the selected condition code, retaining ordered and unordered predicates as explicit architecture operations.
- Connect MIPS `movt`/`movf` conditional register updates to the selected FCC value, including optional condition-code operands.
- Track MIPS `$f0`–`$f31` as independent floating-point registers, seed their single/double types from instruction use, and propagate arithmetic, compare operands, and destination writes through decompiler value flow instead of leaving raw operand text.
- Import bounded fixed and multidimensional C array typedefs with checked element and total sizes, including arrays of pointers; retain every dimension in record fields and expand applied array aliases into navigable element offsets.
- Preserve MIPS `mfc1`/`mtc1`, `dmfc1`/`dmtc1`, and `mfhc1`/`mthc1` as explicit bit transfers between GPR and FPR state; word reads sign-extend on MIPS64, and `mthc1` retains the previous low word.
- Preserve single- and double-precision PowerPC and RISC-V `fmadd`, `fmsub`, `fnmadd`, and `fnmsub` instructions as fused `fmaf()`/`fma()` expressions in pseudocode, including addend and result negation, instead of implying a separately rounded multiply and add/subtract.
- Resolve PowerPC <code>bctr</code> tail transfers through bounded <code>lis</code>/<code>addis</code>/<code>addi</code>, <code>ori</code>, and <code>mtctr</code> setup when they yield a known function/import address.
- Classify RISC-V <code>JALR x0</code> as a jump and resolve bounded <code>AUIPC</code>/<code>LUI</code> plus <code>ADDI</code> register chains for known indirect tail-call targets, applying signed offsets and JALR's low-bit clearing rule.
- Resolve ARM64 indirect tail jumps when a bounded ADR/ADRP plus immediate ADD/SUB chain materializes a known function or import target; record the tail-call xref.
- Resolve x86/x64 indirect tail jumps whose register target is built by a short MOV/LEA chain in the same basic block; include verified function/import targets in call relationships and xrefs.
- Infer function-level no-return status from reachable CFG exits and known terminal calls, so a conditional abort does not erase a separate normal return path.
- Render RISC-V signed/unsigned division and remainder as architecture-specific operations, preserving defined divide-by-zero and signed-overflow results instead of inheriting C undefined behavior; RV64 word forms explicitly sign-extend their 32-bit result.
- Structure jump-table switches whose cases fall through to the next adjacent case block, preserving the original fallthrough behavior.
- Symbolize `QueryFullProcessImageName` flags as Win32 or native device-path requests in dynamic call arguments.
- Add typed `QueryFullProcessImageNameA/W` and `GetProcessImageFileNameA/W` inspection calls, process-event categories, and API-specific BOOL/character-count result summaries.
- Add typed `Nt/ZwQueryInformationThread` events and symbolize common thread-information classes, including `ThreadHideFromDebugger` and `ThreadBreakOnTermination`.
- Import PDB function-pointer typedef aliases into the Types database with the alias name in the correct C declarator position.
- Type remote-debugger checks, thread-information controls, and debug-output calls; summarize `IsDebuggerPresent` detections and distinguish `CheckRemoteDebuggerPresent` API success from its output result.
- Recover x86/x64 indirect jump tables with a scaled index and base register initialized by RIP-relative `LEA` or an immediate `MOV`.
- Recover Thumb TBB/TBH tables when the table base is held in a register established by an `ADR` or PC-relative `ADD`/`SUB`.
- Resolve Thumb TBB/TBH table bases loaded from bounded PC-relative literal-pool entries, honoring target byte order.
- Import CodeView `LF_ALIAS` and legacy `LF_ALIAS_ST` typedefs into the Types database, preserve alias names in PDB lookups, and inherit known target storage widths.
- Render PDB pointers to procedures as C function-pointer declarators, preserving pointer-valued return types and recognizing those declarations as pointer-sized fields.
- Render PDB pointers to fixed arrays as C pointer-to-array declarators instead of invalid `T[N] *` spellings; retain pointer-sized field layout.
- Parse PDB procedure signatures by balanced outer parentheses so nested callback parameter signatures remain intact.
- Bound Mach-O chained-fixup blob, symbol, table, segment, page, and pointer offsets with checked arithmetic; decode bounded multi-start overflow arrays; skip malformed pages and prevent pointer chains from crossing page bounds.
- Skip compressed chained-fixup symbol pools until decompression is supported instead of interpreting compressed bytes as symbol names.
- Decode 32-bit chained-pointer imports with 4-byte reads, the format-specific bind bit, ordinal, next-field, and stride.
- Add typed Mach VM read/overwrite, write, allocation, mapping, protection, region, task, and thread APIs for macOS call review.
- Categorize Mach VM region inspection as memory activity, thread-state updates with process-injection primitives, and task/thread lifecycle calls as process activity.
- Interpret Mach VM, task, and thread control return values as reported `KERN_SUCCESS` or Mach status errors while retaining the raw result.
- Carry enum identity through final CFG-edge register definitions when all inferred assignments agree.
- Infer a common C scalar return type when return paths produce compatible but differently signed or sized scalars; preserve conservative fallback for enum, pointer, and incompatible results.
- Carry identical constants through convergent control-flow merges into target-block register definitions, stopping at target-block reassignment barriers.
- Include final CFG-edge register definitions in expression type inference, so those values contribute to downstream member and cast recovery.
- Classify Linux `process_vm_writev`, macOS `mach_vm_*`/`task_*_for_pid`, and remote-thread control call sites as process-injection activity; keep cross-process reads in memory inspection.
- Interpret `WriteFile` BOOL results separately from its written-byte output parameter.
- Mark `WriteFileEx` as asynchronous submission and defer the final outcome to its completion callback.
- Interpret `NtWriteFile`/`ZwWriteFile` NTSTATUS results and direct reviewers to `IO_STATUS_BLOCK` for completion and bytes written.
- Interpret `NtWriteVirtualMemory`/`ZwWriteVirtualMemory` status separately from the output byte count, including possible partial writes on failure.
- Interpret `WriteProcessMemory` BOOL results separately from its bytes-written output parameter.
- Summarize `fwrite`/`fwrite_unlocked` as element counts, while POSIX write and positional/vector writes retain byte-count semantics.
- Add built-in prototypes for `WriteFileEx`, `NtWriteFile`/`ZwWriteFile`, `fwrite_unlocked`, `pwritev`, and `pwritev2` so runtime calls expose typed output and buffer arguments.
- Read up to 128 bytes from a user-entered address in paused Linux x86_64 native sessions.
- Prefill the memory address field from RIP when a native x86_64 register snapshot is available.
- Read local child memory through `process_vm_readv` and keep attached-target reads inside the isolated ptrace helper.
- Display bounded hex and ASCII rows, report partial reads and OS errors, and copy the returned bytes.
- Show when an attached-target memory request is pending and accept results only while the target remains paused, discarding stale replies after resume or a later stop.
- Correlate observed `WriteFile`, `NtWriteFile`, `fwrite`, `write`, and positional/vector write APIs with a later process launch.
- Correlate the same bounded write-API window with later `LoadLibrary`, `LdrLoadDll`, or `dlopen` calls.
- Export ordered write/launch and write/code-loading sequences with trace steps, PCs, API names, and heuristic labels.
- Bound write-to-execution matching to 32 observed calls and 256 trace steps; matches do not prove a file path, successful write, or causal relationship.
- Lift RISC-V atomic swap, add, XOR, AND, and OR operations as explicit memory updates.
- Lift RISC-V signed and unsigned atomic minimum/maximum operations with distinct semantic helpers.
- Preserve the previous memory value as the destination register result for RISC-V atomic read/modify/write instructions.
- Apply word and doubleword memory widths to RISC-V atomic operations, including sign-extended word results on RV64.
- Normalize RISC-V acquire/release mnemonic suffixes before semantic dispatch so ordering variants retain their operation semantics.
- Extend shared decompiler mnemonic normalization to recognize `.aq`, `.rl`, and `.aqrl` suffixes.
- Recover stripped ELF function starts from DWARF `.debug_frame` FDE records in addition to `.eh_frame`.
- Parse 32-bit and extended 64-bit DWARF frame records using the ELF byte order and target address width.
- Resolve `.debug_frame` section-relative CIE references and accept only complete, nonempty FDE ranges whose starts map to executable bytes.
- Bound malformed frame records and reject unsupported address/segment-selector layouts without adding guessed function roots.
- Capture watched API argument registers for ARM32 and Thumb (`r0`–`r3`).
- Capture watched API argument registers for RISC-V 32/64 (`a0`–`a7`).
- Capture watched API argument registers for MIPS32 (`a0`–`a3`) and MIPS64 (`a0`–`a7`).
- Capture watched API argument registers for PowerPC 32/64 (`r3`–`r10`).
- Show stopped Linux x86_64 general-purpose registers in the native debugger for local traced children and attached targets.
- Attach Linux native debugging to every existing thread in the selected process, whether the user enters its PID or one TID; refuse attachment if the thread list keeps changing during bounded stabilization.
- Enable Linux clone-event tracing so newly created threads join the isolated attach helper; internal clone stops resume automatically instead of appearing as false breakpoints.
- Copy the native register snapshot as stable name/value text for analysis handoffs.
- Keep attached-target register reads inside the isolated helper and label the register view's Linux x86_64 scope.
- Keep argument labels tied to the imported API prototype and preserve raw register values in event exports.
- Group curl, CFNetwork, NSURLSession, and NSURLConnection calls under the network behavior category.
- Add prototypes for libcurl easy APIs, OpenSSL `SSL_read`/`SSL_write` families, and `WaitFor*Ex` APIs so watched calls expose typed arguments.
- Correct `URLDownloadToCacheFileA/W` to return HRESULT and add the missing ANSI URL download prototypes.
- Give dynamic library and symbol resolution calls a dedicated runtime-code-loading event category and filter.
- Classify `LoadLibrary`, `LdrLoadDll`, `dlopen`, `dlsym`, and `GetProcAddress` call sites for runtime code-loading review.
- Correlate observed URL, HTTP, socket receive, curl, and CFNetwork activity followed by a process-launch API.
- Correlate the same network activity with a later `LoadLibrary`, `LdrLoadDll`, or `dlopen` call.
- Bound behavior-sequence matching to 32 observed calls and 256 traced instructions, with at most 256 displayed/exported sequences.
- Export each matched API in order with first/last trace steps and call-site addresses, and include a cap/may-be-truncated indicator; label matches as heuristics, not proof of downloaded execution or API success.
- Interpret `exec`-family returns as failure or an unexpected return, since a successful exec replaces the process.
- Interpret `posix_spawn` and `posix_spawnp` zero/nonzero return codes separately from `errno`-style APIs.
- Apply the documented `WinExec` success threshold (`> 31`) to reported return values.
- Apply the documented `ShellExecute` success threshold (`> 32`) without confusing `ShellExecuteEx` BOOL results.
- Keep `system()` results labeled as wait status instead of treating them as a child exit code.
- Interpret `URLDownloadToFile` and `URLDownloadToCacheFile` returns as HRESULT values.
- Interpret `InternetReadFile`, `WinHttpReadData`, and `ShellExecuteEx` returns as reported BOOL outcomes.
- Interpret `curl_easy_perform` zero/nonzero values as `CURLE_OK` or a reported CURLcode error.
- Interpret `getaddrinfo` and `WSAStartup` results as resolver/Winsock status codes.
- Interpret `connect` zero/nonzero returns using its reported status convention.
- Interpret `WaitForSingleObject` and `WaitForMultipleObjects` outcomes as signaled, abandoned, timed out, failed, or alertable-completion statuses.
- Add a low-severity process/thread status-query clue so `GetExitCodeProcess` and `GetExitCodeThread` calls can appear in runtime review.
- Treat `CreateProcessA`/`W` and `GetExitCodeProcess`/`GetExitCodeThread` results as reported BOOL values.
- Report `getrandom` as a byte count or an error result.
- Treat OpenSSL read/write results as plaintext byte counts or nonpositive results requiring `SSL_get_error` context; `_ex` calls retain their BOOL result and note that byte counts use an output parameter.
- Report `LoadLibrary`/`dlopen` module handles separately from `dlsym`/`GetProcAddress` symbol addresses.
- Interpret `LdrLoadDll` and `LdrGetProcedureAddress` returns using NTSTATUS conventions.
- Reduce call-graph curve tessellation based on both zoom and edge density, limiting per-frame painter work at the graph edge cap.
- Preserve raw return values; labels describe documented return conventions and do not prove the resulting system effect.
- The last full weighted parity audit remains 41.8% at 0.6.514; 0.6.515–0.6.529 remain unscored and the 50% target is unverified.

# Lens 0.6.528 — Fourier

- Resolve `long` according to the loaded binary's known ABI: LLP64 for PE, and ILP32/LP64 for ELF and Mach-O.
- Keep platform-dependent `long` unresolved for raw and unknown-format inputs.
- Resolve `size_t`, `ssize_t`, `intptr_t`, `uintptr_t`, and `ptrdiff_t` to the target pointer width.
- Resolve Windows `LONG`, `BOOL`, `DWORD`, `ULONG`, `WORD`, and `BOOLEAN` to their PE widths and signedness.
- Resolve Windows `LONG_PTR`, `INT_PTR`, `UINT_PTR`, `WPARAM`, `LPARAM`, and `LRESULT` with target pointer width.
- Carry ABI-normalized widths through typed call returns, casts, dereferences, assignments, arithmetic, conditional merges, and inferred returns.
- Preserve `long double` arithmetic and merge types instead of downgrading them to `double`.
- Recognize `char8_t`, `char16_t`, and `char32_t` as unsigned 8-, 16-, and 32-bit scalars.
- Detect bounded memory-write → memory-protection-call → thread-control sequences in runtime traces.
- Add the protection-call stage to allocation → write → protection → thread-control sequences.
- Retain existing two- and three-stage sequence kinds when no protection call is observed.
- Preserve the exact memory-write and thread-control API fields in JSON when a protection stage is present.
- Keep sequence searches bounded to 32 observed calls per stage and 256 trace steps; matches remain call-site heuristics.
- Reduce call-graph curve segments at lower zoom levels to cut painter work while preserving detail when zoomed in.
- Saturate overview segment-size totals and use `f64` proportions for very large mapped ranges.
- Saturate raw-binary and ASAR reported byte totals instead of overflowing their summaries.
- Stream ASAR entries to disk in bounded memory rather than allocating each complete entry.
- Validate all ASAR entry offsets and lengths against overflow and archive boundaries before writing extracted files.
- Skip archive paths containing absolute, parent, or other non-normal components.
- Reject extraction destinations, parent directories, or output files that are symbolic links.
- Keep the in-app What's New feed, GitHub release notes, and version archive in sync for this build.
- GitHub Actions passed unit tests, the analysis smoke corpus, golden analysis, version/tag validation, Apple Silicon packaging, and release upload.
- The 104,865,792-byte synthetic large-file fixture completed in 4.474 seconds at 212.74 MiB peak RSS on GitHub Actions.
- Apple Silicon artifact SHA-256: `1a35ed2b6c9d8192a4e83580ab2718c40121ae0a35f7c2783d2174699d20ab85`.
- No local app build or installation was performed.

# Lens 0.6.527 — Fourier

- Enable the native debugger's existing-process attach workflow on Linux for one selected PID/TID.
- Run Linux ptrace attach, continue, step, and detach operations in the isolated helper process.
- Explain Linux `EPERM`/`EACCES` attach failures with the relevant permissions and `ptrace_scope` policy hint.
- Show the attached Linux executable path from `/proc/<pid>/exe` when available.
- State clearly in the UI that Linux thread-group attach is not yet supported.
- Keep attached-target pause, resume, counted stepping, stop-signal forwarding, detach, and explicit termination distinct.
- Detect remote allocation → memory write → thread-control call sequences in dynamic traces.
- Cover `VirtualAllocEx`, native Windows allocation calls, and Mach remote allocation/map APIs in the allocation stage.
- Bound sequence searches to 32 observed calls per stage and 256 traced instructions across the full sequence.
- Retain the existing memory-write → thread-control correlation when no preceding allocation call is observed.
- Preserve the complete API order, first/last trace steps, and first/last call-site addresses in sequence records.
- Show each observed API in order in the debugger and navigate to the final call site.
- Export the three-stage kind and ordered API list while retaining the existing two-stage kind and API fields for consumers.
- Keep all sequence matches labeled as call-site heuristics; they do not prove that an API succeeded or that malware ran.
- Carry forward the last complete weighted parity audit, 41.8% at 0.6.514. Builds 0.6.515–0.6.527 remain unscored; 50% remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.526 — Fourier

- Attach the native macOS debugger to an already running process.
- Run ptrace attach and control operations in an isolated helper so target-specific attach faults do not take down Lens.
- Pause and resume attached targets asynchronously.
- Single-step attached targets in batches of 1, 10, 100, or 1,000 instructions without blocking the UI.
- Forward stop signals when resuming or stepping, while suppressing debugger-generated stop and trap signals.
- Detach from a live target and let it continue without Lens.
- Keep explicit target termination separate from detach.
- Show attached PID, stop events, step progress, exit status, and helper failures in the debugger.
- Apply C-like integer promotions to narrow scalar arithmetic and shifts.
- Resolve common signed and unsigned conversions for mixed-width arithmetic, division, remainder, bitwise expressions, and conditional values.
- Preserve compatible scalar types through repeated assignments and merge paths.
- Keep floating arithmetic typed while rejecting floating-point bitwise, remainder, shift-count, and pointer-offset inferences.
- Leave pointer/integer mixtures and platform-dependent scalar widths unresolved when conversion rules cannot be established.
- Carry forward the last complete weighted parity audit, 41.8% from 0.6.514. Builds 0.6.515–0.6.526 remain unscored; 50% remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.525 — Fourier

- Preserve recovered scalar types through addition and subtraction when operands have compatible known types.
- Preserve scalar types through multiplication, division, and remainder instead of dropping the type after the first operation.
- Carry types through bitwise AND, OR, and XOR expressions.
- Keep the left operand type through signed and unsigned shift expressions when the shift count is known integral.
- Resolve scalar typedef chains before deciding whether an expression can safely inherit a type.
- Recognize common fixed-width, C, Windows, and character scalar spellings during expression type propagation.
- Preserve pointer types through addition and subtraction by an integer offset.
- Recover pointer type for commuted integer-plus-pointer expressions.
- Propagate scalar types through unary plus, minus, and bitwise complement.
- Infer integer result types for comparisons, equality checks, and logical operators.
- Infer integer results for logical-not expressions and use those results for local and return type recovery.
- Preserve equivalent types across conditional branches when only const, volatile, or restrict qualifiers differ.
- Leave mixed-width scalar arithmetic untyped when the usual conversion cannot be resolved safely.
- Carry forward the last complete weighted parity audit, 41.8% from 0.6.514. Builds 0.6.515–0.6.525 remain unscored; 50% remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.524 — Fourier

- Add native debugger controls for stepping 1, 10, 100, or 1,000 instructions.
- Run counted steps asynchronously across UI frames so long step requests do not freeze the debugger window.
- Show completed and requested step counts while a batch is running.
- Record a completion event when a counted step request finishes.
- Cancel the remaining batch and record the stopping signal when execution is interrupted.
- Validate step counts and reject requests outside the supported 1–1,000 range.
- Add a child-input field and Send line action for interactive native programs.
- Deliver stdin writes on a background thread instead of blocking debugger rendering.
- Bound the pending input queue to 32 lines and report queue saturation.
- Reject input lines longer than 4 KiB before queuing them.
- Add Close stdin to send EOF to programs waiting for input completion.
- Surface asynchronous stdin write errors in the debugger UI.
- Carry forward the last complete weighted parity audit, 41.8% from 0.6.514. Builds 0.6.515–0.6.524 remain unscored; 50% remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.523 — Fourier

- Lift VEX scalar single- and double-precision add, subtract, multiply, and divide from both source operands.
- Preserve scalar VEX minimum and maximum behavior with `fmin`/`fmax` expressions and float/double local types.
- Preserve the merge source for three-operand VEX `MOVSS` and `MOVSD` as explicit intrinsics; keep two-operand memory/register moves readable.
- Lift VEX scalar float/integer conversions, including instructions with a merge source, without reusing the old destination value.
- Lift VEX scalar ordered and unordered comparisons into the existing condition-flag path.
- Lift VEX scalar square roots through `sqrt` and infer the matching scalar register types.
- Lift AVX packed single/double `AND`, `AND-NOT`, `OR`, and `XOR` using both source operands.
- Model AVX `AND-NOT` as `(~source1) & source2`.
- Infer XMM/YMM/ZMM declaration widths for AVX bitwise values instead of labeling YMM/ZMM values as 128-bit vectors.
- Correlate observed memory-write API calls followed within 256 trace instructions by remote-thread/APC-control API calls.
- Highlight matching ordered call sequences in the debugger and navigate directly to the final call site.
- Export sequence kind, APIs, addresses, and trace steps as explicitly heuristic evidence in dynamic-trace JSON.
- Carry forward the last complete weighted parity audit, 41.8% from 0.6.514. Builds 0.6.515–0.6.523 remain unscored; 50% remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.522 — Fourier

- Cache treemap prefix areas and bounds per greedy row so large function maps avoid repeatedly rescanning candidates.
- Preserve unsigned operand types in RISC-V conditional branches and MIPS unsigned branch comparisons.
- Render RISC-V `sltu` and `sltiu` as typed unsigned comparisons.
- Preserve unsigned types for RISC-V, ARM, and PowerPC division and remainder expressions.
- Model RV64 word add, subtract, and multiply with 32-bit wrapping and sign-extended results.
- Model RV64 word logical and arithmetic shifts with 32-bit operands and the correct shift-count width.
- Model RV64 word signed and unsigned division and remainder with 32-bit result semantics.
- Lift RV64 word rotate-left and rotate-right operations with 32-bit widths and sign extension.
- Lift RV64 word leading-zero, trailing-zero, and population counts on 32-bit inputs.
- Preserve both source operands for non-destructive VEX vector arithmetic and min/max; do not reuse the prior destination value.
- Keep AArch64 lane-wise signed and unsigned min/max operations explicit as named intrinsics.
- Carry forward the last complete weighted parity audit, 41.8% from 0.6.514. Builds 0.6.515–0.6.522 remain unscored; 50% remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.521 — Fourier

- Recover simple MSVC PE vftable class names from validated x86 absolute-VA and x64 image-relative RTTI records.
- Store unexplored listing bytes as compact ranges instead of allocating one analysis line for every display row.
- Materialize naturally aligned 32-byte byte rows only when the listing UI requests them.
- Report virtual listing display-row counts separately from compact physical listing records in CLI JSON.
- Search listing text and values over compact records and skip virtual rows that contain no searchable text.
- Structure jump-table switches when every case returns, even without a shared continuation block.
- Add typed Toolhelp and PSAPI process, thread, and module enumeration interfaces.
- Add typed Windows thread-open, suspend, resume, context, and ID query interfaces.
- Flag process/thread/module enumeration and native system-information queries as separate static and dynamic triage categories.
- Symbolize Toolhelp snapshot combinations, OpenProcess/OpenThread access rights, remote memory protections, and remote-thread flags.
- Decode native system, process, and virtual-memory information classes in runtime arguments.
- Describe enumeration BOOL results, snapshot/thread handle results, and SuspendThread/ResumeThread prior suspend counts while preserving raw values.
- Record the 100 MiB file-backed plus 128 MiB virtual-zero benchmark at 3.576 seconds and 212.82 MiB peak RSS on GitHub Actions.
- Carry forward the last complete weighted parity audit, 41.8% from 0.6.514. Builds 0.6.515–0.6.521 remain unscored; 50% remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.520 — Fourier

- Import global PDB data names and declared type spellings from both global and module symbol streams.
- Show recovered PDB global types in the Data list and address comments.
- Use validated PDB struct and union layouts to name direct global fields in the listing.
- Create data cross-references from validated pointer members of PDB-typed globals.
- Recover inline CodeView primitive types for PDB globals, even when the type is not in the TPI map.
- Use PDB scalar widths and pointer classification during automatic data analysis.
- Normalize `const`, `volatile`, and `restrict` qualifiers when classifying PDB scalar globals.
- Seed pseudocode type inference with PDB global types so assignments and dereferences can inherit known pointer and record types.
- Expose PDB global data types through the Rhai `type_at()` API.
- Include imported debug layouts in Rhai type exports and global type records in CLI analysis JSON.
- Distinguish Registry `Reg*` status returns from similarly named `Register*` results in dynamic event summaries.
- Interpret `RegisterClass*` results as class atoms and `RegisterServiceCtrlHandler*` results as handles.
- Summarize Unix file-descriptor return conventions for common open, socket, shared-memory, and process-descriptor APIs.
- Recognize the `MAP_FAILED` sentinel for stepped-over `mmap` calls.
- Summarize null and non-null allocation results for common allocation APIs.
- Distinguish reported fork/clone failure, child-process, and child-process-ID results.
- Summarize Unix read/write/network I/O byte counts separately from failure sentinels.
- Interpret common Unix zero-success status APIs, including memory protection, file, process, and sandbox calls.
- Preserve raw return values alongside every recognized outcome; outcomes describe reported API results, not proof of system effects.
- Carry forward the last complete weighted parity audit, 41.8% from 0.6.514. Builds 0.6.515–0.6.520 have not received a full category audit; the 50% target remains unverified and unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.
# Lens 0.6.519 — Fourier

- Link debugger stop and behavior events to their exact zero-based instruction-trace step and show the one-based step in the UI.
- Highlight runtime events inline beside trace instructions, with severity color and explicit severity text.
- Wrap event badges in narrow debugger panes; tooltips retain the full event message and mapped event addresses remain clickable.
- Give runtime events stable IDs and include those IDs on matching trace JSON records for direct correlation.
- Carry the same event IDs through trace JSON, copied event JSON, event TSV, and the debugger event panel.
- Add column names to copied runtime-event TSV to make the expanded handoff self-describing.
- Match generic `system` process calls exactly so unrelated API names such as `GetSystemTime` are not mislabeled.
- Scan each shifted pointer-table alignment once, avoiding repeated quadratic rescans of long pointer runs.
- Skip shifted table records that overlap an already discovered aligned pointer run.
- Keep the last complete weighted parity audit at 41.8% from 0.6.514; builds 0.6.515–0.6.519 remain unscored, and 50% is not verified or met.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.518 — Fourier

- Step over watched behavior API calls to capture their ABI return register after the debugger reaches the validated next instruction; unexpected stops cancel the pending capture.
- Show conservative result hints for recognized Windows BOOL, registry status, NT status, HRESULT, and handle-returning APIs while retaining raw values.
- Include API call state and return outcome in the debugger event list and JSON/TSV handoffs; unknown return conventions stay uninterpreted.
- Add typed prototypes for Windows registry close, enumeration, and value retrieval APIs.
- Add typed service control/status/configuration APIs plus native NT/Zw driver-loading calls.
- Expand Credential Manager prototypes to read, write, delete, and free credentials.
- Include credential-store writes and deletions in static behavior clues and runtime credential event categories.
- Correlate credential-store and network capability clues for defensive review.
- Add typed WinINet open, connect, request, send, read, option, close, and URL download interfaces.
- Classify WinINet request and download call sites as network behavior for filtering and runtime watchpoint review.
- Import validated global PDB data symbols from both global and module streams into the existing data-name analysis path.
- Preserve the 41.8% full weighted audit from 0.6.514 as a carried-forward result; 0.6.515–0.6.518 still need a fresh category audit, and the 50% target remains unmet.
- GitHub Actions builds and publishes the Apple Silicon artifact; no local app build or installation was performed.

# Lens 0.6.517 — Fourier

- Recover fixed arrays of PDB structs, unions, enums, pointers, and nested arrays using validated element sizes.
- Import DWARF C++ class layouts and known non-virtual base subobjects at their recorded offsets.
- Preserve multidimensional DWARF array order and signed lower bounds, and calculate checked array-member sizes.
- Add 18 typed Windows registry, service-control, and WinHTTP prototypes for argument and return recovery.
- Validate debugger process IDs and local/remote endpoints before starting LLDB.
- Preview bounded Windows UTF-16 runtime arguments from `wchar_t*`, `char16_t*`, and `uint16_t*` pointers.
- Release debugger terminal descriptors automatically when setup or process launch fails.
- Build caller, callee, and switch adjacency indexes during analysis so bounded call-graph expansion avoids instruction and xref rescans.
- Draw visible call-graph curves and arrowheads without allocating temporary point vectors per edge and frame.
- Infer a function's return type from consistent typed return expressions when no prototype exists; accept null exit paths for pointer returns.
- Expand the GitHub large-file fixture to 100 MiB of file-backed data plus 128 MiB of virtual zero-fill; it completed in 3.373 seconds at 212.80 MiB peak RSS.
- Group Windows service start/delete and driver-loading events as persistence, and include native registry enumeration/deletion in registry events.
- Carry forward the last complete weighted audit, 41.8% at 0.6.514; 0.6.515 through 0.6.517 still need a fresh category audit, so the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local app build or installation was performed.

# Lens 0.6.516 — Fourier

- Reuse call-graph node rectangles for hit testing, edge clipping, and drawing instead of recomputing geometry per edge each frame.
- Remove dead generated temporaries using successor-aware CFG liveness for functions up to 512 blocks.
- Preserve calls, memory reads, and other observable evaluations when their temporary result is unused.
- Keep the existing conservative function-wide cleanup for functions above the CFG-liveness bound.
- Size CodeView/PDB pointer arrays using the PE target's pointer width, including 32-bit targets.
- Recognize Windows wide-character and HRESULT element sizes when recovering PDB fixed arrays.
- Reject PDB struct and union layouts when a recovered member extends beyond the declared record size.
- Parse ARM32, Thumb, and ARM64 PE `.pdata` as 8-byte packed-unwind runtime-function records.
- Keep x64 PE `.pdata` on its 12-byte begin/end/unwind format and validate its function ranges.
- Enable PE function-boundary hints for ARM32 and Thumb targets in addition to x64 and ARM64.
- Label statically matched cryptography API call events as `cryptography` in debugger filters and trace exports.
- Label credential-store API call events separately from general cryptography events.
- Label service, scheduled-task, and login-item API calls as persistence events when static behavior signals match.
- Distinguish remote-memory and remote-thread API call events as process-injection primitives when static signals match.
- Keep these event labels heuristic API-family classifications; they do not prove the operation completed or establish malicious intent.
- Carry forward the last full weighted audit, 41.8% at 0.6.514; 0.6.515 and 0.6.516 have not had a fresh category audit, and the 50% target remains unverified.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.515 — Fourier

- Require natural-loop backedges to target a block that dominates the latch, avoiding false loops from ordinary backward gotos.
- Recover loop bodies from the CFG's natural-loop predecessor closure.
- Keep loop structuring only for contiguous body blocks with no external entry into the loop interior.
- Preserve explicit labels and gotos for irregular or irreducible control flow.
- Remove duplicate predecessor edges before dominator and loop analysis.
- Cap dominator analysis at 512 basic blocks to bound memory use on large functions.
- Structure header-tested loops when the repeat edge is either the taken or fall-through edge.
- Structure latch-tested loops when the repeat edge is either the taken or fall-through edge.
- Orient loop conditions to the actual repeat edge.
- Keep loops with non-adjacent exits in explicit control-flow form.
- Capture bounded stack words at watched API call sites for runtime argument reporting.
- Decode x86 cdecl/stdcall stack arguments from prototype-specific argument widths.
- Decode System V x64 stack arguments after the six register arguments.
- Decode Windows x64 stack arguments after the four register arguments and shadow space.
- Decode AArch64 stack arguments after the eight register arguments.
- Resolve x86 pointer, scalar, enum, and common Windows typedef widths before locating later arguments.
- Include stack-passed argument values and locations in structured runtime event exports.
- Extend opt-in narrow-string previews to stack-passed pointers.
- Extend opt-in Windows UTF-16 previews to stack-passed pointers while preserving the four-preview limit.
- Pass the analyzed architecture into the CLI debugger session setup.
- Preserve pointer types when one conditional branch is null and the other has a known pointer type.
- Use the same conservative null-branch merge for both call-argument formatting and local declaration inference.
- Show OS-aware symbolic names for recognized runtime API flags and mode arguments alongside raw values.
- Include symbolic runtime argument names in structured JSON event exports.
- Keep the weighted IDA Pro score at 41.8% pending a full category re-audit; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.514 — Fourier

- Resolve x86/x64 forwarding stubs that load a known function address into a register before a tail jump.
- Resolve register jumps fed by RIP-relative `lea` address materialization.
- Resolve register jumps fed by an import-slot load.
- Recognize known-target `push immediate; ret` forwarding stubs on x86.
- Add resolved forwarding destinations to function call lists.
- Add call xrefs for the newly resolved tail-transfer forms.
- Match cross-capability triage evidence to each participating imported API.
- Show correlated heuristic signals on matching runtime API call events.
- Make cross-capability API events available to the existing category filter and call-site watchpoints.
- Add a prototype for `openat` with path, directory descriptor, flags, and optional mode.
- Add a prototype for `openat2` with its versioned options-structure pointer and size.
- Add prototypes for `renameat` and `renameat2`, including the rename flags argument.
- Add a prototype for `unlinkat` with directory-relative path and removal flags.
- Add prototypes for `faccessat` and `fchownat` with their directory-relative arguments.
- Add a prototype for `execveat` with its descriptor, path, argument vector, environment, and flags.
- Add a prototype for Linux `close_range` descriptor bounds and flags.
- Add a prototype for `getrandom` with a buffer, length, and flags.
- Add prototypes for variadic `prctl` and `seccomp` policy operations.
- Add prototypes for `pidfd_open` and `pidfd_send_signal`.
- Add prototypes for `copy_file_range` and `splice` offset and transfer arguments.
- Add prototypes for Landlock ruleset creation, rule addition, and self-restriction.
- Add prototypes for OpenBSD `pledge` and `unveil` sandbox policy calls.
- Classify sandbox and syscall policy imports as a separate static capability.
- Add a low-severity, evidence-linked sandbox policy triage signal without treating it as malicious behavior.
- Add a dedicated sandbox category to debugger runtime-event filtering.
- Classify path-relative rename/removal and zero-copy transfer APIs as filesystem events.
- Classify pidfd operations and descriptor-range changes as process events.
- Symbolize common Linux `openat` access/create/directory/synchronous/temp-file flags in pseudocode.
- Symbolize `renameat2`, `unlinkat`, `faccessat`, `fchownat`, and `execveat` flags.
- Symbolize `close_range` and `getrandom` flags.
- Symbolize common `prctl` options and `seccomp` operations/filter flags.
- Keep weighted IDA Pro parity at 41.8% until a full category re-audit; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.513 — Fourier

- Bound direct callee collection before graph construction to keep high-fanout functions from creating oversized temporary lists.
- Bound jump-table target inspection independently from direct callees and the instruction scan.
- Deduplicate and cap graph target lists before adding nodes or edges.
- Warn when per-function target, instruction, caller, or node limits may hide graph relationships.
- Report edge truncation only when an additional distinct edge is omitted.
- Add prototypes for aligned allocation, array reallocation, and POSIX aligned-memory allocation.
- Add prototypes for `mmap64`, `mremap`, `madvise`, `mincore`, memory locking, and process break APIs.
- Add prototypes for POSIX shared memory and System V shared-memory APIs.
- Add prototypes for `memfd_create`, `memfd_secret`, descriptor-based execution, and file allocation/truncation calls.
- Classify the new memory and shared-memory calls in runtime behavior events.
- Identify shared/anonymous-memory APIs as a separate static capability.
- Correlate shared/anonymous-memory APIs with runtime code loading as an explainable heuristic; co-occurrence does not prove a call path or malicious behavior.
- Recognize `fexecve` as both process execution and runtime code loading.
- Rework the large-file fixture to use a 12 KiB ELF file with two 64 MiB virtual-only segments and verify the mapped file/zero-fill sizes.
- Verify file-backed and zero-fill segment sizes in the machine-readable analysis report.
- Tighten the large-file RSS budget to 256 MiB and run the gate automatically when relevant main-branch files change; GitHub measured 0.008 seconds at 13.82 MiB peak RSS on the 12,288-byte fixture (one synthetic run).
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.512 — Fourier

- Render simple jump-table switches as structured C-like `switch` statements.
- Resolve table targets to their containing function blocks before structuring cases.
- Preserve recovered nonsequential and signed case indices in case labels.
- Use recovered enum member names for switch case labels when the selector has an enum type.
- Group multiple table indices that share the same case body.
- Inline each case block's assignments and expressions under its case labels.
- Render shared case exits as `break` statements.
- Render return-valued and void-return cases directly inside the switch body.
- Mark inlined case blocks as emitted to prevent duplicate fallthrough output.
- Require a common continuation for switch bodies that use `break`.
- Require cases to occupy the block interval before their common continuation.
- Preserve label/goto switch output when a case block has external incoming control flow.
- Preserve label/goto output for nested, multi-block, conditional, indirect, or otherwise complex cases.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.511 — Fourier

- Repeat CFG copy and constant propagation until a full pass makes no change.
- Propagate values through chains that cross several branch and merge blocks.
- Continue after an earlier merge exposes a new value for a later merge.
- Continue after block ordering leaves newly reachable values behind the current sweep.
- Run propagation before register liveness and final pseudocode emission.
- Revisit single-predecessor copies when a later merge resolves their source.
- Revisit single-predecessor constants when a later merge resolves their value.
- Revisit convergent copies after an upstream merge simplifies their inputs.
- Revisit convergent constants after upstream propagation exposes a shared value.
- Keep copy propagation stopped at either source or destination reassignment.
- Keep constant propagation stopped at destination reassignment.
- Skip backward-address merge edges in the iterative convergence passes.
- Keep calls, memory reads, ternaries, and opaque expressions out of convergent copies.
- Bound side-effect-free expressions eligible for merge propagation to 256 nodes.
- Update block register definitions and branch/return/indirect terminators with propagated values.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.510 — Fourier

- Sort Mach-O embedded-data address ranges once after parsing `LC_DATA_IN_CODE`.
- Merge overlapping embedded-data records into one interval.
- Merge adjacent intervals so lookup ranges stay compact.
- Ignore empty and reversed ranges before indexing them.
- Clip each data record to the remaining file-backed bytes in its containing Mach-O segment.
- Check virtual-address addition before accepting a marked-data range.
- Use binary search for repeated embedded-data address membership checks.
- Route executable-address checks through the indexed range lookup.
- Use the indexed lookup during function-prologue discovery.
- Keep literal pools marked as data even when overlapping or adjacent records describe them.
- Prevent malformed data records from hiding code beyond their containing file segment.
- Keep non-Mach-O binaries on the existing empty-range fast path.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.509 — Fourier

- Share segment byte buffers across cloned binary-analysis snapshots.
- Avoid duplicating large file-backed segment buffers when the debugger takes a binary snapshot.
- Avoid duplicating large segment buffers for IDA-style database views.
- Avoid duplicating large segment buffers when the scripting runtime captures its binary context.
- Keep CLI/report snapshots on the same shared segment storage.
- Keep loaded segment bytes immutable to snapshots until a patch is applied.
- Detach only the edited segment when an in-memory patch changes bytes.
- Preserve the original bytes in older snapshots after a later snapshot is edited.
- Keep virtual zero-fill represented by logical segment size without adding backing bytes to clones.
- Reject oversized zero-fill writes before triggering copy-on-write allocation.
- Keep segment metadata and file-offset save behavior unchanged while sharing byte storage.
- The 134 MB performance fixture remains a file-backed measurement; this release claims no measured RSS reduction.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.508 — Fourier

- Import legacy DWARF 2, 3, and 4 bitfields that use `DW_AT_bit_offset`.
- Keep DWARF 5 `DW_AT_data_bit_offset` handling intact.
- Convert legacy bit positions for little-endian targets before storing type layouts.
- Preserve the target bit positions for big-endian layouts.
- Place legacy bitfields relative to their declared storage member offset.
- Account for bitfields that begin partway through a multi-byte storage unit.
- Reject legacy bit positions that extend beyond their declared storage unit.
- Reject bitfield extents that extend past the containing record.
- Reject ordinary member extents that extend past the containing record.
- Check member-end arithmetic for overflow before accepting a DWARF layout.
- Skip valid unnamed zero-width bitfield separators without discarding the containing record.
- Avoid wrapping unsigned DWARF enum values that do not fit the signed type database.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.507 — Fourier

- Infer a local's declared type when multiple assignments agree on the same type.
- Carry consistent type declarations across separate basic blocks and compiler-generated branch assignments.
- Recover repeated pointer assignments from known prototype return types and typed input variables.
- Recover repeated struct-pointer assignments using the same bounded alias resolution as single assignments.
- Recover repeated function-pointer assignments when all known signatures agree.
- Keep explicit parameter prototype types as authoritative seeds when the function reassigns a parameter.
- Treat a constant zero assignment as a possible null pointer only when a consistent pointer type is also present.
- Recognize folded integer constant expressions with value zero as null-pointer alternatives.
- Preserve the pointer type through a branch that assigns either that pointer or a null constant.
- Leave zero-only variables untyped because they provide no evidence for a pointer type.
- Keep nonzero unknown assignments and conflicting inferred types from forcing a declaration.
- Keep user-defined local type overrides above inferred types.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.506 — Fourier

- Add owned reads that combine file-backed bytes and virtual zero-fill into complete bounded results.
- Let pointer reads cross the file-backed-to-zero-fill boundary without losing upper bytes.
- Use complete virtual reads for debugger-independent script scalar and byte accessors.
- Read applied enum values from zero-filled memory when the complete scalar is mapped.
- Read applied struct fields from virtual zero-fill, including bounded previews of large fields.
- Cap large character-array previews at 1 MiB and mark un-terminated truncated previews.
- Apply in-memory byte patches to zero-filled virtual addresses by materializing only the edited prefix.
- Preserve ELF relocations that write into BSS through the shared bounded image writer.
- Keep zero-fill writes bounded to the former 64 MiB materialization range.
- Check patch-address addition for overflow before changing the image.
- Keep file-backed save rules intact so virtual-only bytes cannot be silently written to the original file.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.505 — Fourier

- Represent ELF `SHT_NOBITS` sections as virtual zero-fill instead of allocating a buffer per section.
- Stop expanding ELF load segments to their in-memory size when file-backed bytes are shorter.
- Stop allocating PE section tails to the full virtual size.
- Keep Mach-O zero-fill sections empty in the backing store.
- Stop padding ordinary Mach-O section data with large zero buffers.
- Read zero-filled addresses from a shared bounded zero chunk on demand.
- Support zero-filled reads beyond the former 64 MiB per-section allocation cap.
- Keep virtual segment bounds intact so address navigation still covers zero-fill regions.
- Show lazy zero-fill bytes as `00` in the Hex view.
- Preserve file-backed bytes as the only bytes scanned for strings and byte-pattern searches.
- Reduce loader memory use for large BSS and virtual section tails without changing their mapped ranges.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.504 — Fourier

- Normalize nested `+` and `-` terms in typed pointer addresses before resolving array and struct members.
- Accept the pointer base on either side of address additions.
- Combine multiple signed constant offsets with checked arithmetic.
- Recognize scaled indices expressed as multiplication with the stride on either side.
- Recognize power-of-two shift indices when their scale matches a recovered element size.
- Preserve negative indices as signed expressions.
- Recover indexed fields from arrays of typed structs when the element stride matches the struct size.
- Recover indexed scalar array fields within a typed struct.
- Recover indexed struct-array members nested inside another struct.
- Preserve nested member paths inside each indexed struct element.
- Fold a constant array-element bias into the rendered index expression.
- Render indexed paths from pointer variables, pointer casts, typed call returns, and compatible conditional pointer expressions.
- Resolve typedef and qualified struct pointers through the existing bounded type-alias lookup.
- Require exactly one unambiguous pointer-to-struct base in a normalized address.
- Require exactly one supported scaled-index expression before rewriting an address.
- Check the scale against the recovered struct or array element size.
- Keep byte offsets inside the containing struct and array layout before naming a member.
- Leave overlapping multi-member union layouts unresolved instead of choosing an arbitrary field.
- Reject unsupported array declarations, malformed counts, zero-sized elements, and overflowing address arithmetic conservatively.
- Keep generic pointer dereferences when the layout or arithmetic cannot be proven.
- Use a known pointer parameter type to cast a call argument whose local expression type is unavailable.
- Keep raw string literals readable when a prototype expects a pointer.
- Continue casting integer zero and incompatible known pointer arguments to the prototype's declared pointer type.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.503 — Fourier

- Classify statically flagged API call-site events as process, filesystem, registry, memory, network, or anti-debugging activity when the imported API name matches a known family.
- Normalize module-qualified and common `__imp_` import names before category assignment.
- Keep unmatched API families under the general behavior-callsite label.
- Show the inferred category on each runtime event while retaining the imported API and matched heuristic signals.
- Add a runtime-event category selector with an all-categories option.
- Filter the visible event list by process activity.
- Filter the visible event list by filesystem activity.
- Filter the visible event list by registry activity.
- Filter the visible event list by memory activity.
- Filter the visible event list by network activity.
- Filter the visible event list by anti-debugging activity.
- Keep the existing triage-only filter composable with category selection.
- Include category labels in copied event TSV and structured event JSON.
- Add per-category event totals to dynamic-trace JSON exports.
- Keep existing signal severity, caller, API, and pre-call state alongside the category label.
- Extend the explicit string-preview option to common Windows UTF-16 pointer types (`LPCWSTR`, `LPWSTR`, `PCWSTR`, and `PWSTR`).
- Decode UTF-16 surrogate pairs with replacement for invalid sequences and escape control characters for display.
- Read at most 192 bytes per UTF-16 argument (96 code units) and stop at a null code unit.
- Keep the shared maximum of four string reads per event across narrow and UTF-16 arguments.
- Keep narrow string reads capped at 96 bytes and stop at the first NUL byte.
- Preserve the raw argument pointer and parameter labels beside every preview.
- Keep string inspection disabled by default and require both behavior watching and the separate preview option.
- Carry narrow and UTF-16 previews through runtime-event TSV, runtime-event JSON, and dynamic-trace JSON.
- Leave unreadable or null pointers as raw values, and do not infer contents from unrecognized pointer types.
- Label API families as static name-based triage; categories do not prove that an operation completed.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.502 — Fourier

- Add a separate opt-in control for previewing string arguments at behavior API call-site stops.
- Read strings only when both behavior API watch and string preview are enabled.
- Use API prototypes to select narrow `char *`, `signed char *`, `unsigned char *`, and common Windows narrow-string aliases.
- Reuse x86-64 System V, Windows x64, and AArch64 argument-register mappings.
- Keep each stop event identified so delayed memory-read responses attach to the right event.
- Read a maximum of 96 bytes per string pointer using debugger memory reads.
- Limit previews to four string arguments per event.
- Stop decoding at the first NUL byte and escape non-printable characters for safe display.
- Decode UTF-8 lossily so arbitrary target bytes remain readable.
- Show previews alongside the raw pointer register value and recovered parameter name/type.
- Add `string_preview` to structured argument records in event JSON and dynamic-trace JSON.
- Include previews in copied TSV runtime-event handoffs.
- Preserve raw arguments when a pointer is null, unreadable, or does not yield a string.
- Keep unsupported wide-character pointers as raw values without interpreting them as narrow strings.
- Keep memory inspection off by default and require an explicit user opt-in in the debugger.
- Keep reads at behavior API call sites stopped before the API executes.
- Preserve the 512-event bound and attach string results to their original event.
- Document the memory-read limit and ABI coverage in the in-app release notes and roadmap.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.501 — Fourier

- Capture a register snapshot on each debugger stop and attach it to that event's program counter.
- Keep snapshots per event so later steps do not overwrite earlier behavior evidence.
- Decode System V x86-64 argument registers (`rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`).
- Decode Windows x64 argument registers (`rcx`, `rdx`, `r8`, `r9`) for PE images.
- Decode AArch64 argument registers (`x0` through `x7`).
- Match captured registers to the imported API's recovered prototype when available.
- Show parameter names and C types beside captured argument values.
- Use stable `argN` labels when a prototype is unavailable or has unnamed parameters.
- Keep raw register values visible as hexadecimal strings, including pointer values.
- Show argument values under behavior-callsite events in the debugger.
- Add argument values to copied TSV runtime-event handoffs.
- Add structured `arguments` records to copied runtime-event JSON.
- Include argument records in the dynamic-trace JSON export.
- Keep each event's original address, caller, API, severity, and heuristic evidence.
- Do not dereference captured pointers or claim that the API completed; the breakpoint remains before the call.
- Leave events without a supported ABI mapping unchanged and without guessed arguments.
- Bound register snapshots with the existing 512-event history limit.
- Document the supported x64 and AArch64 argument-register maps and their limits.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.500 — Fourier

- Remove unused generated temporary assignments after pseudocode expression propagation.
- Recount variable uses after every cleanup pass so newly dead upstream values are found.
- Repeat cleanup to a fixed point, removing multi-step dead temporary chains.
- Clean up dead integer and literal-only expression chains.
- Clean up dead copy and alias chains exposed by earlier removals.
- Clean up dead binary-operation chains while retaining values used by output code.
- Clean up dead unary-operation results.
- Clean up dead explicit and inferred cast temporaries.
- Clean up dead conditional-expression chains when all branches are safe to discard.
- Preserve unused call results as standalone call expressions so side effects remain visible.
- Preserve nested calls even when wrapped in casts or conditional expressions.
- Preserve memory reads whose result is unused because the access may fault or observe volatile data.
- Preserve integer division and remainder expressions because the machine operation may trap.
- Preserve opaque fallback expressions rather than assuming they are removable.
- Restrict cleanup to generated `vN` and `tN` temporaries; keep named variables intact.
- Count uses in assignments, expression statements, return values, conditions, indirect branches, and live register outputs.
- Keep statement addresses attached to retained expressions for pseudocode-to-listing navigation.
- Leave the existing local and cross-block propagation rules intact.
- Document the narrower cleanup boundary and remaining full SSA work in the roadmap.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.499 — Fourier

- Honor `#pragma pack(n)` alignment caps that appear before a record declaration.
- Restore the default packing alignment with `#pragma pack()` or `#pragma pack(0)`.
- Support unnamed `#pragma pack(push)` stack frames.
- Support `#pragma pack(push, n)` frames that temporarily change alignment.
- Support named frames with `#pragma pack(push, label)`.
- Support named frames that also set an alignment cap.
- Restore the prior cap with `#pragma pack(pop)`.
- Restore a specifically named frame with `#pragma pack(pop, label)` and discard nested frames above it.
- Support an explicit cap after pop to match the common `#pragma pack(pop, n)` form.
- Apply the active cap captured at the opening brace of the record being parsed.
- Keep multiple push/pop operations ordered, so nested scopes restore the correct prior cap.
- Accept only documented 1, 2, 4, 8, and 16-byte caps (plus zero for default alignment).
- Report malformed and unsupported packing values instead of silently falling back to natural alignment.
- Explain when a pop has no matching unnamed or named push.
- Reject pack changes inside record bodies, where field-by-field compiler layout rules are not implemented.
- Strip packing directives before parsing declarations so they do not appear as bogus members.
- Keep packed attributes and `#pragma pack(1)` on the same one-byte layout path.
- Document the supported packing rules in the Types workflow and roadmap.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.498 — Fourier

- Add an opt-in Watch behavior APIs at call sites mode to the LLDB debugger.
- Find direct calls that target imported APIs linked to existing static behavior signals.
- Find indirect calls that access imported APIs through recognized import slots.
- Limit automatic breakpoints to API call sites with matching behavior evidence.
- Rank candidates by static signal severity, then address, for a repeatable breakpoint set.
- Arm at most 64 behavior call-site breakpoints per debugging session.
- Set breakpoints on executable call instructions so execution stops immediately before the call.
- Keep automatically added breakpoints temporary; they do not change saved analyst breakpoints.
- Preserve user-defined breakpoints and conditions alongside behavior watchpoints.
- Apply automatic behavior breakpoints only when launching the loaded program locally.
- Use software breakpoints for behavior watch; when hardware-breakpoint mode is selected, explain that behavior watchpoints were not armed.
- Explain when remote or PID-attached sessions cannot use local-image watchpoint addresses.
- Show how many statically flagged call sites are available before launch.
- Log the number of watched API call sites when a local session starts.
- Label runtime stops at watched call sites as occurring before the API executes, and show the imported API name.
- Resolve the caller function and show the static behavior signals linked to the API.
- Promote event severity using the strongest matching behavior signal.
- Keep flagged API events visible when Triage only hides ordinary informational stops.
- Color behavior events by their effective high, medium, or informational severity.
- Navigate from a behavior event back to the executable call site.
- Include caller, API, severity, and heuristic signals in copied TSV and JSON event handoffs.
- Include the enriched behavior event fields, the explicit `stopped_before_api_call` state, and effective severity totals in trace JSON.
- Keep the 512-event history bound and the existing string event list in trace JSON.
- Behavior signals guide defensive review; they do not prove that a program is malicious.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.497 — Fourier

- Classify debugger stops into faults, memory-watch events, breakpoints, signals, process exits, and other stops.
- Mark fatal hardware and memory signals as high severity, watchpoints and other signals as medium, and normal debugger stops as informational.
- Attach the stopped program counter to its runtime event when LLDB reads the PC.
- Navigate to mapped stopped addresses directly from the runtime-event list.
- Resolve event addresses to recovered function names.
- Correlate resolved functions with matching static behavior-triage signals.
- Summarize retained high- and medium-severity event counts in the debugger.
- Apply the existing Triage only filter to hide informational runtime events.
- Copy runtime events as tab-separated severity, category, address, function, and message records.
- Copy runtime events as standalone structured JSON for case handoff.
- Add structured `runtime_events` records to JSON trace exports while retaining the existing string `events` field.
- Include event severity totals and heuristic annotations in JSON trace exports.
- Keep runtime-event history bounded to 512 entries.
- Dynamic signals remain explainable analyst triage, not an automated malware verdict.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.496 — Fourier

- Validate inferred pointer-index strides against the recovered pointee size before rendering `p[i]`.
- Reuse one pointee-size calculation for constant offsets and scaled variable indexes.
- Resolve user-defined scalar and enum typedef sizes when rendering pointer offsets.
- Recognize C character types including `char8_t`, `char16_t`, and `char32_t` in pointer indexing.
- Recognize `_Bool` and `bool` pointee widths.
- Recognize Windows byte, word, integer, HRESULT, and pointer-sized aliases in type recovery.
- Recognize common POSIX process and socket scalar aliases in pointer indexing.
- Recover pointer types through typed calls, function-pointer aliases, conditional expressions, and pointer arithmetic.
- Normalize repeated `const`, `volatile`, and `restrict` qualifiers across pointer, callback, and nested field types.
- Follow qualified nested record aliases and qualified array element types during member-path recovery.
- Keep ambiguous multi-member union accesses as explicit memory expressions instead of selecting an arbitrary field.
- Keep overlapping bitfield storage accesses explicit when the byte offset cannot identify one field.
- Preserve 64-bit `long`, `size_t`, and related scalar widths from the current type-layout model.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.495 — Fourier

- Prevent Thumb PC-relative switch-table bases from wrapping at the top of the address space.
- Apply safe arithmetic to literal-pool table bases recovered from register setup instructions.
- Protect PC-indexed Thumb branch tables against high-address wraparound.
- Protect Thumb TBB/TBH table starts against overflow.
- Decode init/fini-array pointers using the shared pointer-width reader.
- Respect the binary's byte order when discovering init-array function roots.
- Discover 16-bit init-array entries without misreading or panicking on short words.
- Saturate reconstructed basic-block ends when an instruction crosses the address-space limit.
- Saturate reconstructed function ends for high-address instruction ranges.
- Treat instruction coverage ranges safely when their final byte would overflow.
- Skip ASCII strings whose segment-relative address cannot be represented.
- Skip UTF-16 strings whose segment-relative address cannot be represented.
- Advance instruction rows without overflowing near the address-space boundary.
- Advance string, pointer, and data rows without wrapping their addresses.
- Find the next unexplored-byte boundary without overflowing the current address.
- The 0.6.494 Linux large-file gate completed on a 134,225,920-byte synthetic ELF in 4.324 s at 267.91 MiB peak RSS; the prior recorded run was 5.278 s at 267.73 MiB. These are single-run measurements, not a real-binary performance guarantee.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.494 — Fourier

- Decode 16-bit pointers with the selected byte order, completing pointer reads for X16 analysis.
- Share pointer-byte decoding between virtual-address reads and already-loaded segment data.
- Scan mapped data references directly from segment bytes instead of looking up the source segment for each candidate.
- Scan aligned pointer-table candidates directly from the segment buffer.
- Scan packed, unaligned pointer-table candidates directly from the segment buffer.
- Read Itanium RTTI header and function-pointer entries directly from segment bytes.
- Check segment-relative address additions while collecting data references and pointer tables.
- Check pointer-table start-address calculation before recording a discovered run.
- Reject ARM64 signed switch targets that overflow the address space.
- Check scaled ARM64 byte-table offsets before adding them to a target base.
- Check scaled ARM64 halfword-table offsets before adding them to a target base.
- Reject ARM32 switch bounds that overflow while converting the compared maximum into an entry count.
- Parse the minimum signed integer safely in ARM64 and RISC-V switch metadata.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.492 — Fourier

- Add a download plus runtime-loading clue with both supporting import lists.
- Flag credential-store imports alongside network capability for focused call-path review.
- Highlight input or screen-capture capability when network imports are also present.
- Pair settings access with persistence imports in static behavior triage.
- Pair process injection primitives with process-control imports for stronger review prioritization.
- Surface anti-debugging imports together with dynamic code-loading capability.
- Pair data-removal imports with persistence capability for analyst review.
- Flag binaries that combine download and persistence imports.
- Flag binaries that combine credential-store and persistence imports.
- Pair process-launch imports with download capability for review.
- Explain each combined clue with both import lists and a call-site confirmation note; these are static heuristics, not proof of runtime behavior.
- Halve unexplored raw-byte listing rows on large segments with aligned 32-byte rows.
- Weighted IDA Pro parity estimate remains 41.8%; the 50% target remains unmet.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.491 — Fourier

- Propagate temporary copies and constants through forward single-predecessor block chains in address order, while preserving backward-edge and reassignment barriers.
- Pair Linux `process_vm_writev` with `ptrace` for explainable process-injection triage.
- Recognize Windows APC queueing and thread-context APIs in the paired injection heuristic.
- Recognize Mach VM memory operations paired with remote-thread creation or state control.
- Flag native Windows process suspend/resume imports as process-control behavior.
- Add Nt/Zw process-query, open, close, duplicate-handle, suspend, and resume prototypes for decompiler type recovery.
- Add Nt/Zw virtual-memory query/read and Linux `process_vm_readv` signatures, plus memory-inspection triage.
- Stop guessed function-start scanning safely at address-space overflow.
- Saturate the hex-view current-item end address near the top of the address space.
- Cap sorted high-fan-in caller xrefs before function lookup to reduce call-graph startup work.
- Process-behavior clues remain import-based analyst heuristics, not runtime proof or a malware verdict.
- Keep the weighted IDA Pro parity estimate at 41.8%; the 50% target remains unmet.
- Update the README, roadmap, in-app What's New, and GitHub Pages release archive.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.490 — Fourier

- Index segment lookup by sorted address so analysis avoids rescanning every mapped range for each read.
- Sort loaded ELF, PE, Mach-O, and raw segments before address-based loader work.
- Use checked and saturating arithmetic for malformed segment ranges, reads, function starts, and navigation spans.
- Transfer raw-file bytes directly into the mapped segment, avoiding a second full-file copy.
- Release parsed source-file bytes before DWARF recovery to lower loader peak memory after section mapping.
- Keep native single-step requests nonblocking so the debugger UI remains responsive while stop events arrive.
- Forward Linux target signals through ptrace's signal-data argument.
- Flag possible process injection only when imports include both a memory operation and remote-thread control.
- Add built-in prototypes for common process-injection APIs so decompilation can recover their argument types.
- Recognize Windows `Zw*` injection API aliases alongside `Nt*` names in behavior triage and prototypes.
- Keep the weighted parity estimate at 41.8%; the 50% target remains unmet.
- Update the README, roadmap, in-app What's New, and GitHub Pages release archive.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.489 — Fourier

- Propagate recovered types through nested conditional expressions, pointer arithmetic, and dereferences.
- Use one shared type-inference result for pseudocode rendering and declarations.
- Require assignment branches to agree before inferring a local type; unknown or conflicting assignments no longer inherit a misleading type.
- Resolve pointer targets through struct-pointer typedef aliases during type recovery.
- Right-click a pseudocode variable to assign a persistent C type; double-click still edits its name.
- Validate entered types against supported C declarations, user types, and debug-info types; report invalid types in the editor.
- Emit analyst-selected local types in pseudocode declarations, even when automatic inference is unavailable or disagrees.
- Keep type annotations attached to the original variable after its display name changes.
- Apply typed-variable annotations consistently in the live view, pseudocode export, CLI output, and Rhai snapshots.
- Preserve typed-variable annotations in undo/redo and Lens JSON database export/import.
- Accept common `void *` and `const void *` annotations.
- Update the weighted IDA Pro breadth estimate to 41.8%; practical workflow estimate remains about 42–47%. The 50% target remains unmet.
- Update README, roadmap, in-app What's New, and the GitHub Pages release archive.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.488 — Fourier

- Launch a native child with quoted arguments passed directly to the program, without invoking a shell.
- Set selected child environment variables with `NAME=VALUE` entries.
- Remove inherited child environment variables with `-NAME` entries.
- Choose the child's working directory for predictable relative file access.
- Start a child stopped at its program entry on macOS and Linux.
- Single-step a paused traced child one instruction at a time.
- Forward target fault signals when resuming or stepping while suppressing tracer-generated stop signals.
- Show the last native stop signal, including common fault and trap names.
- Capture both stdout and stderr in a bounded 64 KiB output pane without blocking the UI.
- Copy captured child output to the clipboard or clear it while the child continues running.
- Record a bounded process lifecycle timeline with launch, stop, exit-code, and signal-termination events.
- Copy or clear the native process event timeline and review its most recent entries.
- Restart an exited child with the same arguments, environment, working directory, and start-paused setting.
- Display and copy the child process ID for use in external debugging tools.
- Preserve enum identity through unary plus, minus, and bitwise-complement expressions.
- Model Motorola 68000 `TAS` condition flags from the signed byte tested by the instruction.
- Add explainable static and runtime-correlatable triage for file deletion and truncation APIs.
- Add separate triage for registry/configuration deletion APIs.
- Highlight imported file-download APIs as a distinct behavior category.
- Highlight process signaling and termination APIs as a distinct behavior category.
- Update the IDA Pro parity estimate to 41.0% weighted capability coverage and about 42–47% practical workflow coverage; the 50% target remains unmet.
- Update README, roadmap, in-app What's New notes, and GitHub Pages release history.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.487 — Fourier

- Seeded local pointer declarations from known function prototypes.
- Included recursive calls in the debugger's observed runtime-call trace.
- Propagated known pointer parameter types into decompiler call arguments.
- Recovered callback signatures for local function-pointer calls.
- Resolved function-pointer typedef aliases when recovering call parameters.
- Rendered null callback arguments using C-compatible function-pointer casts.
- Propagated callback return types into local declarations and pointer dereferences.
- Separated persistence signals from general registry and preference access.
- Added explainable triage for service, task, and login-item persistence APIs.
- Added credential-store access as a distinct analyst-triage clue.
- Improved runtime call highlighting so import matching remains reliable with explanatory evidence text.
- IDA Pro parity estimate remains 39.5% weighted capability coverage; the 50% target remains unmet.
- Updated README, roadmap, in-app What's New notes, and GitHub Pages release history.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.486 — Fourier

- Expanded DWARF fixed member-offset recovery to accept `DW_OP_constu` plus `DW_OP_plus` expressions.
- Added support for nonnegative signed DWARF constants used in fixed member offsets.
- Kept DWARF layout recovery conservative by rejecting negative, dynamic, and trailing-operation expressions.
- Preserved pointer pointee types through dereferences after constant pointer arithmetic.
- Preserved pointee types through variable integer offsets such as indexed pointer walks.
- Propagated pointer types through conditional pointer expressions.
- Seeded local decompiler type recovery from the function's own known prototype parameters.
- Added observed direct-call transitions to debugger trace review.
- Added observed indirect-call transitions when the runtime target resolves to a known function.
- Added ordered call-transition rows with trace step, caller, call-site address, callee, and target address.
- Matched observed callees against explainable static behavior signals.
- Highlighted signal-matched runtime calls in the debugger.
- Added a copyable observed-call handoff including any matched behavior signals.
- Made observed callees clickable to navigate to their code.
- Added observed call counts and call records to `lens.dynamic-trace.v1` exports.
- Updated the IDA Pro parity estimate to 39.5% weighted capability coverage; the 50% target remains unmet.
- Updated README, roadmap, in-app What's New notes, and GitHub Pages release archive.
- GitHub Actions builds the release artifact; no local build or installation was performed.

# Lens 0.6.485 — Fourier

- Added bounded offline instruction-trace replay with navigation through recorded PCs.
- Added a consent-gated native local-child debugger session lifecycle.
- Added debugger controls for launching, stopping, and observing local child sessions.
- Reused the debugger's trace presentation for replayed instruction records.
- Added replay bounds and metadata handling so large trace files stay limited.
- Recovered additional DWARF member offsets using `DW_OP_plus_uconst` expressions.
- Corrected M68k `EXT.W` and `EXT.L` sign-extension semantics in pseudocode.
- Tightened decompiler copy propagation across adjacent assignments.
- Indexed visible call-graph neighbors during layout for smoother dense graph rendering.
- Preserved call-graph edges that cross the visible layout frontier.
- Added a reproducible GitHub large-file performance gate using a synthetic 128 MiB ELF.
- Validated the 134,225,920-byte fixture at 5.427 seconds and 393.36 MiB peak RSS on GitHub Actions.
- Updated README, roadmap, in-app What's New notes, and the GitHub Pages release archive.
- No local device build or installation was performed; GitHub Actions builds the release artifact.

# Lens 0.6.484 — Fourier

- Added bounded structured LLDB stop/exit event capture alongside instruction traces.
- Added debugger display, copy, clear, and retained-capacity visibility for runtime events.
- Added event count and capacity metadata to `lens.dynamic-trace.v1` exports.
- Corrected hit-weighted signal counting so repeated trace entries are not double-counted.
- Added regression coverage for the weighted signal-counting contract.
- Updated README, roadmap, and in-app What's New documentation.
- Regression suite: 155 tests passing; no device build or installation performed.

# Lens 0.6.483 — Fourier

- Added ranked signal-frequency summaries in the debugger triage panel with deterministic tie-breaking.
- Added copyable signal-frequency and flagged-function handoff controls.
- Added distinct flagged-function breadth to dynamic summaries and JSON exports.
- Added deduplicated flagged function names to structured dynamic-trace JSON.
- Added per-signal observation counts and hit-weighted signal counts to `lens.dynamic-trace.v1` exports.
- Updated README, roadmap, and in-app What's New documentation.
- Regression suite: 154 tests passing; no device build or installation performed.

# Lens 0.6.482 — Fourier

- Added dynamic trace path metrics for entry volume, unique addresses, flagged addresses, heuristic matches, observed signal names, hot addresses, and maximum hit counts.
- Added structured per-record heuristic signal names for explainable defensive review exports.
- Added clipboard handoff for observed dynamic signals and runtime hotspots.
- Synchronized the in-app What's New feed with the current defensive triage and dynamic-analysis work.
- Dense call-graph rendering now skips off-screen relationships and uses lighter curve sampling for smoother pan and zoom.
- Updated README, roadmap, and GitHub Pages release navigation.
- Regression suite: 154 tests passing; no device build or installation performed.

# Lens 0.6.481 — Fourier

- Added ASLR-disabled posture triage.
- Added DEP/NX-disabled executable-memory hardening triage.
- Added stack-protection-disabled posture triage.
- Added control-flow-guard-disabled posture triage.
- Added unavailable code-signature validation provenance triage.
- Added RELRO-disabled relocation-hardening triage.
- Added unavailable runtime-fortification triage.
- Added conservative explanatory evidence for every protection signal.
- Added regression coverage for the complete protection signal family.
- Updated current release documentation and parity tracking.
- Regression suite: 154 tests passing; no device build or installation performed.

# Lens 0.6.480 — Fourier

- Added runtime code-loading triage for unpacking and late-bound execution review.
- Added filesystem activity as a separate clue from persistence behavior.
- Added system-information discovery as a reconnaissance clue.
- Added threading/timing behavior triage.
- Added cryptographic activity triage.
- Added desktop/UI interaction triage.
- Added broad capability-profile prioritization for six or more categories.
- Added Overview severity counts for high, medium, and note-level signals.
- Added high-severity-only clipboard handoff.
- Added combined medium-and-high escalation handoff.
- Regression suite: 153 tests passing; no device build or installation performed.

# Lens 0.6.479 — Fourier

- Exported text traces now include per-address hit counts.
- Added structured `lens.dynamic-trace.v1` JSON export with step, address, hits, function, and heuristic fields.
- Added debugger hotspot summaries for frequently executed addresses.
- Hotspot controls now resolve function names and navigate directly to the listing.
- Added clipboard export for tab-separated hotspot records.
- Added a debugger “Triage only” filter for heuristic-matched runtime entries.
- Dynamic summaries now distinguish repeated heuristic hits from distinct flagged addresses.
- Added an explainable multi-capability heuristic when several behavior categories co-occur.
- Hotspot and triage behavior is documented across README and roadmap workflows.
- Regression suite remains at 152 passing tests; no device build or installation is performed.

# Lens 0.6.478 — Fourier

- Added explainable static malware-triage signals for process, persistence, capture, anti-analysis, memory-tampering, network, packing, entropy, and protection clues.
- Added a dedicated Overview triage panel with severity labels and evidence text; signals are heuristic analyst clues, not malware verdicts.
- Added dynamic trace correlation that resolves recent LLDB PCs to analyzed function names.
- Dynamic trace views now mark heuristic matches and summarize entries, unique functions, and matches.
- Exported instruction traces now include function names and heuristic-signal markers.
- Exposed `threat_signals()` to Rhai scripts and plugins for defensive automation.
- Added triage signals to CLI `--report` output and machine-readable `--json` analysis reports.
- Preserved triage evidence in desktop database JSON exports.
- Added smoke and golden-analysis assertions protecting the `threat_signals` export contract.
- Updated README, roadmap, and GitHub Pages release history for the complete cross-surface feature.
- Regression suite: 152 tests passing; deterministic golden analysis passing.

# Lens 0.6.477 — Fourier

- Safe identical ternary branches now collapse to one expression.
- Repeated boolean conditions now normalize to explicit comparisons.
- Complementary boolean identities now fold (`x || !x`, `x && !x`).
- Boolean-result ternaries now normalize to comparisons.
- Double logical negation now normalizes for scalar expressions.
- Call-graph frontier and cache allocations are bounded and pre-sized.
- Graph address snapshots now use bounded preallocation.
- Added regression coverage; the suite now passes 151 tests.

# Lens 0.6.476 — Fourier

- Recursive decompiler expression folding now simplifies constant subexpressions inside larger pseudocode expressions.
- Added C++ array ABI runtime prototypes and failure helpers.
- Added Win32 synchronization, event, thread-pool, file-mapping, and asynchronous-I/O prototypes.
- Added POSIX socket, epoll, poll, synchronization, process, clock, filesystem, and signal prototypes.
- Added dynamic-loader, randomness, entropy, numeric-conversion, and wide-character prototypes.
- Added stdio formatted-allocation and line-reading prototypes.
- Expanded prototype lookup regression coverage across the native library.
- Regression suite: 151 tests passing.

# Lens 0.6.475 — Fourier

- Expanded POSIX, C++, Win32, socket, event-loop, thread, process, filesystem, signal, randomness, and stdio prototypes.
- Added C++ array ABI allocation, deallocation, construction, destruction, and failure-runtime signatures.
- Added Win32 file mapping, asynchronous I/O, wait, and process-status signatures.
- Added dynamic-loader and signal-management signatures.
- Added numeric, wide-character, entropy, and randomness signatures.
- Added filesystem ownership, permissions, temporary-file, and `statx` signatures.
- Added process spawning, waiting, resource-usage, process-group, and clock signatures.
- Added stdio line-reading and formatted-allocation signatures.
- Added focused lookup regression coverage; the suite now passes 150 tests.

# Lens 0.6.474 — Fourier

- Temporary constants now propagate through arithmetic, unary expressions, casts, and constant ternaries.
- Constant propagation crosses safe single-predecessor control-flow edges.
- Identical constants propagate through converging merge blocks.
- Propagated constant conditions are re-folded into direct jumps.
- Branch terms containing compile-time expressions now fold directly.
- Invalid call-graph centers fail closed before graph construction.
- Duplicate call-graph edges no longer consume the edge cap.
- Dense graph edge deduplication now uses a set for lower-cost rendering.
- The UI reports when the graph edge limit hides relationships.
- Added regression coverage; the suite now passes 150 tests.

# Lens 0.6.473 — Fourier

- `char8_t` now sizes as a one-byte portable character type.
- `char16_t` now sizes as a two-byte portable character type.
- `char32_t` now sizes as a four-byte portable character type.
- `nullptr_t` now sizes as a target-sized pointer type.
- `off_t` now sizes as an eight-byte POSIX file-offset type.
- `time_t` now sizes as an eight-byte POSIX time type.
- `pid_t` now sizes as a four-byte POSIX process identifier.
- `socklen_t` now sizes as a four-byte POSIX socket-length type.
- `HRESULT` now sizes as a four-byte Windows ABI status type.
- `ULONG` now sizes as a four-byte Windows ABI scalar type.
- `ULONG_PTR` now sizes as a target-sized Windows pointer integer.
- `DWORD_PTR` now sizes as a target-sized Windows pointer integer.
- `WPARAM`, `LPARAM`, and `LRESULT` now size correctly on 64-bit targets.
- Added regression coverage for portable, POSIX, and Windows layouts.
- The existing regression suite now passes 145 tests.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.472 — Fourier

- Direct pointer typedef returns now resolve to their pointee targets.
- Local pointer typedef variables now participate in indexed access recovery.
- Casted pointer typedefs now participate in indexed access recovery.
- Call-return pointer aliases now participate in indexed access recovery.
- Conditional pointer aliases now participate in indexed access recovery.
- Arithmetic-adjusted pointer aliases now participate in indexed access recovery.
- Nested arithmetic pointer aliases now retain their target types.
- Leading `const`, `volatile`, and `restrict` qualifiers are normalized.
- Trailing pointer qualifiers such as `Pair * const` are normalized.
- Qualified nested struct aliases now resolve through field formatting.
- Scaled and variable-indexed fields now use alias-aware pointer detection.
- Added regression coverage for pointer aliases and qualified forms.
- The existing regression suite passes 141 tests.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.471 — Fourier

- Ordinary pointer parameters retain their declared prototype types.
- Computed pointer arguments retain their declared prototype types.
- Positive pointer arithmetic arguments retain their declared types.
- Negative pointer arithmetic arguments retain their declared types.
- Nested arithmetic pointer arguments retain their declared types.
- Callback/function-pointer parameters now retain their prototype types.
- `fn(...)` normalized callback parameters now retain their prototype types.
- C function-pointer declaration parameters now retain their prototype types.
- Array parameters now preserve their pointer-decay intent at call sites.
- Existing explicit argument casts are not double-wrapped.
- Prototype-aware argument typing composes with enum constant substitution.
- Prototype-aware argument typing composes with OS constant substitution.
- The existing regression suite passes 140 tests after the call-site typing extension.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.470 — Fourier

- Direct prototype return types now survive explicit pointer casts around calls.
- Casted allocator and factory results now retain their pointee types.
- Calls nested inside conditional expressions now infer a common return type.
- Conditional pointer results now participate in typed struct-field resolution.
- Conditional pointer results now participate in typed array-field resolution.
- Pointer return types now survive safe `+` arithmetic adjustments.
- Pointer return types now survive safe `-` arithmetic adjustments.
- Nested pointer arithmetic continues to carry the original pointee type.
- Struct-field formatting now parenthesizes conditional pointer bases correctly.
- Function-call return inference now recurses through call expressions.
- Typed pointer flow now composes with existing prototype and function-pointer recovery.
- Added regression coverage for casts, conditionals, arithmetic, and nested arithmetic.
- The existing regression suite now passes 140 tests.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.469 — Fourier

- PowerPC `rlwinm` now remains visible as a rotate-and-mask operation.
- PowerPC `rlwimi` now remains visible as a rotate-and-mask insert operation.
- PowerPC `rlwnm` now remains visible as a variable rotate-and-mask operation.
- PowerPC `rldicl` now remains visible as a 64-bit rotate-and-mask operation.
- PowerPC `rldicr` now remains visible as a 64-bit rotate-and-mask operation.
- PowerPC `rldimi` now remains visible as a 64-bit rotate-and-mask insert operation.
- MIPS `dext` now remains visible as a doubleword extraction operation.
- MIPS `dextm` now remains visible as a doubleword extraction operation.
- MIPS `dextu` now remains visible as a doubleword extraction operation.
- MIPS `drotr` now remains visible as a doubleword rotate operation.
- MIPS `drotr32` now remains visible as a 32-bit doubleword rotate operation.
- Compiler-generated bitfield and address idioms no longer fall through to generic output.
- The existing 135-test regression suite remains green after this extension.

# Lens 0.6.468 — Fourier

- PowerPC `cnttzw` and `cnttzd` now lift to named trailing-zero operations.
- PowerPC `bpermd` now remains visible as a bit-permutation operation.
- PowerPC `extlwi` now remains visible in pseudocode.
- PowerPC `extrwi` now remains visible in pseudocode.
- PowerPC `inslwi` now remains visible in pseudocode.
- PowerPC `insrwi` now remains visible in pseudocode.
- M68k `swap` now remains visible as an explicit word-swap operation.
- M68k `ext` now remains visible as an explicit sign-extension operation.
- M68k `extb` now remains visible as an explicit byte-extension operation.
- M68k `tas` now preserves its test-and-set flag and value behavior.
- Packed integer and bitfield idioms no longer fall through to generic output.
- The existing 135-test regression suite remains green after this extension.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.467 — Fourier

- RISC-V `czero.eqz` now lifts to explicit zero-selection semantics.
- RISC-V `czero.nez` now lifts to explicit nonzero-selection semantics.
- RISC-V `cmix` now remains visible as conditional bit mixing.
- RISC-V `cmov` now remains visible as conditional bit movement.
- RISC-V `fsl` now remains visible as funnel left shifting.
- RISC-V `fsr` now remains visible as funnel right shifting.
- RISC-V `bcompress` now remains visible as bit compression.
- RISC-V `bdecompress` now remains visible as bit decompression.
- MIPS `movt` now lifts to floating-condition selection.
- MIPS `movf` now lifts to inverted floating-condition selection.
- Branchless optimized code no longer falls through to generic unsupported output.
- Operand order remains visible across the conditional-move families.
- The existing 135-test regression suite remains green after the conditional-move extension.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.466 — Fourier

- RISC-V `bset`, `bclr`, `binv`, and `bext` now lift to explicit bit semantics.
- RISC-V `sh1add`, `sh2add`, and `sh3add` now lift to shifted-add arithmetic.
- RISC-V `adduw` now preserves its 32-bit unsigned addend semantics.
- MIPS `ins`, `dins`, `dinsu`, and `dinsm` remain visible as bit insertion operations.
- Packed-flag and pointer-arithmetic idioms no longer fall through to generic output.
- Operand order is preserved across the new bit-manipulation families.
- The existing 135-test regression suite remains green after the bit-manipulation extension.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.465 — Fourier

- RISC-V `fcvt*` conversion forms now lift to named conversion operations.
- RISC-V integer-to-floating conversions remain visible in pseudocode.
- RISC-V floating-to-integer conversions remain visible in pseudocode.
- RISC-V floating-width conversions preserve their decoded source value.
- RISC-V conversion families no longer fall through to generic unsupported output.
- MIPS `cvt*` conversion forms now lift to named conversion operations.
- MIPS floating-width conversions remain visible in pseudocode.
- MIPS floating-to-integer conversions remain visible in pseudocode.
- MIPS integer-to-floating conversions remain visible in pseudocode.
- MIPS `min` and `max` now lift to explicit conditional selection.
- MIPS min/max operands preserve decoded source order.
- MIPS min/max value flow composes with existing branch and expression structuring.
- The new conversion paths reuse scalar FP suffix normalization.
- The 135-test regression suite remains green after the conversion extension.
- Smoke and golden-analysis checks remain part of the release gate.

# Lens 0.6.464 — Fourier

- RISC-V `fmin.s` and `fmin.d` now lift to explicit minimum selection.
- RISC-V `fmax.s` and `fmax.d` now lift to explicit maximum selection.
- RISC-V `fsgnj.s` and `fsgnj.d` remain visible as named sign-injection calls.
- RISC-V `fsgnjn.s` and `fsgnjn.d` remain visible as named negated-sign calls.
- RISC-V `fsgnjx.s` and `fsgnjx.d` remain visible as named sign-XOR calls.
- Floating-point min/max operands preserve decoded source order.
- Sign-injection operands preserve decoded source order.
- These operations compose with existing RISC-V FP arithmetic and comparisons.
- Numeric and bit-level FP idioms no longer fall through to generic unsupported output.
- Scalar `.s` and `.d` suffix normalization is reused by the new operations.
- The existing 135-test regression suite remains green after the RISC-V FP extension.
- The 0.6.463 comparison improvements remain included.

# Lens 0.6.463 — Fourier

- RISC-V `feq.s` and `feq.d` now produce explicit equality results.
- RISC-V `flt.s` and `flt.d` now produce explicit less-than results.
- RISC-V `fle.s` and `fle.d` now produce explicit less-than-or-equal results.
- RISC-V FP comparison operands preserve decoded source order.
- MIPS `c.eq.s` and `c.eq.d` now populate FP comparison state.
- MIPS `c.lt.s` and `c.lt.d` now populate FP comparison state.
- MIPS `c.le.s` and `c.le.d` now populate FP comparison state.
- MIPS unordered comparison aliases now remain visible in condition tracking.
- FP comparison state now composes with existing branch structuring paths.
- RISC-V comparison results now remain readable instead of generic intrinsic calls.
- MIPS comparison instructions no longer fall through to opaque unsupported output.
- The existing 135-test regression suite remains green after the FP comparison extension.

# Lens 0.6.462 — Fourier

- RISC-V `fadd.s` and `fadd.d` now lift to readable floating-point addition.
- RISC-V `fsub.s` and `fsub.d` now lift to readable floating-point subtraction.
- RISC-V `fmul.s` and `fmul.d` now lift to readable floating-point multiplication.
- RISC-V `fdiv.s` and `fdiv.d` now lift to readable floating-point division.
- RISC-V `fneg` and `fabs` now lift to readable unary expressions.
- RISC-V `fmv` now preserves floating-point value moves.
- MIPS `add.s` and `add.d` now lift to readable floating-point addition.
- MIPS `sub.s`, `mul.s`, and `div.s` now lift to readable arithmetic.
- MIPS floating-point negation, absolute-value, and move forms now preserve value flow.
- Scalar FP suffixes `.s` and `.d` now normalize before generic dispatch.
- MIPS and RISC-V FP operations no longer fall through to opaque unsupported output.
- The existing 135-test regression suite remains green after the scalar FP extension.

# Lens 0.6.461 — Fourier

- PowerPC `frsp` now remains visible as a single-precision conversion.
- PowerPC `fctiwz` now remains visible as a signed integer conversion.
- PowerPC `fctiwuz` now remains visible as an unsigned integer conversion.
- PowerPC `fcfid` now remains visible as an integer-to-floating conversion.
- PowerPC `fctidz` now remains visible as a 64-bit integer conversion.
- PowerPC `fctiduz` now remains visible as an unsigned 64-bit conversion.
- PowerPC `fmr` now lifts as a readable floating-point move.
- PowerPC `fabs` now lifts to an explicit absolute-value helper.
- PowerPC `fnabs` now preserves negated absolute-value intent.
- Conversion and move operands preserve decoded source order.
- These operations now compose with existing PowerPC FP arithmetic and comparisons.
- The existing 135-test regression suite remains green after the PowerPC FP extension.

# Lens 0.6.460 — Fourier

- ARM/Thumb VFP `vmla` now lifts to explicit fused multiply-add structure.
- ARM/Thumb VFP `vmls` now lifts to explicit fused multiply-subtract structure.
- ARM/Thumb VFP `vnmla` now preserves negated fused multiply-add intent.
- ARM/Thumb VFP `vnmls` now preserves negated fused multiply-subtract intent.
- PowerPC `fmadd` now lifts to explicit multiply-plus-add structure.
- PowerPC `fmsub` now lifts to explicit multiply-minus-addend structure.
- PowerPC `fnmadd` now preserves negated fused multiply-add intent.
- PowerPC `fnmsub` now preserves negated fused multiply-subtract intent.
- Fused operations preserve decoded accumulator, multiplicand, and addend order.
- Fused operations compose with existing FP comparisons and control-flow structuring.
- Fused operations no longer fall through to generic unsupported output on these families.
- The existing 135-test regression suite remains green after the fused FP extension.

# Lens 0.6.459 — Fourier

- ARM/Thumb `vldr` now lifts as a typed floating-point memory load.
- ARM/Thumb `vstr` now lifts as a typed floating-point memory store.
- Single-register VFP memory widths now follow the decoded register width.
- Double-register VFP memory widths now preserve eight-byte loads and stores.
- ARM/Thumb `vcvt*` conversions now remain visible as named conversion calls.
- Conversion operands preserve the decoded source order.
- VFP memory operations reuse the existing ARM addressing and writeback model.
- VFP memory operations no longer fall through to generic unsupported output.
- VFP conversions no longer fall through to opaque intrinsic assignments.
- The new paths compose with the existing VFP arithmetic and comparison lifting.
- The existing 135-test regression suite remains green after the VFP memory extension.
- The 0.6.458 FP comparison and unary improvements remain included.

# Lens 0.6.458 — Fourier

- ARM/Thumb VFP `vabs` now lifts to an explicit absolute-value helper.
- ARM/Thumb VFP `vsqrt` now lifts to an explicit square-root helper.
- ARM/Thumb `vcmp` now records floating-point comparison flags.
- ARM/Thumb `vcmpe` now records floating-point comparison flags.
- PowerPC `fcmpu` now records unordered floating-point comparison flags.
- PowerPC `fcmpo` now records ordered floating-point comparison flags.
- Floating-point comparison results now feed the existing conditional-branch structurer.
- Unary floating-point operations now remain readable instead of opaque intrinsic assignments.
- Operand order is preserved for ARM/Thumb and PowerPC comparison forms.
- Existing `.f32` and `.f64` suffix normalization is reused by the new operations.
- The existing 135-test regression suite remains green after the FP comparison extension.
- The 0.6.457 arithmetic lifting remains included.

# Lens 0.6.457 — Fourier

- ARM/Thumb VFP `vadd` now lifts to readable floating-point addition.
- ARM/Thumb VFP `vsub` now lifts to readable floating-point subtraction.
- ARM/Thumb VFP `vmul` now lifts to readable floating-point multiplication.
- ARM/Thumb VFP `vdiv` now lifts to readable floating-point division.
- ARM/Thumb VFP `vneg` now lifts to readable negation.
- PowerPC scalar `fadd` now lifts to readable floating-point addition.
- PowerPC scalar `fsub` now lifts to readable floating-point subtraction.
- PowerPC scalar `fmul` and `fdiv` now lift to readable arithmetic.
- PowerPC `fneg` now lifts to readable negation.
- ARM/Thumb and PowerPC precision suffixes such as `.f32` and `.f64` now normalize before dispatch.
- Floating-point operations no longer fall through to generic unsupported output on these families.
- The existing 135-test regression suite remains green after the FP lifting extension.

# Lens 0.6.456 — Fourier

- AArch64 `cas*` families now remain visible as named compare-and-swap calls.
- AArch64 byte and halfword compare-and-swap variants are preserved.
- AArch64 acquire/release compare-and-swap variants are preserved.
- AArch64 `swp*` families now remain visible as named atomic swap calls.
- AArch64 byte and halfword swap variants are preserved.
- AArch64 acquire/release swap variants are preserved.
- AArch64 `ldadd*` families now remain visible as named atomic add calls.
- AArch64 `ldset*` families now remain visible as named atomic set calls.
- AArch64 `ldclr*` families now remain visible as named atomic clear calls.
- AArch64 `ldeor*` families now remain visible as named atomic exclusive-or calls.
- Atomic helper arguments preserve decoded operand order for readable pseudocode.
- The existing 135-test regression suite remains green after the AArch64 atomic family extension.

# Lens 0.6.455 — Fourier

- AArch64 `ldxr` now lifts as a readable word/doubleword exclusive load.
- AArch64 `ldaxr` now preserves acquire-load intent.
- AArch64 `ldxrb` now preserves byte-width exclusive loads.
- AArch64 `ldaxrb` now preserves acquire byte-load intent.
- AArch64 `ldxrh` now preserves halfword-width exclusive loads.
- AArch64 `ldaxrh` now preserves acquire halfword-load intent.
- AArch64 `stxr` now lifts the stored value and zero success status.
- AArch64 `stlxr` now preserves release-store intent.
- AArch64 `stxrb` and `stlxrb` now preserve byte-width stores.
- AArch64 `stxrh` and `stlxrh` now preserve halfword-width stores.
- AArch64 word and doubleword store-conditional widths are inferred from decoded registers.
- The existing 135-test regression suite remains green after the AArch64 atomic extension.

# Lens 0.6.454 — Fourier

- PowerPC `lwarx` now lifts as a readable 32-bit load-reserve operation.
- PowerPC `ldarx` now preserves 64-bit load-reserve width.
- PowerPC `stwcx.` now lifts the stored value and reservation-status flags.
- PowerPC `stdcx.` now preserves 64-bit store-conditional width.
- RISC-V AMO families now remain visible as named atomic helper calls.
- RISC-V AMO operands preserve the decoded source order in pseudocode.
- PowerPC reservation memory operands reuse the generic memory parser.
- Store-conditional operations reuse the typed register and memory write paths.
- ARM, RISC-V, MIPS, and PowerPC synchronization semantics now share one readable workflow.
- Lock-free synchronization instructions no longer fall through to generic unsupported output.
- The existing 135-test regression suite remains green after the atomic extension.
- The 0.6.453 M68k packed-flag and rotate improvements remain included.

# Lens 0.6.453 — Fourier

- M68k `btst` now preserves the tested-bit condition in flags.
- M68k `bset` now lifts to an explicit mask-set expression.
- M68k `bclr` now lifts to an explicit mask-clear expression.
- M68k `bchg` now lifts to an explicit mask-toggle expression.
- M68k bit operations now support register destinations.
- M68k bit operations now support memory destinations and typed stores.
- M68k bit operations now preserve byte-width memory forms.
- M68k `rol` and `ror` now lift to readable rotate helper calls.
- M68k `roxl` and `roxr` now preserve rotate-through-extend intent.
- M68k rotate operands retain the source-count and destination order used by Capstone.
- Packed-flag operations no longer fall through to opaque unsupported-instruction output.
- The existing 135-test regression suite remains green after the M68k semantic additions.

# Lens 0.6.452 — Fourier

- RISC-V `lr.w` now lifts as a readable 32-bit load-reserve operation.
- RISC-V `lr.d` now preserves 64-bit load-reserve width.
- RISC-V `sc.w` now lifts the stored value and writes an explicit success status.
- RISC-V `sc.d` now preserves 64-bit store-conditional width.
- MIPS `sc` now lifts the stored value instead of falling through to an opaque intrinsic.
- MIPS `sc` now writes an explicit zero success status after the modeled store.
- RISC-V atomic memory operands reuse the existing generic memory parser.
- Atomic stores reuse the existing typed write and register-state paths.
- ARM, RISC-V, and MIPS synchronization instructions now share readable pseudocode conventions.
- Atomic instructions no longer disappear into generic unsupported-instruction comments.
- The existing 135-test regression suite remains green after the multi-architecture atomic lifting.
- The 0.6.451 ARM/Thumb bit-reverse and exclusive-memory improvements remain included.

# Lens 0.6.451 — Fourier

- ARM/Thumb `rbit` now lifts to an explicit bit-reverse helper call.
- ARM `ldrex` now lifts as a readable 32-bit exclusive load.
- ARM `ldrexb` now preserves byte-width exclusive loads.
- ARM `ldrexh` now preserves halfword-width exclusive loads.
- ARM `ldrexd` now preserves doubleword-width exclusive loads.
- ARM `strex` now emits the stored value and a zero success status.
- ARM `strexb` now preserves byte-width exclusive stores.
- ARM `strexh` now preserves halfword-width exclusive stores.
- ARM `strexd` now preserves doubleword-width exclusive stores.
- Exclusive-memory addressing now shares the existing ARM memory parser and writeback model.
- Synchronization instructions no longer fall through to opaque intrinsic assignments.
- The existing 135-test regression suite remains green after the ARM lifting additions.

# Lens 0.6.450 — Fourier

- Rust panic symbols with compiler hash suffixes now normalize to their known no-return bases.
- Go slice, index, divide, and panic runtime variants now terminate control-flow propagation.
- Rust `panic_display` now participates in no-return recognition.
- Rust `std::panicking::begin_panic` is recognized as terminating.
- Rust `std::panicking::panic_any` is recognized as terminating.
- C++ `__cxa_bad_cast` and `__cxa_bad_typeid` now mark callers as no-return.
- Objective-C `objc_exception_throw` now participates in no-return analysis.
- Swift `swift_unexpectedError` now participates in no-return analysis.
- Windows-style `fatalErrorMessage` is recognized as terminating.
- Apple `__assert_rtn` and stack-check aliases now normalize through symbol decoration.
- The normalization still handles versioned, cold, underscore-decorated, and parenthesized symbols.
- The existing 135-test regression suite remains green with new runtime fixtures.

# Lens 0.6.449 — Fourier

- Added checked switch-table entry addressing for architecture-neutral table walks.
- Oversized switch bounds now fall back safely instead of overflowing `bound + 1`.
- ARM64 absolute pointer-table reads now stop safely on address overflow.
- ARM64 signed-offset table reads now use checked entry addresses.
- ARM64 byte and halfword table walks now use checked entry addresses.
- Thumb table reads now stop safely when scaled offsets overflow.
- MIPS32 and MIPS64 table reads now use checked width-aware addresses.
- PowerPC table reads now use checked four-byte entry addresses.
- RISC-V table reads now use checked native-width entry addresses.
- x86-style indexed switch tables now use checked pointer-sized addresses.
- Corrupted high-address tables now terminate analysis cleanly instead of wrapping into unrelated memory.
- The existing 135-test regression suite remains green after the malformed-table hardening.

# Lens 0.6.448 — Fourier

- RISC-V `sltu` and `sltiu` now lift with unsigned comparison semantics.
- MIPS unsigned-set-less-than forms now retain unsigned comparison semantics.
- Scripted call-graph adjacency is built once per script run and reused by graph queries.
- Scripted `callers(a)` now reads the indexed incoming graph instead of rescanning all xrefs.
- Scripted `callees(a)` now reads the indexed outgoing graph instead of rescanning all functions.
- Function listings returned by scripts are sorted by address for repeatable automation.
- `function_at(a)` now resolves overlapping matches by the lowest function start.
- `find(name)` now returns the lowest matching address instead of hash-map iteration order.
- Search results now sort by address, result kind, and text for stable output.
- Bookmark results are sorted and deduplicated before scripts receive them.
- Graph adjacency construction is centralized so callers, callees, and call graphs share normalization rules.
- The regression suite now covers 135 deterministic tests, including unsigned comparison semantics.

# Lens 0.6.447 — Fourier

- Call-graph depth changes now reset the viewport and invalidate stale graph data.
- Call-graph cache misses now show a recovery state instead of panicking during rendering.
- Drag panning is bounded on both axes to prevent runaway coordinates.
- Scroll panning is bounded per frame for smoother, predictable navigation.
- Non-finite pan coordinates are repaired automatically.
- Non-finite zoom values are repaired automatically.
- Call-graph callees use unstable sorting for faster deterministic adjacency preparation.
- Call-graph callers use unstable sorting before deduplication.
- Edge drawing validates node indices before indexing the render cache.
- Edge curves use fewer control samples, reducing paint work on dense graphs.
- The existing node and edge caps remain enforced while preserving readable truncation behavior.
- Repository verification now covers 134 deterministic tests after the stability batch.

# Lens 0.6.446 — Fourier

- Added deterministic ARM64 NEON `bsl v0.16b, v1.16b, v2.16b` decoding coverage using the real little-endian instruction encoding.
- The regression locks operand order for the mask-combine lift while the existing 130-test suite continues to validate the full decompiler.

# Lens 0.6.445 — Fourier

- ARM64 NEON `bsl`, `bit`, and `bif` now lift to explicit bit-select and mask-combine expressions.
- The destination-mask semantics are preserved in pseudocode, making these common vector operations readable and analyzable.

# Lens 0.6.444 — Fourier

- Type recovery now recognizes GCC’s `__int128_t` and `__uint128_t` aliases as aligned 16-byte integer types.
- Prototype and decompiler element-width paths now share the alias coverage, with deterministic layout regression tests.

# Lens 0.6.443 — Fourier

- Decompiler typed pointer and array recovery now recognizes `__int128` and `__uint128` element widths.
- The 128-bit type model now flows consistently from declaration sizing through prototype parsing and field-index recovery.

# Lens 0.6.442 — Fourier

- The C type system now models compiler `__int128` and `__uint128` scalars as aligned 16-byte values.
- Prototype parsing now recognizes both 128-bit integer spellings, with a struct-layout regression covering consecutive wide fields.

# Lens 0.6.441 — Fourier

- Desktop call-graph caller discovery now sorts and bounds incoming call/jump xrefs before resolving containing functions.
- High-fan-in functions now have a deterministic 192-xref lookup budget, keeping first-frame graph construction responsive while retaining the existing neighbor cap.

# Lens 0.6.440 — Fourier

- Rhai `call_graph` now caps emitted edges at 2,048 as well as limiting nodes, preventing high-fanout binaries from producing oversized script results.
- The in-app scripting API reference now documents `callers(a)`, `callees(a)`, and `call_graph(a, depth)` alongside the existing analysis helpers.

# Lens 0.6.439 — Fourier

- Rhai `call_graph` now builds function-level incoming and outgoing adjacency once per script run instead of rescanning every xref for each frontier node.
- Graph edges are normalized, sorted, deduplicated, and still bounded by the existing 256-node safety cap, preserving deterministic results while reducing large-binary expansion cost.

# Lens 0.6.438 — Fourier

- M68k move lifting now respects Capstone’s source–destination operand order, so immediate, register, and memory moves update the correct destination register.
- M68k `$`-prefixed hexadecimal immediates and a deterministic `moveq #$2a,d0; rts` pseudocode golden regression now validate recovered return constants.

# Lens 0.6.437 — Fourier

- The golden corpus now checks ARM64 pseudocode for a recovered constant return.
- ARM64 validation now covers both analysis metadata and decompiler output.

# Lens 0.6.436 — Fourier

- The CLI now maps m68k/68k/m68000 aliases to Motorola 68000 raw analysis.
- The deterministic golden corpus now validates M68k architecture, entry, function, and instruction records.

# Lens 0.6.435 — Fourier

- C++ vector-construction/destruction runtime prototypes are now built in.
- Exception cleanup and array lifecycle calls now receive typed pointer metadata.

# Lens 0.6.434 — Fourier

- C++ thread-safe static-initialization guard prototypes are now built in.
- Guard acquire/release/abort calls now carry typed signatures for clearer decompiler output.

# Lens 0.6.433 — Fourier

- C++ exception begin/end/rethrow and pure-virtual runtime prototypes are now built in.
- Exception entry points carry pointer-return and noreturn metadata for better control-flow recovery.

# Lens 0.6.432 — Fourier

- C++ operator new[] and operator delete[] prototypes now resolve by their full names.
- Array allocation calls now share the existing pointer-return and typed-call recovery path.

# Lens 0.6.431 — Fourier

- Built-in C++ operator new/delete prototypes now parse and resolve by their full names.
- Pointer-returning operator new calls now participate in existing typed-call propagation.

# Lens 0.6.430 — Fourier

- ARM64 min/max helper selection now has direct regression coverage.
- The generic dispatcher and test share one named-helper mapping, preventing future drift.

# Lens 0.6.429 — Fourier

- ARM64 scalar and vector fmin/fmax instructions now lift to explicit helpers.
- Floating-point min/max no longer fall through to generic arithmetic, preserving readable pseudocode.

# Lens 0.6.428 — Fourier

- x86 scalar and packed SSE/AVX min/max instructions now lift to explicit fmin/fmax calls.
- Min/max no longer fall through to the generic division fallback, improving floating-point pseudocode fidelity.

# Lens 0.6.427 — Fourier

- Pseudocode now collapses identical conditional branches instead of printing redundant ternaries.
- Decompiler formatting keeps the branch simplification semantics-preserving with regression coverage.

# Lens 0.6.426 — Fourier

- Call-graph startup now renders a bounded one-hop neighborhood before optional deeper expansion.
- Depth inputs are clamped defensively so large or scripted requests cannot trigger unbounded graph work.

# Lens 0.6.425 — Fourier

- Call graph now opens with a bounded one-hop neighborhood for a responsive first frame.
- Call-graph depth inputs are defensively clamped while deeper 2/3-hop expansion remains available on demand.

# Lens 0.6.424 — Fourier

- M68k size-suffixed arithmetic and compare mnemonics now dispatch through their semantic lifter.
- M68k word/long/byte suffix normalization preserves readable arithmetic and flag conditions in pseudocode.

# Lens 0.6.423 — Fourier

- Decompiler copy propagation now folds identical temporary copies through converging control-flow edges.
- Merge-block propagation remains conservative and requires matching incoming assignments before rewriting uses.

# Lens 0.6.422 — Fourier

- Decompiler copy propagation now crosses an unambiguous single-predecessor basic-block edge.
- Cross-block propagation preserves source and destination reassignment barriers with regression coverage.

# Lens 0.6.421 — Fourier

- Open raw binary is now available directly from the command palette.
- Raw-file commands preload the existing architecture, endian, base, and Intel HEX/S-record loader controls.

# Lens 0.6.420 — Fourier

- Project members can now be removed directly from the workspace inspector.
- Active and last project files are protected so removal cannot strand the session or empty the manifest.

# Lens 0.6.419 — Fourier

- C enum parsing now decodes common escaped, hexadecimal, and octal character constants.
- Character-valued enum members now match C literal semantics in the type database.

# Lens 0.6.418 — Fourier

- Debugger shutdown now clears stale commands and trace state when LLDB exits unexpectedly.
- Debugger exit status is surfaced in the console and reconnects start from a clean session.

# Lens 0.6.417 — Fourier

- C enum parsing now supports checked multiplication, division, and remainder expressions.
- Enum declarations and pseudocode now share arithmetic coverage for scalar constant folding.

# Lens 0.6.416 — Fourier

- Enum constant parsing now preserves equality and relational comparisons as 0/1 values.
- Decompiler enum folding now evaluates equality and relational operators consistently with C declarations.

# Lens 0.6.415 — Fourier

- C enum parsing now accepts unary-plus constant expressions consistently with pseudocode folding.
- Logical, ternary, and unary enum constant parsing now share the decompiler's supported semantics.

# Lens 0.6.414 — Fourier

- Enum type propagation now retains identity through unary-minus expressions.
- Unary-plus and unary-minus enum wrappers now remain typed in comparisons.

# Lens 0.6.413 — Fourier

- Enum constant folding now handles transparent unary-plus wrappers.
- Enum type propagation now retains identity through unary-plus expressions.

# Lens 0.6.412 — Fourier

- Enum constant recovery now folds transparent borrowed and owned casts before naming typed members.
- Typed enum comparisons now preserve named members through both cast expression forms.

# Lens 0.6.411 — Fourier

- Typed pointer and struct-array reconstruction now handles reverse-index forms such as `p[-i]`.
- Variable-index reconstruction now supports both forward and reverse array walks.

# Lens 0.6.410 — Fourier

- Reference tracking, expression sizing, and variable-use counting now traverse owned casts.
- Owned-cast handling is now consistent across decompiler copy and liveness visitors.

# Lens 0.6.409 — Fourier

- Copy propagation now traverses owned casts used by typed pointer and function-pointer values.
- Dereference and liveness analysis now traverses owned casts consistently.

# Lens 0.6.408 — Fourier

- Shift-scaled struct-pointer arrays now preserve variable-index nested field paths.
- Variable-index struct reconstruction now accepts explicit power-of-two element strides.

# Lens 0.6.407 — Fourier

- Variable-index pointer reconstruction now recognizes power-of-two shift scaling such as `index << 2`.
- Known struct-pointer arrays now render variable-index field accesses such as `p[index].field`.

# Lens 0.6.406 — Fourier

- Known struct-pointer arrays now render variable-index field accesses such as `p[i].field`.
- Variable-index pointer reconstruction accepts both `index * stride` and `stride * index` forms.

# Lens 0.6.405 — Fourier

- Variable-index pointer reconstruction now accepts either multiplication operand order.
- Typed pointer dereferences now reconstruct `p[index]` accesses when the element stride is known.

# Lens 0.6.404 — Fourier

- Typed pointer dereferences now reconstruct variable-index scalar accesses when the element stride is known.
- Enum local type recovery continues through typed call returns and recursive enum-return calls.

# Lens 0.6.403 — Fourier

- Enum local type recovery now recognizes typed prototype call returns and recursive enum-return calls.
- Enum local type inference now carries call-return types into subsequent local assignments.

# Lens 0.6.402 — Fourier

- Enum local type recovery now survives typed prototype call returns.
- Enum local type recovery now survives conditional merges and safe constant transformations.

# Lens 0.6.401 — Fourier

- Enum local type recovery now survives conditional branch merges.
- Enum local type recovery now survives safe constant arithmetic and bitwise transformations.

# Lens 0.6.400 — Fourier

- Enum constant propagation now folds constant ternary expressions in typed comparisons.
- C enum declarations now accept constant ternary expressions, including parenthesized branches.

# Lens 0.6.399 — Fourier

- Enum constant propagation now folds C-style logical `&&`, `||`, and unary logical-not expressions.
- C enum declarations now accept logical `&&`, `||`, and unary `!` constant expressions, including parenthesized forms.

# Lens 0.6.398 — Fourier

- Enum constant propagation now folds C-style logical `&&` and `||` expressions.
- Enum constant propagation now folds unary logical-not expressions.

# Lens 0.6.397 — Fourier

- No-return analysis now recognizes compiler unreachable helpers and panic-family symbols.
- No-return matching now handles decorated builtin trap and unreachable names.

# Lens 0.6.396 — Fourier

- Enum identity now propagates through matching enum branches in conditional expressions.
- Enum identity now propagates through bitwise-not flag-mask expressions.

# Lens 0.6.395 — Fourier

- Enum identity now survives constant `<<` and `>>` transformations used by flag and bitfield code.
- Enum identity now survives safe constant bitwise `|`, `&`, and `^` transformations in typed comparisons.

# Lens 0.6.394 — Fourier

- x86 switch normalization now preserves case bases for add-before-index idioms as well as subtraction.
- Enum arithmetic and CV-qualified bitfield improvements are included in this Fourier patch.

# Lens 0.6.393 — Fourier

- Enum identity now survives safe constant `+` and `-` arithmetic in typed comparisons.
- CV-qualified bitfield storage parsing and regression coverage are included in this Fourier patch.

# Lens 0.6.392 — Fourier

- Bitfield scalar parsing now accepts `volatile` and `restrict` qualifiers without changing storage layout.
- Qualified signed bitfield regression coverage now verifies shared storage units and bit offsets.

# Lens 0.6.391 — Fourier

- Bitfield storage matching now normalizes redundant `const` qualifiers across equivalent signed integer declarations.
- The Lists vtables view and all export/script surfaces now expose consistent source context.

# Lens 0.6.390 — Fourier

- The Lists vtables view now shows each table's owning segment beside entry and xref counts.
- Vtable source context remains available consistently in reports, database exports, and Rhai scripts.

# Lens 0.6.389 — Fourier

- Rhai `vtables()` records now expose optional owning segment and file-offset fields.
- Vtable source context is now consistent across analysis reports, desktop database exports, and scripts.

# Lens 0.6.388 — Fourier

- Desktop JSON database exports now preserve vtable owning segments and file offsets.
- Analysis-report vtable records retain source context consistently with database exports.

# Lens 0.6.387 — Fourier

- JSON vtable records now include owning segment and file-offset source context.
- Call-graph caller deduplication and signed ARM64/RISC-V switch recovery are included in this Fourier patch.

# Lens 0.6.386 — Fourier

- Call-graph caller neighborhoods now deduplicate functions before responsiveness caps are applied.
- ARM64 and RISC-V switch-table reconstruction now preserve signed address adjustments.

# Lens 0.6.385 — Fourier

- ARM64 switch-table reconstruction now accepts signed `adrp`/`adr` and immediate `add` adjustments.
- RISC-V switch-table reconstruction now accepts signed `auipc` and load offsets, with dedicated regression coverage.

# Lens 0.6.384 — Fourier

- RISC-V switch-table reconstruction now accepts signed `auipc` and load offsets.
- Dedicated regression coverage verifies signed hexadecimal and decimal RISC-V switch adjustments.

# Lens 0.6.383 — Fourier

- ARM32 register-based switch tables now accept signed PC-relative table bases.
- ARM32 and Thumb switch recovery now recognizes `sub reg, pc, #imm` backward-base idioms.

# Lens 0.6.382 — Fourier

- Thumb indexed `ldr pc` switch tables now recover register-based table bases prepared from the PC, including signed PC-relative immediates.
- Enum-aware comparisons now fold multiplication, division, and remainder into named members; the JSON contract documents aligned switch `case_indices` for typed tooling.

# Lens 0.6.381 — Fourier

- Test-only user prototypes are now isolated per test thread instead of racing through shared global state.
- Parallel release-gate runs now keep prototype-dependent decompiler regressions deterministic.

# Lens 0.6.380 — Fourier

- x86 switch recovery now recognizes bounded subtract-before-index patterns and preserves their non-zero case base.
- Other architectures retain conservative zero-based indices until their compiler-specific lowering is identified.

# Lens 0.6.379 — Fourier

- Recovered switch analysis now preserves zero-based case indices alongside each destination.
- CLI JSON switch records expose aligned `case_indices` for typed tooling and future enum-value recovery.

# Lens 0.6.378 — Fourier

- Enum comparisons now fold safe integer constant expressions such as shifts and bitwise combinations.
- Exact enum members and decomposed flag names remain preferred over raw numeric literals when folding succeeds.

# Lens 0.6.377 — Fourier

- Flag-style enum comparisons now decompose known power-of-two values into named members.
- Exact enum constants remain preferred, with conservative fallback when a value cannot be represented safely.

# Lens 0.6.376 — Fourier

- Known enum-returning calls now retain their enum type during numeric comparisons in pseudocode.
- Enum member naming now works through both typed call results and existing parameter/cast paths.

# Lens 0.6.375 — Fourier

- Call graph thunk nodes now show the resolved target symbol when analysis has a name for it.
- Unnamed thunk targets retain their hexadecimal address fallback for reliable navigation.

# Lens 0.6.374 — Fourier

- Bitfield storage matching now recognizes equivalent explicit signed integer spellings.
- Existing int versus unsigned-int extraction behavior remains unchanged, with ABI regression coverage.

# Lens 0.6.373 — Fourier

- Enum identity now survives safe integer casts during decompiler local-copy propagation.
- Enum propagation still invalidates on unrelated expressions, keeping cast-aware naming conservative.

# Lens 0.6.372 — Fourier

- Enum propagation now invalidates a local when it is overwritten by a non-enum value.
- Decompiler enum naming remains conservative across reassignment, avoiding stale member labels.

# Lens 0.6.371 — Fourier

- Enum type information now propagates through safe local variable copies in decompiled pseudocode.
- Enum-aware comparisons and switch recovery can retain named members after parameter-to-temporary moves.

# Lens 0.6.370 — Fourier

- C-like type parsing now rejects named zero-width bitfields instead of treating them as alignment separators.
- Zero-width storage separators continue to honor packed and pragma-pack alignment rules with regression coverage.

# Lens 0.6.369 — Fourier

- Call graph nodes now identify forwarding thunks and show their analyzed target address.
- Thunk context is preserved alongside normal function size and block details for quick navigation decisions.

# Lens 0.6.368 — Fourier

- Call graphs now reuse canonical analyzed call targets instead of rescanning every function's instructions.
- Switch-case graph edges remain indexed and bounded, preserving control-flow context while keeping large graphs responsive.

# Lens 0.6.367 — Fourier

- M68k link prologues now apply frame-pointer setup and stack allocation together during symbolic execution.
- M68k local and argument address recovery no longer sees stale stack offsets after link instructions.

# Lens 0.6.366 — Fourier

- M68k `exg` and `swap` idioms now lift as explicit register transformations.
- M68k `ext.w`/`ext.l` operations now preserve signed width conversion in pseudocode.

# Lens 0.6.365 — Fourier

- M68k `unlk` instructions now restore the tracked stack from `a6` and clear frame state before return.
- M68k frame teardown no longer leaves stale local-address state in generic pseudocode recovery.

# Lens 0.6.364 — Fourier

- M68k link/unlink-style frame setup now recognizes `a6` as the frame pointer.
- M68k `lea` instructions now preserve computed address expressions for pointer and local recovery.

# Lens 0.6.363 — Fourier

- M68k memory-form move instructions now use the shared typed load/store path.
- M68k byte, word, long, and quad move sizes now preserve their memory width in pseudocode.

# Lens 0.6.362 — Fourier

- M68k condition-code set instructions now lift to readable boolean 0/1 expressions.
- M68k set-condition forms now reuse the shared comparison flags for downstream boolean recovery.

# Lens 0.6.361 — Fourier

- M68k `tst` instructions now set zero-comparison flags for following conditional branches.
- M68k test-and-branch pseudocode can now structure common `beq`/`bne` paths instead of emitting opaque conditions.

# Lens 0.6.360 — Fourier

- M68k comparisons now feed the shared condition model used by branch pseudocode.
- M68k bitwise and unary operations now lift as readable expressions instead of generic intrinsics.

# Lens 0.6.359 — Fourier

- M68k decompilation now lifts multiply and divide instructions into readable expressions.
- M68k logical and arithmetic shifts now preserve their direction and operands in pseudocode.

# Lens 0.6.358 — Fourier

- M68k decompiler operands now normalize percent-prefixed registers from Capstone syntax.
- Parenthesized M68k indirect addressing now parses as a real memory operand with regression coverage.

# Lens 0.6.357 — Fourier

- M68k decompilation now lifts common move and arithmetic instructions into readable expressions.
- M68k arithmetic-family coverage now includes address and quick forms with the dedicated ABI path.

# Lens 0.6.356 — Fourier

- M68k now has a dedicated generic-decompiler register and ABI family instead of being routed through PowerPC semantics.
- M68k data/address registers, stack-pointer handling, return register, and frame-pointer recognition now have regression coverage.

# Lens 0.6.355 — Fourier

- Objective-C class-name metadata sections now produce stable `objc_class_` names for navigation and reports.
- Objective-C selector and property naming remains separate, preserving readable runtime metadata categories.

# Lens 0.6.354 — Fourier

- Known pointer-returning prototypes now preserve their return type in decompiler expressions.
- Pointer-return type propagation now continues into downstream struct and array field recovery.

# Lens 0.6.353 — Fourier

- Call-graph expansion now bounds instruction scans and incoming-xref collection for pathological functions.
- Call-graph rendering now caps edge geometry, keeping oversized neighborhoods responsive instead of freezing the UI.

# Lens 0.6.352 — Fourier

- PDB-derived C++ layouts now flatten explicitly offset non-virtual base members into derived classes.
- Virtual-base fields remain omitted until runtime vbtable offsets can be resolved, avoiding fabricated layouts.

# Lens 0.6.351 — Fourier

- PDB-derived C++ classes with base records now retain validated direct members instead of discarding the entire layout.
- Inherited and virtual-base fields remain intentionally omitted until their offsets can be proven, avoiding fabricated type layouts.

# Lens 0.6.350 — Fourier

- JSON analysis reports now export normalized merged `name_records` for analyst labels and inferred names.
- Name records now match the existing importer schema, completing the report round-trip for labels, comments, and bookmarks.

# Lens 0.6.349 — Fourier

- JSON `annotation_records` comments and bookmarks now round-trip through the existing database importer.
- Analysis interchange now preserves analyst notes in both export and import paths with the same address-based schema.

# Lens 0.6.348 — Fourier

- JSON analysis reports now export saved analyst comments as address/text annotation records.
- JSON analysis reports now export saved bookmarks alongside analysis, names, types, and graph data.

# Lens 0.6.347 — Fourier

- GitHub Pages now links every Fourier patch from 0.6.314 through 0.6.346 in the release archive.
- The roadmap audit marker now matches the latest shipped build and its current evidence date.

# Lens 0.6.346 — Fourier

- JSON function and pseudocode records now use the merged annotation-aware name table instead of raw symbols only.
- Saved user renames now survive into machine-readable reports alongside GUI and direct CLI decompilation.

# Lens 0.6.345 — Fourier

- Direct `--decompile` output now uses saved annotations and the typed decompiler instead of resetting to an empty database.
- CLI address/name decompilation now matches JSON, scripts, and the GUI for recovered prototypes and struct fields.

# Lens 0.6.344 — Fourier

- CLI analysis now loads saved per-file annotations before discovery and pseudocode generation.
- JSON reports and scripts now preserve user-defined functions, names, prototypes, data definitions, and structs like the GUI.

# Lens 0.6.343 — Fourier

- CLI JSON pseudocode now receives recovered DWARF and CodeView struct layouts instead of an empty type database.
- Command-line reports can now render recovered field names and typed member accesses consistently with the GUI.

# Lens 0.6.342 — Fourier

- CLI decompilation and script reports now register loader-recovered DWARF and CodeView prototypes before rendering pseudocode.
- Debug-signature behavior is now aligned between the GUI and command-line workflows.

# Lens 0.6.341 — Fourier

- Decompiler type recovery now preserves common pointee types when conditional pointers are dereferenced.
- Conditional pointer dereferences continue into typed scalar and struct-field rendering, with regression coverage.

# Lens 0.6.340 — Fourier

- Function discovery now skips Mach-O-marked data ranges embedded inside executable sections.
- Data-vs-code discrimination has regression coverage preventing recognizable prologues in literal pools from becoming functions.

# Lens 0.6.339 — Fourier

- Decompiler conditional type propagation now recognizes matching typed call and cast branches directly.
- Common pointer results survive more compiler-emitted conditional forms, with focused regression coverage.

# Lens 0.6.338 — Fourier

- Decompiler type recovery now preserves a common pointer type through conditional values.
- Typed conditional results now continue into pointer arithmetic and struct-field rendering, with regression coverage.

# Lens 0.6.337 — Fourier

- Call-graph switch edges now use the analyzer's indexed jump-table map instead of rescanning every xref in the binary.
- Large call graphs now avoid a quadratic per-function xref scan, reducing graph-open latency on binaries with many data references.

# Lens 0.6.336 — Fourier

- Stripped Itanium C++ vtables now recover class names from the typeinfo object when symbols are absent.
- RTTI name recovery is bounded and validates mapped, non-executable name storage before demangling.

# Lens 0.6.335 — Fourier

- PE `.pdata` hints now reject records outside executable image ranges before they reach analysis.
- PE function-start hints are now sorted and deduplicated, with regression coverage for duplicate and invalid records.

# Lens 0.6.334 — Fourier

- PE ARM64 loading now seeds stripped function discovery from `.pdata` runtime-function records.
- PE unwind-based function hints now cover both x64 and ARM64 images through the shared bounded table parser.

# Lens 0.6.333 — Fourier

- MIPS `madd`/`maddu` now preserve multiply-accumulate updates through the implicit HI/LO pair.
- MIPS `msub`/`msubu` now preserve multiply-subtract HI/LO updates with named wide-result helpers.

# Lens 0.6.332 — Fourier

- Chained pointer typedefs now resolve through named aliases such as `typedef FooAlias *FooPtr`.
- Scalar-pointer indexing keeps its existing typed rendering while struct-pointer alias recovery gains dedicated regression coverage.

# Lens 0.6.331 — Fourier

- Pointer typedefs now preserve their struct targets instead of collapsing to `void *`.
- Decompiler field recovery now follows bounded pointer-alias chains, with regression coverage for aliased pointer access.

# Lens 0.6.330 — Fourier

- ARM32, Thumb, and AArch64 `mvn`/`mvns` now decompile as explicit bitwise-NOT expressions.
- ARM move-negation aliases now remain readable while condition-flag modeling stays conservative.

# Lens 0.6.329 — Fourier

- Typed struct-field rendering now resolves bounded C typedef aliases and alias chains before looking up nested layouts.
- Added regression coverage for pointer-to-struct fields accessed through aliased outer and inner record types.

# Lens 0.6.328 — Fourier

- AArch64 flag-setting aliases `bics`, `orns`, and `eons` now preserve their value semantics in pseudocode.
- ARM complementing bitwise lowering now handles both flag-preserving and flag-setting spellings while remaining conservative about condition flags.

# Lens 0.6.327 — Fourier

- AArch64 `eon` now decompiles as explicit XOR-with-inverted-operand logic.
- ARM complementing bitwise lowering now covers AND, OR, and XOR inverted-operand forms consistently.

# Lens 0.6.326 — Fourier

- ARM32, Thumb, and ARM64 `bic` now decompile as explicit AND-with-inverted-operand expressions.
- ARM/ARM64 `orn` now decompiles as explicit OR-with-inverted-operand logic instead of an opaque intrinsic.

# Lens 0.6.325 — Fourier

- MIPS `nor` now decompiles as an explicit inverted OR expression.
- MIPS boolean-mask idioms now share readable bitwise lowering with the PowerPC path instead of opaque intrinsics.

# Lens 0.6.324 — Fourier

- PowerPC `andc` now decompiles as an AND with an inverted operand.
- PowerPC `orc` now decompiles as an OR with an inverted operand, completing the common complementing boolean forms.

# Lens 0.6.323 — Fourier

- PowerPC `nor` and `nand` now decompile as explicit inverted OR/AND expressions.
- PowerPC `eqv` now decompiles as an inverted XOR expression, keeping boolean-mask idioms readable.

# Lens 0.6.322 — Fourier

- PowerPC `addic`/`addic.` now preserve immediate-add value semantics in pseudocode.
- PowerPC `subfic` now renders the correct immediate-minus-register operand order; XER carry state remains intentionally conservative.

# Lens 0.6.321 — Fourier

- PowerPC `rlwnm` now preserves register-count rotate-left-and-mask semantics in pseudocode.
- The PowerPC rotate/mask family now covers immediate, register-count, and mask-insert forms with shared bit-range handling.

# Lens 0.6.320 — Fourier

- PowerPC `rlwimi` now preserves rotate-left-and-mask-insert semantics in pseudocode.
- Shared PowerPC MB/ME mask generation is now unit-tested for both contiguous and wrapping bit ranges.

# Lens 0.6.319 — Fourier

- PowerPC `rlwinm` now decompiles as an explicit rotate-left-and-mask expression instead of an opaque intrinsic.
- PowerPC mask-bit numbering is converted correctly for both non-wrapping and wrapping MB/ME ranges.

# Lens 0.6.318 — Fourier

- MIPS control-flow analysis now keeps the architectural delay-slot instruction in the current basic block before following branch, jump, call, and return edges.
- Golden analysis now verifies a big-endian MIPS conditional branch with its delay slot and return instruction.

# Lens 0.6.317 — Fourier

- Thumb function-boundary scanning now recognizes common `push {…, lr}` prologues when discovering unreachable functions.
- Added regression coverage for narrow and wide Thumb register-save prologues, preventing missed function starts in stripped code.

# Lens 0.6.316 — Fourier

- Call-graph edge rendering now handles coincident control points without producing invalid geometry.
- Call-graph layer ordering now uses a total floating-point comparison, preventing malformed layout values from panicking the UI.

# Lens 0.6.315 — Fourier

- Raw Thumb entry points now normalize the low mode bit before analysis, so odd function pointers decode at the correct byte address.
- The deterministic Thumb golden fixture now verifies odd-entry normalization and the resulting function discovery.

# Lens 0.6.314 — Fourier

- Raw-binary CLI loading now accepts explicit `thumb`, `thumb2`, and `armthumb` architecture selectors.
- Deterministic golden analysis now exercises a Thumb return instruction alongside the existing x64, ARM, RISC-V, PowerPC, and MIPS fixtures.

# Lens 0.6.313 — Fourier

- The deterministic golden gate now includes a big-endian MIPS32 return fixture.
- Six representative CPU-family paths now have pinned raw decoding metadata and function counts.

# Lens 0.6.312 — Fourier

- The deterministic golden gate now includes a big-endian PowerPC 64 return fixture.
- Five representative CPU-family paths now have pinned raw decoding metadata and function counts.

# Lens 0.6.311 — Fourier

- The deterministic golden gate now includes an ARM32 return fixture alongside x64, ARM64, and RISC-V 64.
- Four representative CPU-family paths now have pinned raw decoding metadata and function counts.

# Lens 0.6.310 — Fourier

- The x64 golden fixture now verifies decompiler text as well as loader, instruction, and basic-block metadata.
- Golden regression coverage now detects pseudocode changes to a deterministic return-value function.

# Lens 0.6.309 — Fourier

- The deterministic golden gate now covers x64, ARM64, and RISC-V 64 raw instruction fixtures.
- Cross-architecture metadata and one-function decoding counts are now checked on three representative CPU families.

# Lens 0.6.308 — Fourier

- The deterministic golden gate now covers both a real x64 function and a one-instruction ARM64 return fixture.
- Cross-architecture golden checks now pin ARM64 decoding metadata and function/instruction counts.

# Lens 0.6.307 — Fourier

- The golden raw x64 fixture now contains a real five-instruction function rather than an empty one-byte input.
- Golden assertions now pin function, instruction, and basic-block counts in addition to JSON schema and metadata.

# Lens 0.6.306 — Fourier

- Added a deterministic golden-analysis gate for raw x64 JSON output, covering schema, entry metadata, and graph record shape.
- The smoke workflow now runs both the host-discovered corpus and the committed golden fixture for repeatable regression coverage.

# Lens 0.6.305 — Fourier

- ARM32 and Thumb SXTAB/SXTAH now render signed byte and halfword extension before accumulation.
- ARM extend-and-accumulate lifting now covers both signed and unsigned variants.

# Lens 0.6.304 — Fourier

- ARM32 and Thumb UXTAB/UXTAH now render as explicit zero-extend-and-add expressions.
- ARM byte and halfword accumulation idioms now remain readable in the shared non-x86 decompiler.

# Lens 0.6.303 — Fourier

- ARM32/Thumb BFC now uses its distinct three-operand form, correctly clearing the requested field in place.
- ARM bitfield insertion and clearing paths now separate source-bearing BFI operands from BFC operands.

# Lens 0.6.302 — Fourier

- ARM32 and Thumb BFI/BFC now render as explicit bitfield insertion and clearing expressions.
- ARM-family bitfield support now covers extraction plus the corresponding update-in-place operations.

# Lens 0.6.301 — Fourier

- ARM32 and Thumb UBFX/SBFX now render as explicit field-extraction expressions, matching the AArch64 path.
- ARM-family bitfield recovery now preserves unsigned and signed extraction intent instead of opaque mnemonics.

# Lens 0.6.300 — Fourier

- RISC-V SH1ADD.UW, SH2ADD.UW, and SH3ADD.UW now preserve low-word zero-extension in scaled-index expressions.
- The roadmap now tracks the current 0.6.300 Fourier build and its expanded RISC-V address-generation coverage.

# Lens 0.6.299 — Fourier

- RISC-V ADD.UW and SUB.UW now preserve their low-word zero-extension semantics in pseudocode.
- RISC-V word-width add/subtract idioms now remain distinguishable from ordinary 64-bit arithmetic.

# Lens 0.6.298 — Fourier

- RISC-V SLLI.UW now renders its 32-bit zero-extension before shifting, preserving the instruction's exact data flow.
- RISC-V word-width arithmetic is now clearer in pseudocode for this common address and integer idiom.

# Lens 0.6.297 — Fourier

- RISC-V SH1ADD, SH2ADD, and SH3ADD now render as explicit scaled-index address expressions.
- RISC-V address-generation idioms now preserve their add-and-shift data flow in pseudocode.

# Lens 0.6.296 — Fourier

- RISC-V ORC.B and REV8 now render as named byte-oriented operations instead of opaque instruction fallbacks.
- Roadmap and release documentation now track the shipped 0.6.296 Fourier build consistently.

# Lens 0.6.295 — Fourier

- RISC-V BEXTI immediate bit extraction now renders through the same visible shift-and-mask expression as BEXT.
- RISC-V indexed and immediate bit extraction paths now produce consistent pseudocode for bit-level data flow.

# Lens 0.6.294 — Fourier

- RISC-V BSETI, BCLRI, and BINVI immediate aliases now share the exact visible bit-mask lowering.
- RISC-V BEXT now renders as a shift-and-mask expression, making extracted bit flow visible in pseudocode.

# Lens 0.6.293 — Fourier

- RISC-V BSET, BCLR, and BINV bit-manipulation instructions now render as exact shift/mask expressions.
- RISC-V bit operations now preserve the modified source value visibly instead of falling back to opaque intrinsics.

# Lens 0.6.292 — Fourier

- PowerPC ROTRW/ROTRD and immediate rotate-right forms now render as explicit rotate expressions.
- PowerPC rotate lifting now covers both directions across the common 32-bit and 64-bit forms.

# Lens 0.6.291 — Fourier

- PowerPC ROTLW/ROTLD and immediate rotate-left forms now render as explicit rotate expressions.
- Bit-manipulation-heavy PowerPC code no longer falls back to opaque rotate mnemonics for these common instructions.

# Lens 0.6.290 — Fourier

- PowerPC unsigned 64-bit DIVDU instructions now lift to readable division expressions alongside DIVD.
- PowerPC division coverage now includes the common 32-bit and 64-bit signed/unsigned forms used by compiled code.

# Lens 0.6.289 — Fourier

- PowerPC integer remainder instructions (MODSW/MODUW/MODSD/MODUD) now render as readable remainder expressions.
- The non-x86 lifter now covers both PowerPC division and remainder families instead of leaving remainder operations opaque.

# Lens 0.6.288 — Fourier

- AArch64 pseudocode now models long multiply-accumulate/subtract instructions (SMADDL/UMADDL/SMSUBL/UMSUBL) instead of dropping them to opaque intrinsics.
- AArch64 MNEG now renders as an explicit negated product, improving arithmetic readability in non-x86 decompilation.

# Lens 0.6.287 — Fourier

- Roadmap status now tracks the shipped 0.6.286 Fourier indirect-type build.
- README now documents typed field access through explicit function-pointer returns.

Verification: `cargo test --locked --quiet` — 96 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.286 — Fourier

- Roadmap status now tracks the shipped 0.6.285 Fourier type-recovery build.
- README documentation now calls out typed fields through explicit indirect-call returns.

Verification: `cargo test --locked --quiet` — 96 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.285 — Fourier

- Typed struct-field rendering now follows cast function-pointer returns.
- Indirect pointer-returning calls now keep field names through dereference formatting.

Verification: `cargo test --locked --quiet` — 96 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.284 — Fourier

- Decompiler type inference now recognizes return types from cast function-pointer calls.
- Pointer-returning indirect calls now preserve pointee types through dereference rendering.

Verification: `cargo test --locked --quiet` — 95 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.283 — Fourier

- Decompiler now turns constant conditional terminators into direct jumps.
- Impossible constant branches are removed while non-constant control flow remains unchanged.

Verification: `cargo test --locked --quiet` — 94 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.282 — Fourier

- Roadmap and README now identify the shipped 0.6.281 Fourier graph-report build.
- Public CLI documentation now calls out stable normalized caller/callee arrays explicitly.

Verification: `cargo test --locked --quiet` — 93 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.281 — Fourier

- The smoke corpus now verifies callers and callees in every JSON function record.
- JSON graph regressions now fail the release gate when normalized edge fields disappear.

Verification: `cargo test --locked --quiet` — 93 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.280 — Fourier

- Roadmap and README status now track the current Fourier build and JSON graph fields.
- Release documentation now records the 50% target status and current 38.3% weighted estimate consistently.

Verification: `cargo test --locked --quiet` — 93 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.279 — Fourier

- Script `call_graph` now caps expansion at 256 functions to protect large-binary automation.
- Structured script graph edges are now sorted deterministically for repeatable reports.

Verification: `cargo test --locked --quiet` — 93 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.278 — Fourier

- Decompiler now folds constant ternary conditions after flag propagation.
- Non-constant ternary expressions remain structured, preserving branch semantics.

Verification: `cargo test --locked --quiet` — 93 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.277 — Fourier

- JSON callee records are now normalized, sorted, and deduplicated for stable graph diffs.
- Function graph exports now avoid duplicate outgoing edges while retaining raw call-site records.

Verification: `cargo test --locked --quiet` — 92 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.276 — Fourier

- JSON function records now include normalized callers and callees alongside call sites.
- Machine-readable graph consumers can now reconstruct function neighborhoods without rescanning xrefs.

Verification: `cargo test --locked --quiet` — 92 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.275 — Fourier

- Decompiler now inlines safe single-use call temporaries into their consuming assignment.
- Call results remain separate when a temporary is used later, preserving evaluation and value flow.

Verification: `cargo test --locked --quiet` — 92 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.274 — Fourier

- Script callee queries now aggregate call sites across the whole containing function.
- Two-sided script call graphs now discover outgoing edges from instruction-level xrefs correctly.

Verification: `cargo test --locked --quiet` — 91 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.273 — Fourier

- Script `call_graph` neighborhoods now include both callers and callees.
- Structured call-graph edges now label whether they came from caller or callee expansion.

Verification: `cargo test --locked --quiet` — 91 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.272 — Fourier

- Rhai scripts can now retrieve bounded structured call-graph edges with `call_graph(addr, depth)`.
- Call-graph script results include normalized from/to function addresses and relationship kinds.

Verification: `cargo test --locked --quiet` — 91 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.271 — Fourier

- Script caller/callee queries now accept any address inside a function.
- Script caller/callee results now exclude data and switch-only xrefs, keeping call relationships precise.

Verification: `cargo test --locked --quiet` — 91 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.270 — Fourier

- Rhai scripts can now query normalized function callers and callees directly.
- Caller/callee script results collapse instruction-level xrefs to containing functions when available.

Verification: `cargo test --locked --quiet` — 91 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.269 — Fourier

- Decompiler now distinguishes logical `SHR` from arithmetic `SAR` shifts.
- Rotate and unsigned-byte extraction expressions now preserve logical right-shift semantics.

Verification: `cargo test --locked --quiet` — 91 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.268 — Fourier

- Constant signed right shifts now preserve arithmetic sign extension in pseudocode.
- Decompiler remainder folding now recognizes `x % 1` as zero.

Verification: `cargo test --locked --quiet` — 91 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.267 — Fourier

- Decompiler boolean identities now simplify constant truthiness around `&&` and `||`.
- Decompiler bitmask identities now simplify `x & -1` and `x | -1` without changing semantics.

Verification: `cargo test --locked --quiet` — 90 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.266 — Fourier

- Call graph expansion now caps high-fanout neighborhoods to keep rendering responsive.
- Large call graphs now show an explicit truncation notice instead of silently overwhelming the UI.

Verification: `cargo test --locked --quiet` — 89 tests passed; `./scripts/smoke-corpus.sh` — 7 targets passed.

# Lens 0.6.197 — Fourier
# Lens 0.6.198 — Fourier
# Lens 0.6.199 — Fourier
# Lens 0.6.200 — Fourier
# Lens 0.6.201 — Fourier
# Lens 0.6.202 — Fourier
# Lens 0.6.203 — Fourier
# Lens 0.6.204 — Fourier
# Lens 0.6.205 — Fourier
# Lens 0.6.206 — Fourier
# Lens 0.6.207 — Fourier
# Lens 0.6.208 — Fourier
# Lens 0.6.209 — Fourier
# Lens 0.6.210 — Fourier
# Lens 0.6.211 — Fourier
# Lens 0.6.212 — Fourier
# Lens 0.6.213 — Fourier
# Lens 0.6.214 — Fourier
# Lens 0.6.215 — Fourier
# Lens 0.6.216 — Fourier
# Lens 0.6.217 — Fourier
# Lens 0.6.218 — Fourier
# Lens 0.6.219 — Fourier
# Lens 0.6.220 — Fourier
# Lens 0.6.221 — Fourier
# Lens 0.6.222 — Fourier
# Lens 0.6.223 — Fourier
# Lens 0.6.224 — Fourier
# Lens 0.6.225 — Fourier
# Lens 0.6.226 — Fourier
# Lens 0.6.227 — Fourier
# Lens 0.6.228 — Fourier
# Lens 0.6.229 — Fourier
# Lens 0.6.265 — Fourier

## What's new

- Call graph caller expansion now memoizes xref scans within each build.
- Multi-level call graph construction now avoids duplicate caller traversal work.

## Verification

- `cargo test --locked --quiet` — 89 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.264 — Fourier

## What's new

- Decompiler copy propagation now crosses safe intervening statements.
- Copy propagation now stops when the source or temporary is reassigned, with regression coverage.

## Verification

- `cargo test --locked --quiet` — 89 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.263 — Fourier

## What's new

- Objective-C `objc_msgSend` selector arguments now render as `@selector(...)` in pseudocode.
- Objective-C `objc_getClass` arguments now render as `@class(...)` in pseudocode.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.262 — Fourier

## What's new

- Data double-click now selects the applied type for that address in Types.
- Data double-click now pre-fills the Types apply address.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.261 — Fourier

## What's new

- Double-clicking a Data row now opens the synchronized Types pane.
- Selected Data rows now expose a one-click address copy action.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.260 — Fourier

## What's new

- Data rows now show applied struct/type annotations.
- Data rows now include analyst comments in their detail text.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.259 — Fourier

## What's new

- Lists now includes a synchronized Data tab for scalar, pointer, string, and array-backed definitions.
- The Data tab also surfaces inferred scalar data that has not been manually overridden.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.258 — Fourier

## What's new

- Call graph caches now invalidate when analysis data changes.
- Call graph construction now memoizes callee scans within each build.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.257 — Fourier

## What's new

- Imported patches now trigger reanalysis of the patched in-memory binary.
- The import log now reports how many patch records were restored.
- Call graph layout is now cached between frames to prevent repeated rescans and UI stalls.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.256 — Fourier

## What's new

- Analysis JSON now round-trips patches, breakpoints, conditions, and variable renames.
- Imported patch records are now applied immediately to the in-memory binary.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.255 — Fourier

## What's new

- Full Lens annotation JSON import now restores data, patches, types, breakpoints, prototypes, and variable renames.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.254 — Fourier

## What's new

- Decompiler call arguments now retain known pointer types for inferred variables.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.253 — Fourier

## What's new

- Known pointer prototypes now propagate through inferred call arguments in pseudocode.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.252 — Fourier

## What's new

- Function-scoped search results now clear when navigation moves to another function.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.251 — Fourier

## What's new

- Function-scoped searches now scan the full function before applying the result cap.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.250 — Fourier

## What's new

- Search can now be scoped to the current function or the full program.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.249 — Fourier

## What's new

- Search results can now be copied as an address-and-text report.

## Verification

- `cargo test --locked --quiet` — 88 tests passed.
- `./scripts/smoke-corpus.sh` — 7 host targets passed.

---

# Lens 0.6.248 — Fourier

## What's new

- JSON database import now restores legacy import and export record collections.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.247 — Fourier

## What's new

- JSON database import now restores discovered string records as persistent string definitions.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.246 — Fourier

## What's new

- JSON database import now restores analysis function records and mapped entry hints.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.245 — Fourier

## What's new

- JSON database import now restores RTTI-derived names from vtable records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.244 — Fourier

## What's new

- JSON database import now restores vtable entries as persistent native pointers.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.243 — Fourier

## What's new

- JSON database import now restores pointer-table records from both analysis and annotation schemas.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.242 — Fourier

## What's new

- JSON database import now restores conservative scalar, pointer, and string data records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.241 — Fourier

## What's new

- JSON database import now restores recovered debug type and prototype records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.240 — Fourier

## What's new

- JSON analysis name and symbol records can now be restored by database import.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.239 — Fourier

## What's new

- Portable project paths now keep the active-file highlight correct after moving a project.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.238 — Fourier

## What's new

- Multi-file projects now expose their binaries as switchable inspector entries.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.237 — Fourier

## What's new

- Debugger instruction traces can now be exported with step indexes and addresses.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.236 — Fourier

## What's new

- Decompiler struct-array access now preserves the first element index.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.235 — Fourier

## What's new

- Structure fields now show clickable incoming-xref counts in the Types view.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.234 — Fourier

## What's new

- Flow-graph rows now show clickable incoming-xref markers.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.233 — Fourier

## What's new

- Pseudocode lines now show clickable incoming-xref markers.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.232 — Fourier

## What's new

- JSON array records now round-trip through database import as persistent data definitions.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.231 — Fourier

## What's new

- JSON analysis reports now expose top-level non-pointer array records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.230 — Fourier

## What's new

- Tail-call no-return propagation now has a dedicated regression fixture.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.229 — Fourier

## What's new

- JSON analysis reports now include exact direct and indirect call-site records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.228 — Fourier

## What's new

- No-return propagation now follows conservative multi-instruction tail-call edges.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.227 — Fourier

## What's new

- Static analysis now records conservative multi-instruction tail calls in the call graph.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.226 — Fourier

## What's new

- JSON entry records are now deterministically sorted and deduplicated.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.225 — Fourier

## What's new

- JSON entry records now include loader-provided function-start hints.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.224 — Fourier

## What's new

- JSON library records now include the imported symbol names associated with each dependency.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.223 — Fourier

## What's new

- JSON call records now retain the analyzer's call-edge classification.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.222 — Fourier

## What's new

- JSON export records now include incoming references to each exported symbol.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.221 — Fourier

## What's new

- JSON import records now include incoming references to each imported API slot.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.220 — Fourier

## What's new

- JSON function records now distinguish symbol-backed functions from inferred boundaries.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.219 — Fourier

## What's new

- JSON switch-table records now include references to their indirect-branch instructions.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.218 — Fourier

## What's new

- JSON analysis reports now include recovered debug prototypes from DWARF and CodeView data.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.217 — Fourier

## What's new

- JSON analysis reports now include recovered debug struct, union, enum, and alias layouts.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.216 — Fourier

## What's new

- JSON analysis reports now include compact classified listing-line records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.215 — Fourier

## What's new

- JSON pointer-table and vtable records now include their incoming references.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.214 — Fourier

## What's new

- JSON function records now include their incoming reference addresses.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.213 — Fourier

## What's new

- JSON data records now include their incoming reference addresses.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.212 — Fourier

## What's new

- JSON string records now include their incoming reference addresses.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.211 — Fourier

## What's new

- JSON pseudocode records now include their structured decompiler line count.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.210 — Fourier

## What's new

- JSON pseudocode records now retain each function's matched name, kind, and mapped segment.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.209 — Fourier

## What's new

- JSON analysis reports now include pseudocode records generated by the shared decompiler.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.208 — Fourier

## What's new

- JSON analysis reports now include a unified name stream for function, data, and export symbols.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.207 — Fourier

## What's new

- JSON analysis reports now include explicit call-edge and entry-point records for graph consumers.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.206 — Fourier

## What's new

- JSON analysis reports now include basic-block boundaries, instruction membership, and typed successor edges.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.205 — Fourier

## What's new

- JSON analysis reports now include compact per-instruction flow, operand-reference, and memory-access records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.204 — Fourier

## What's new

- JSON analysis reports now include recovered pointer-table and vtable records with their targets.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.203 — Fourier

## What's new

- JSON analysis reports now include conservative inferred scalar, pointer, and string data records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.202 — Fourier

## What's new

- JSON analysis reports now include structured imported-library records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.201 — Fourier

## What's new

- JSON function records now identify the mapped segment containing each function.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.200 — Fourier

## What's new

- JSON function records now include matched symbol names and recovered function kinds.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.199 — Fourier

## What's new

- JSON analysis reports now include named internal function and data symbol records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.198 — Fourier

## What's new

- JSON analysis reports now include detailed import slots and export symbol records.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.197 — Fourier

## What's new

- JSON analysis reports now include mapped segment ranges, permissions, file sizes, and offsets.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.196 — Fourier

## What's new

- JSON analysis reports now include address, length, encoding, and text records for every discovered string.

## Verification

- `cargo test --locked --quiet`
- `./scripts/smoke-corpus.sh`

---

# Lens 0.6.195 — Fourier

## What's new

- Raw-binary architecture selection now accepts common x64, amd64, i386, and i686 aliases.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries plus raw-entry regression passed

---
# Lens 0.6.194 — Fourier

## What's new

- Raw-binary JSON reports now preserve explicit entry addresses, with smoke coverage for `--entry`.
- The smoke corpus now exercises raw loading separately from host executable discovery.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries plus raw-entry regression passed

---

# Lens 0.6.193 — Fourier

## What's new

- Raw-binary CLI analysis now accepts an explicit `--entry` address for firmware workflows.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.192 — Fourier

## What's new

- CLI JSON reports now include typed source/target cross-reference records.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.191 — Fourier

## What's new

- Decompiler constant folding now simplifies unary negation, bitwise-not, and logical-not.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.190 — Fourier

## What's new

- Decompiler constant folding now simplifies boolean conjunctions and disjunctions.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.189 — Fourier

## What's new

- Decompiler constant folding now simplifies deterministic division, remainder, and comparisons.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.188 — Fourier

## What's new

- CLI JSON reports now include recovered switch-table locations and targets.

## Verification

- `cargo test --locked --quiet` — 80 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.187 — Fourier

## What's new

- Decompiler copy propagation now folds temporary register copies into return expressions.

## Verification

- `cargo test --locked --quiet` — 81 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.186 — Fourier

## What's new

- Decompiler output now folds safe adjacent temporary-to-register copies.

## Verification

- `cargo test --locked --quiet` — 80 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.185 — Fourier

## What's new

- CLI JSON reports now include per-function boundaries, calls, no-return status, and thunk targets.

## Verification

- `cargo test --locked --quiet` — 79 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.184 — Fourier

## What's new

- CLI JSON reports now expose no-return, forwarding-thunk, and switch-table counts.

## Verification

- `cargo test --locked --quiet` — 79 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.183 — Fourier

## What's new

- Functions calling imported no-return slots now retain their termination metadata.

## Verification

- `cargo test --locked --quiet` — 79 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.182 — Fourier

## What's new

- Prototype parsing now accepts GNU and compiler-qualified no-return attribute spellings.

## Verification

- `cargo test --locked --quiet` — 78 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.181 — Fourier

## What's new

- No-return status now propagates through known wrapper and thunk call chains.
- Function graphs and decompiler control flow now retain termination metadata across bounded call chains.

## Verification

- `cargo test --locked --quiet` — 78 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.180 — Fourier

## What's new

- Prototype parsing now recognizes GCC/Clang and C++ no-return attributes.

## Verification

- `cargo test --locked --quiet` — 77 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.179 — Fourier

## What's new

- Applied type parsing now preserves chained function-pointer typedef aliases.

## Verification

- `cargo test --locked --quiet` — 76 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.178 — Fourier

## What's new

- Function-pointer typedef aliases now resolve through bounded alias chains.

## Verification

- `cargo test --locked --quiet` — 76 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.177 — Fourier

## What's new

- Function-pointer typedefs now resolve into callable parameter and return prototypes.
- User-defined callback aliases retain their full C-style signature in decompiler call metadata.

## Verification

- `cargo test --locked --quiet` — 76 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.176 — Fourier

## What's new

- Relocatable ELF analysis now applies common MIPS 32/64-bit and PC-relative relocations.
- Relocatable ELF analysis now applies common PowerPC 32/64-bit absolute and PC-relative relocations.

## Verification

- `cargo test --locked --quiet` — 75 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.175 — Fourier

## What's new

- Explicit C-style and normalized function-pointer casts now supply parameter and return prototypes to indirect calls.
- Indirect-call prototype parsing preserves conservative behavior for unsupported signatures.

## Verification

- `cargo test --locked --quiet` — 75 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.174 — Fourier

## What's new

- Known struct layouts now propagate through typed pointer-returning calls when rendering field accesses.
- Prototype return types participate in conservative nested field and array resolution.

## Verification

- `cargo test --locked --quiet` — 75 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.173 — Fourier

## What's new

- Known scalar pointer arithmetic now renders indexed accesses such as `p[2]` in pseudocode.
- Pointer indices are emitted only for known scalar element sizes and aligned offsets.

## Verification

- `cargo test --locked --quiet` — 74 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.172 — Fourier

## What's new

- Arrays of known nested records now render chained accesses such as `p->items[1].value`.
- Nested array indexing remains bounded by the recovered element size and record layout.

## Verification

- `cargo test --locked --quiet` — 73 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.171 — Fourier

## What's new

- Typed field resolution now walks nested records and fixed arrays recursively when layouts are known.
- Conservative fallback behavior remains unchanged for ambiguous or unsupported nested layouts.

## Verification

- `cargo test --locked --quiet` — 72 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.170 — Fourier

## What's new

- Known nested struct members now render chained field access such as `p->inner.value` in pseudocode.
- Nested field rendering remains conservative and requires an unambiguous known layout.

## Verification

- `cargo test --locked --quiet` — 71 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.169 — Fourier

## What's new

- Known fixed-array members in typed structs now render indexed accesses such as `p->items[1]` in pseudocode.
- Array indices are emitted only when the member bounds and element size are unambiguous.

## Verification

- `cargo test --locked --quiet` — 71 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.168 — Fourier

## What's new

- Typed struct-pointer arithmetic now renders known fields such as `p->second` in pseudocode.
- Unknown types and offsets retain the existing conservative dereference rendering.

## Verification

- `cargo test --locked --quiet` — 70 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.167 — Fourier

## What's new

- Packed pointer tables can now be discovered and promoted even when their first entry is unaligned.
- Unaligned table detection requires a complete native-stride run, keeping isolated packed pointers out of Lists.

## Verification

- `cargo test --locked --quiet` — 69 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.166 — Fourier

## What's new

- Data-reference recovery now detects validated native pointers at unaligned offsets in packed data.
- Added regression coverage for unaligned pointer xrefs without broadening pointer-table classification.

## Verification

- `cargo test --locked --quiet` — 68 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.165 — Fourier

## What's new

- Added deterministic ARM32 relative-offset switch regression coverage to protect cross-architecture control-flow recovery.

## Verification

- `cargo test --locked --quiet` — 67 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.164 — Fourier

## What's new

- Thumb PC-indexed switch recovery now accepts validated signed relative-offset tables in addition to absolute pointer tables.
- Relative Thumb cases are checked against both table-relative and function-relative bases before becoming control-flow edges.

## Verification

- `cargo test --locked --quiet` — 66 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.162 — Fourier

## What's new

- ARM32 switch recovery now accepts validated signed relative-offset tables in addition to absolute pointer tables.
- Relative ARM32 cases are checked against both table-relative and function-relative bases before becoming control-flow edges.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.161 — Fourier

## What's new

- PowerPC switch recovery now accepts validated signed relative-offset tables in addition to absolute pointer tables.
- Relative PowerPC cases are checked against both table-relative and function-relative bases before becoming control-flow edges.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.160 — Fourier

## What's new

- MIPS switch recovery now accepts validated signed relative-offset tables in addition to absolute pointer tables.
- Relative MIPS cases are checked against both table-relative and function-relative bases before becoming control-flow edges.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.159 — Fourier

## What's new

- RISC-V switch recovery now accepts validated signed 32-bit relative-offset tables in addition to absolute pointer tables.
- Relative cases are checked against both table-relative and function-relative bases before becoming control-flow edges.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.158 — Fourier

## What's new

- JSON and human-readable reports now expose the selected image slice and embedded file base offset.
- Fileset and universal-binary automation can distinguish the analyzed child image from its outer container.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.157 — Fourier

## What's new

- The analysis smoke corpus now discovers representative shared libraries and dylibs in addition to executable programs.
- Runtime corpus validation now covers both program and library loading paths without committing platform-specific binaries.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 7 host binaries/libraries passed in both report modes

---

# Lens 0.6.156 — Fourier

## What's new

- Selected Mach-O fileset images now retain their embedded file base offset for patching and exported metadata.
- Fileset diagnostics preserve both the entry name and original file location.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.155 — Fourier

## What's new

- Mach-O fileset loading now honors `--slice <entry-name>` for embedded images.
- When a requested fileset entry is unavailable, Lens records the miss and opens the first parseable fallback image.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.154 — Fourier

## What's new

- Mach-O filesets now open the first parseable embedded image through the normal Mach-O loader.
- Fileset analysis records the embedded file offset and fails closed when no child image is parseable.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.153 — Fourier

## What's new

- ELF analysis notes now report how many dynamic init/fini array roots were accepted.
- Root-count diagnostics make stripped-binary constructor discovery and malformed-table handling visible in reports.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.152 — Fourier

## What's new

- ELF `DT_PREINIT_ARRAY` entries now seed bounded, executable-range-validated preinitialization function roots.
- The loader now covers preinit, init, and fini dynamic function arrays when section metadata is unavailable.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.151 — Fourier

## What's new

- ELF dynamic `DT_INIT_ARRAY` and `DT_FINI_ARRAY` tables now seed bounded, executable-range-validated function roots.
- Constructor and destructor discovery now works when section names are stripped but dynamic metadata remains.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.150 — Fourier

## What's new

- ELF dynamic `DT_INIT` and `DT_FINI` entry points now seed validated function discovery.
- The loader accepts these roots only when they fall inside executable mappings, preserving conservative analysis on malformed files.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.149 — Fourier

## What's new

- Pointer arithmetic propagation now remains available in the decompiler's earlier fixed-point type pass.
- Later assignments can retain pointer types after constant offsets instead of losing them before rendering.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.148 — Fourier

## What's new

- The decompiler's earlier type-analysis pass now preserves pointee types through dereferences, casts, and pointer temporaries before rendering.
- Pointer type information remains available to later assignments and call-result propagation instead of only affecting final display formatting.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.147 — Fourier

## What's new

- Decompiler pointee inference now survives explicit pointer casts before dereference.
- Added regression coverage for owned pointer casts such as `uint32_t *` memory reads.

## Verification

- `cargo test --locked --quiet` — 65 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.146 — Fourier

## What's new

- Decompiler type propagation now recovers pointee types when dereferencing typed pointer temporaries.
- Added regression coverage for both direct pointer-return dereferences and dereferences after temporary assignment.

## Verification

- `cargo test --locked --quiet` — 64 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.145 — Fourier

## What's new

- Decompiler type propagation now carries known pointer types through constant byte-offset expressions.
- Added regression coverage for `pointer + constant` assignments derived from known pointer-returning calls.

## Verification

- `cargo test --locked --quiet` — 63 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.144 — Fourier

## What's new

- Added a direct decompiler regression test for pointee-type inference through dereferenced `strdup` calls.
- The Fourier patch line now verifies this pointer-return propagation at the render-type boundary.

## Verification

- `cargo test --locked --quiet` — 62 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.143 — Fourier

## What's new

- Decompiler type propagation now preserves pointee types when assigning from dereferenced known pointer-returning calls.
- Known prototypes such as `strdup` retain useful scalar pointee information through direct dereference expressions.

## Verification

- `cargo test --locked --quiet` — 61 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.142 — Fourier

## What's new

- Desktop JSON database exports now include the shared `lens.analysis.v1` schema identifier.
- The legacy numeric JSON schema field remains intact for backward compatibility.

## Verification

- `cargo test --locked --quiet` — 61 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.141 — Fourier

## What's new

- Indirect calls through imported slots now contribute explicit call-graph edges.
- Added regression coverage for imported call instructions, alongside existing forwarding-thunk edges.

## Verification

- `cargo test --locked --quiet` — 61 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.140 — Fourier

## What's new

- JSON analysis reports now declare the stable `lens.analysis.v1` schema.
- The release smoke corpus validates both human-readable and JSON analysis output for every discovered binary.

## Verification

- `cargo test --locked --quiet` — 60 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed in both report modes

---

# Lens 0.6.139 — Fourier

## What's new

- Added `--json` CLI reports with stable machine-readable format, architecture, entry point, analysis counts, and notes.
- JSON reports expose function, instruction, basic-block, string, import, export, call-edge, and xref totals for automation.

## Verification

- `cargo test --locked --quiet` — 60 passed
- `./scripts/smoke-corpus.sh` — 6 host binaries passed

---

# Lens 0.6.138 — Fourier

## What's new

- Added direct regression coverage for enum comparison rendering through transparent casts.
- The decompiler suite now verifies named enum constants at the expression-emission boundary.

- GitHub release builds now run the locked unit-test suite and analysis smoke corpus before packaging.
- Release automation fails before publication if representative host binaries cannot be loaded and analyzed.

- Added `scripts/smoke-corpus.sh` for repeatable headless loader and analysis checks on host binaries.
- The smoke corpus discovers available executables at runtime and fails on missing analysis reports.

- Enum-typed switch expressions now render recovered case labels as named Enum::Member values.
- Unknown and non-enum jump-table cases retain their numeric labels.

- Enum constant propagation now recognizes transparent casts around typed parameters.
- Compiler-generated enum comparisons remain readable after explicit scalar conversions.

- Typed enum parameters now render named Enum::Member constants in decompiler comparisons.
- Enum propagation now covers call arguments, return values, and conditional control flow.

- Import-slot tail jumps now contribute explicit call-graph edges to their imported targets.
- Forwarding-thunk regression coverage now verifies both thunk classification and caller relationships.

- Typed enum return values now render as named Enum::Member constants in pseudocode.
- A decompiler golden test covers enum-return propagation from prototype through return lifting.

- PDB layouts now retain direct nested struct and union members using recovered record sizes.
- Nested data members are no longer discarded solely because their enclosing record is another CodeView type.

- PDB class layouts containing unsupported base-class records are now skipped instead of partially imported.
- Direct-member-only C++ class and interface layouts remain available through the Types database.

- PDB C++ class and interface records now import supported explicit data members through the Types database.
- Unsupported C++ inheritance, methods, and virtual-layout records remain conservative skips.

- PDB struct and union layouts now retain named enum members with their CodeView underlying widths.
- Enum-typed fields are no longer dropped during conservative PDB layout recovery.

- PDB CodeView modifier records now preserve const and volatile qualifiers in recovered types.
- Qualified scalar fields continue to receive correct storage sizing during layout import.

- PDB fixed-array members now import supported element counts and storage sizes from CodeView dimensions.
- Unknown array element layouts remain skipped instead of being assigned guessed sizes.

- PDB LF_BITFIELD members now retain CodeView bit positions and widths in imported layouts.
- Supported PDB bitfields no longer collapse into ordinary scalar fields during type recovery.

- PDB struct and union recovery now retains supported CodeView callback members as pointer-sized fields.
- Procedure-type members are routed through Lens callback declarations instead of being discarded.

- Split CodeView field lists are now reconstructed across continuation records.
- Large PDB structs, unions, and enums no longer lose members at field-list boundaries.

- PE/PDB union records now import supported overlapping members through the Types database.
- Union layouts reuse CodeView member offsets and declared sizes without guessing unsupported fields.

- PE/PDB struct records now import supported scalar and pointer members with their CodeView offsets.
- Incomplete or unsupported PDB layouts are skipped instead of producing partial types.

- PE/PDB enum records now import named CodeView members into the Types database.
- Recovered PDB enum values are available to pseudocode constant propagation.

- PDB no-return name matching in pseudocode is now exact and regression-tested.
- Decompiler tests cover the boundary between CodeView metadata and terminating callees.

- PDB-marked never-returning procedures now also terminate pseudocode call lifting.
- Decompiler control flow now agrees with PE analysis for CodeView no-return metadata.

- CodeView never-returning procedure flags now terminate PE control-flow analysis conservatively.
- PDB no-return metadata is preserved alongside imported symbols and prototypes.

- CodeView LF_BITFIELD records now retain their underlying scalar type in recovered PDB prototypes.
- Bitfield width and layout remain conservative until full PDB field-layout import is implemented.

- PDB primitive and pointer-indirected type decoding now has direct regression coverage.
- The deterministic suite now covers 57 cases across analysis, interchange, DWARF, and PDB paths.

- PDB prototype recovery now decodes inline CodeView primitive type indices for concrete parameter and return types.
- Primitive PDB signatures no longer fall back to `void` merely because their types are encoded below the TPI stream.

- PDB prototypes are now retained even when their symbol names were already known from PE exports.
- Debug type recovery is no longer coupled to whether PDB names add new function entries.

- PE/PDB procedure records now contribute conservative primitive/pointer prototypes to decompilation.
- Unsupported PDB type records remain skipped instead of generating guessed signatures.

- PDB ingestion now has a malformed-input regression guard before type-stream expansion.
- The deterministic test suite now covers 56 cases, including PE debug-symbol safety.

- PE analysis now imports procedure/public symbols from PDB module streams in addition to global symbols.
- Static and compiler-generated module procedures are available to function discovery when PDB data is present.

- PDB discovery now honors a valid embedded CodeView path before local executable-directory fallbacks.
- Malformed individual PDB symbol records no longer discard the rest of the symbol import.

- PE analysis now imports global procedure/public symbols from an adjacent CodeView PDB when available.
- PDB-backed function names are mapped through the executable image base before analysis begins.

- DWARF variadic callback signatures now retain their `...` parameter marker.
- Imported callback types preserve fixed parameters and variadic ABI shape together.

- Named DWARF callback parameters are retained in imported function-pointer signatures when available.
- Type recovery now preserves both callback shapes and analyst-useful parameter names.

- DWARF callback types now retain return and formal-parameter types in imported function-pointer fields.
- Typed callbacks no longer collapse to opaque `void *` declarations in the Types tool.

- Supported DWARF bitfields now import with their native storage offsets and widths.
- The Types tool can preserve compiler-emitted bitfield layouts instead of skipping those structs.

- Go runtime panic symbol matching now covers versioned panic and throw families without exact-name tables.
- No-return regression coverage includes bounds, slice, and goroutine-exit helpers.

- Go runtime.panic* and runtime.goexit symbol families are recognized as no-return functions.
- Version-specific compiler panic helpers now terminate analysis consistently.

- Go runtime panic/throw and additional Rust bounds-panic symbols are recognized as no-return functions.
- Call graphs and decompilation now terminate more accurately across Go and Rust binaries.

- ARM32 register-relative switch recovery now has a raw-binary regression fixture.
- The analyzer test suite now covers 55 deterministic cases across architecture and interchange paths.

- ARM32 table-base switch idioms now recover bounded targets from `add pc, #imm` plus indexed loads.
- Compiler-generated indirect branches through register-relative tables become real graph edges.

- AArch64 direct 32/64-bit pointer switch tables now recover bounded targets alongside offset tables.
- Common compiler-generated br-through-table cases become real graph edges and pseudocode cases.

- Lens JSON import now restores exported pointer-table entries as persistent native pointer definitions.
- Interchange preserves analyst-promoted pointer data across files and sessions.

- RISC-V, MIPS and PowerPC jump-table recognizers now participate in live indirect-branch analysis.
- Switch cases on these architectures can now become real graph edges and pseudocode cases.

- AArch64 SM4 round and key-schedule instructions now remain visible as named pseudocode intrinsics.
- Modern block-cipher operand groups are preserved alongside existing AES and SHA coverage.

- AArch64 SHA-3/SM3-style Boolean and rotate-combine instructions now remain visible as named pseudocode intrinsics.
- Modern cryptographic mix operations preserve their operand groups.

- AArch64 SHA-512 round and schedule instructions now remain visible as named pseudocode intrinsics.
- SHA-512 cryptographic operand groups are preserved alongside existing SHA-1/SHA-256 coverage.

- AVX-512 ternary-logic instructions now remain visible as named pseudocode intrinsics.
- Three-input Boolean operand groups are preserved for crypto and bit-manipulation code.

- x86/x64 VNNI and 4-way fused multiply-add dot-product families now remain visible as named pseudocode intrinsics.
- ML-oriented packed dot-product operand groups are preserved in decompiler output.

- AArch64 NEON pairwise-long and absolute-difference accumulation families now remain visible as named pseudocode intrinsics.
- Image/audio reduction kernels preserve their widening accumulation operands.

- AArch64 NEON numeric min/max and horizontal reduction families now remain visible as named pseudocode intrinsics.
- Vector aggregation operations preserve their operands instead of falling through to opaque generic handling.

- AArch64 NEON saturating rounded multiply-accumulate/subtract families now remain visible as named pseudocode intrinsics.
- Modern fixed-point codec and DSP operations preserve their operand groups.

- AArch64 NEON fixed-point saturating, rounded, and high-half multiply families now remain visible as named pseudocode intrinsics.
- Codec and DSP-oriented widening multiply-accumulate operations preserve their operand groups.

- README decompiler capability documentation now includes the latest AArch64 NEON reciprocal, complex, dot-product, and mask semantics.
- User-facing architecture coverage is synchronized with the shipped implementation.

- AArch64 NEON dot-product and widening multiply-accumulate families now remain visible as named pseudocode intrinsics.
- Common ML, image, and DSP vector accumulation operations no longer fall through to opaque generic handling.

- AArch64 NEON bit-select and mask-combine families now remain visible as named pseudocode intrinsics.
- Branchless vector mask operations no longer fall through to opaque generic handling.

- AArch64 NEON complex add and multiply families now remain visible as named pseudocode intrinsics.
- DSP-oriented complex vector operations no longer fall through to opaque generic handling.

- AArch64 NEON reciprocal and reciprocal-square-root estimate/refinement instructions now remain visible as named pseudocode intrinsics.
- Common vector math approximation steps no longer fall through to opaque generic handling.

- JSON name restoration now uses one shared importer path for functions, exports, import slots, vtables, and explicit names.
- Interchange parsing is covered by a deterministic regression test and avoids duplicated collection-specific logic.

- AVX-512 mask-register logical, move, shift, and inversion families now remain visible as named pseudocode intrinsics.
- Mask operand groups are preserved instead of disappearing into generic handling.

- Added a deterministic JSON interchange regression covering function, export, import-slot, vtable, and explicit name records.
- The repeatable test suite now has 54 passing tests.

- Common AVX2 high-half, multiply-add, and saturating multiply families now remain visible as named pseudocode intrinsics.
- Fixed-point and crypto-oriented packed multiply operand groups are preserved in decompiler output.

- Common AVX2 packed absolute-value and signed/unsigned min/max families now remain visible as named pseudocode intrinsics.
- Vector bounds and absolute-value operations preserve their operand groups in decompiler output.

- Common AVX2 packed logical, arithmetic, and variable shift families now remain visible as named pseudocode intrinsics.
- Vector lane shifts preserve their operand groups instead of falling through to opaque generic handling.

- AArch64 NEON floating/integer conversion and rounding families now remain visible as named pseudocode intrinsics.
- Common lane-width conversion and rounding operations no longer fall through to opaque generic handling.

- AVX2 packed widening, narrowing, saturation, and mask-extraction move families now remain visible as named pseudocode intrinsics.
- Sign/zero-extension lane conversions preserve their operand groups in decompiler output.

- AArch64 NEON floating/integer conversion and rounding families now remain visible as named pseudocode intrinsics.
- Common lane-width conversion and rounding operations no longer fall through to opaque generic handling.

- AVX2 integer permute and gather families now remain visible as named pseudocode intrinsics.
- Vector lane-index and memory-gather operand groups are preserved in decompiler output.

- Common x86/x64 packed integer and floating-point comparison families now remain visible as named pseudocode intrinsics.
- AVX comparison masks preserve their operand groups instead of falling through to opaque generic handling.

- Common x86/x64 packed integer add/subtract, bitwise, and multiply families now remain visible as named pseudocode intrinsics.
- AVX2 integer vector operations preserve their operand groups instead of falling through to opaque generic handling.

- Common AVX/SSE blend, shuffle, permute, and lane-reordering instructions now remain visible as named pseudocode intrinsics.
- Vector layout operations no longer fall through to opaque generic handling.

- Lens JSON import now restores exported import-slot and recovered-vtable names.
- Richer database round-trips preserve more of the analysis names shown by Lists and JSON export.

- AVX/FMA3 negated fused multiply-add/subtract families now remain visible as named pseudocode intrinsics.
- `vfnmadd*` and `vfnmsub*` operand groups are preserved in decompiler output.

- Common AVX/FMA3 packed and scalar fused multiply-add/subtract instructions now remain visible as named pseudocode intrinsics.
- FMA operand groups are preserved instead of falling through to opaque generic handling.

- Documentation now reports the current 32% weighted breadth estimate and the implemented heuristic metadata coverage accurately.
- README and roadmap limitations are synchronized with the current vtable/RTTI, Objective-C, and Swift analysis behavior.

- AArch64 NEON variable, rounded, and narrowing shift operations now remain visible as named pseudocode intrinsics.
- Common vector shift and rescale operations no longer disappear in generic lifting.

- AArch64 NEON widening, narrowing, and high-half vector operations now remain visible as named pseudocode intrinsics.
- Common lane-width conversion and rounded narrowing operations no longer disappear in generic lifting.

- AArch64 NEON integer and floating-point comparison families now remain visible as named pseudocode intrinsics.
- Vector comparison operations no longer disappear in generic lifting.

- AArch64 NEON pairwise/reduction instructions now remain visible as named pseudocode intrinsics.
- Saturating and halving vector add/subtract operations no longer disappear in generic lifting.

- AArch64 NEON table, zip, unzip, and transpose instructions now remain visible as named pseudocode intrinsics.
- Vector lane rearrangement operations no longer disappear when the generic lifter encounters them.

- AArch64 SHA-1 and SHA-256 round/schedule instructions now preserve named cryptographic semantics and operands.
- Common AArch64 hashing instructions remain visible in pseudocode.

- x86/x64 BMI1 `bextr` now preserves named bit-field extraction semantics and control operands.
- Common x86/x64 bit-field operations remain readable in pseudocode.

- x86/x64 BMI1 `blsi`, `blsr`, and `blsmsk` now preserve named low-bit isolation and mask semantics.
- Common x86/x64 bit-manipulation idioms remain readable in pseudocode.

- MIPS `rotr` and `rotrv` now preserve rotate-right semantics and operands.
- MIPS rotate idioms remain readable in pseudocode.

- RISC-V `clmul`, `clmulh`, and `clmulr` now preserve carry-less multiplication semantics.
- RISC-V cryptographic bitmanip operations remain named and readable in pseudocode.

- AArch64 `abs`, `sabd`, and `uabd` now preserve absolute and signed/unsigned absolute-difference semantics.
- AArch64 DSP-style difference operations remain readable in pseudocode.

- AArch64 signed and unsigned min/max operations now decompile as readable conditional selections.
- AArch64 bounds and comparison idioms preserve signedness in pseudocode.

- AArch64 AES round, inverse/mix, and PMULL operations now preserve named crypto semantics and operands.
- Common AArch64 cryptographic instructions remain visible in pseudocode.

- PowerPC `popcntw` and `popcntd` now decompile as named population-count operations.
- PowerPC bit-count semantics remain readable across 32-bit and 64-bit forms.

- MIPS `ext` and `ins` now preserve explicit bitfield extraction and insertion operands.
- MIPS bitfield operations remain readable in pseudocode instead of opaque intrinsics.

- MIPS `seb`, `seh`, and `wsbh` now preserve sign-extension and byte-shuffle semantics.
- Common MIPS endian and narrow-integer idioms remain readable in pseudocode.

- MIPS `clz` and `clo` now decompile as named count-leading-zero and count-leading-one operations.
- MIPS bit-count idioms remain readable in pseudocode.

- AArch64 CRC32 and CRC32C instructions now preserve named checksum semantics and operands.
- Common AArch64 checksum idioms remain readable in pseudocode.

- AArch64 `clz`, `cls`, `rbit`, and byte-reversal instructions now decompile as named operations.
- AArch64 bit and endian idioms remain readable instead of opaque generic calls.

- x86/x64 BMI2 `shlx`, `shrx`, and `sarx` now preserve variable-shift semantics in pseudocode.
- Signed and unsigned variable right shifts remain distinguishable in decompilation.

- RISC-V `bext`, `bdep`, `bcompress`, and `bdecompress` now preserve named bit extract/deposit semantics.
- RISC-V bitmanip data flow remains visible in pseudocode.

- RISC-V `rol`, `ror`, word rotate forms, and `rev8` now decompile as named rotate and byte-reverse operations.
- RISC-V bitmanip rotate semantics remain visible in pseudocode.

- x86/x64 `adcx` and `adox` now preserve named carry-chain arithmetic for multi-precision code.
- Carry-domain arithmetic remains visible instead of falling through to an opaque intrinsic.

- PowerPC `cntlzw` and `cntlzd` now decompile as named count-leading-zero operations.
- PowerPC bit-count semantics remain readable across 32-bit and 64-bit forms.

- RISC-V `andn`, `orn`, and `xnor` now decompile as explicit complement-and-combine expressions.
- RISC-V bit-manipulation extension semantics remain visible in pseudocode.

- RISC-V `clz`, `ctz`, and `cpop` now decompile as named bit-count operations, including word forms.
- RISC-V bit-manipulation idioms remain readable instead of falling through to opaque instructions.

- RISC-V `min`, `max`, `minu`, and `maxu` now decompile as signed or unsigned conditional selections.
- Common RISC-V bounds and comparison idioms remain readable in pseudocode.

- ARM/Thumb `usat` and `ssat` now preserve saturating arithmetic semantics with explicit value and limit operands.
- ARM/Thumb DSP-style saturation instructions no longer become opaque intrinsic calls.

- x86/x64 BMI2 `mulx` now preserves both low and high products from implicit RDX input.
- x86/x64 `rorx` now decompiles as a flag-independent rotate operation.

- PowerPC `isel` now preserves conditional selection operands in pseudocode.
- PowerPC conditional data flow remains visible through an explicit semantic helper.

- ARM/Thumb `clz`, `rev`, `rev16`, and `revsh` now decompile as named count-leading-zero and byte-reversal operations.
- Common ARM bit/byte idioms remain visible and readable instead of opaque intrinsic calls.

- MIPS `movz` and `movn` now decompile as conditional selections instead of opaque operations.
- MIPS register-dependent value flow is preserved in readable ternary expressions.

- ARM/Thumb `mla` and `mls` now lift to readable multiply-accumulate and multiply-subtract expressions.
- Common ARM arithmetic idioms no longer fall through to opaque intrinsic calls.

- PowerPC `mulhw`, `mulhwu`, `mulhd`, and `mulhdu` now preserve signed and unsigned high-half products in pseudocode.
- PowerPC wide multiplication is represented with explicit semantic helpers instead of an opaque instruction.

- RISC-V `mulh`, `mulhu`, and `mulhsu` now preserve signed and unsigned high-half product semantics in pseudocode.
- High-half multiplication is represented with named semantic helpers instead of an opaque unsupported instruction.

- MIPS signed and unsigned division now preserve quotient in LO and remainder in HI for `mflo`/`mfhi` consumers.
- MIPS division and multiply share explicit HI/LO data flow in pseudocode.

- MIPS `mult`, `multu`, `dmult`, and `dmultu` now preserve implicit HI/LO results through `mfhi` and `mflo`.
- MIPS wide multiply pseudocode no longer drops the architecture's hidden result pair.

- ARM/Thumb long multiply and accumulate instructions now preserve both low and high result registers in pseudocode.
- Long arithmetic is represented with explicit wide-value helpers instead of silently dropping the upper half.

- Stripped functions ending in an architectural stop/trap instruction are now conservatively inferred as no-return.
- Added regression coverage for trap-terminated x86-64 functions.

- ARM64 scaled switch-table offsets and halfword entries now honor big-endian binaries.
- The roadmap now records completed common switch-table support across x86, ARM, RISC-V, MIPS, and PowerPC while identifying remaining idioms for validation.

- Thumb indexed `ldr pc, [pc, index, lsl #2]` jump tables now recover bounded absolute targets.
- Recovered targets are validated against executable mappings and decoded instructions before becoming switch cases.

- Mach-O `LC_DATA_IN_CODE` ranges are excluded from executable discovery.
- Analysis notes record the number of embedded-data ranges recognized in Mach-O files.
- Decompiler types now survive call-result copy chains and explicit casts when the source type is unambiguous.
- Repeated assignments with conflicting or unknown types remain conservatively untyped.
- Release notes remain synchronized across Lens, GitHub Releases, and the public version history.
- The macOS release job now uses an explicit Apple Silicon runner and verbose bundle-build diagnostics.
- Decompiler type propagation now recognizes both internal and owned cast expressions.
- Dereferences of known pointer-returning calls and explicit pointer casts now render their pointee types.
- Copied pointer temporaries retain inferred pointee types in subsequent memory reads.
- Versioned `.lensproj` manifests can group multiple binaries and open the selected active file while keeping per-file annotations separate.
- File > Save Project creates or updates a `.lensproj` manifest from the current analysis session.
- File > Add File to Project appends another binary with duplicate detection and manifest persistence.
- Opening a project member keeps the workspace active and records that binary as the manifest’s active file.
- Relative project members now resolve from the `.lensproj` directory, making project files portable.
- Resolved absolute paths continue to match relative project members when switching files.
- Save Project now serializes members inside the project directory as relative paths while preserving external paths.
- Decompiler branch structuring now detects loop headers inside forward conditional regions instead of flattening them into simple `if` blocks.
- The Overview displays project members and opens them directly, including relative-path resolution.
- The active project indicator now resolves relative manifest paths correctly.

## Release cadence

Lens versions use `x.y.z`: major theme releases, monthly minor feature releases, and patch releases for fixes and quality-of-life improvements. The first full release, `1.0.0`, will be codenamed **Stokes**.
