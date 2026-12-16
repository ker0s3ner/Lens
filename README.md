# Lens

Lens is a desktop reverse-engineering workbench for inspecting native programs. It combines disassembly, control-flow views, C-like pseudocode, type and symbol editing, debugging, scripting, and malware-triage evidence in one application.

**Current release:** [1.1.2 — Stokes](https://github.com/ker0s3ner/Lens/releases/tag/v1.1.2). Download the [Apple Silicon app](https://github.com/ker0s3ner/Lens/releases/download/v1.1.2/Lens-macos-arm64.zip).

- [Download and full user guide](https://ker0s3ner.github.io/Lens/)
- [Detailed application documentation](https://ker0s3ner.github.io/Lens/docs.html)
- [What's new and complete release archive](https://ker0s3ner.github.io/Lens/releases.html)
- [Project roadmap](ROADMAP.md)
- [Architecture overview](https://github.com/ker0s3ner/Lens/blob/main/docs/architecture.md)
- [Release procedure](https://github.com/ker0s3ner/Lens/blob/main/docs/release-process.md)
- [In-app and GitHub release notes](RELEASE_NOTES.md)

## What Lens does

### Inspect and navigate

- Load ELF, PE, and Mach-O programs, including universal Mach-O files. Open raw bytes through the Hex to Code tool.
- Browse disassembly, function graphs, call graphs, pseudocode, raw bytes, program maps, and analysis overviews.
- Follow names, imports, strings, references, and function boundaries. Add bookmarks, comments, and analyst-defined names.
- Search listing text, symbols, strings, numeric values, or byte patterns.

### Recover program structure

- Find functions, strings, imports, exports, sections, pointer tables, switch tables, and common runtime metadata.
- Decompile supported functions into C-like pseudocode. Python, Rust, Go, and JavaScript renderers are also available.
- Apply C structs, unions, enums, function prototypes, and variable types to guide analysis.
- Import supported DWARF, CodeView/PDB, and BTF type and symbol information.
- Compare program versions and export listings, pseudocode, graphs, and analysis databases.

Processor support includes x86/x64, ARM/Thumb, AArch64, RISC-V, MIPS, PowerPC, SPARC V8/V9, IBM SystemZ 64, and initial eBPF support. Decoder, analysis, and pseudocode depth varies by architecture and instruction family. See [formats and current limits](https://ker0s3ner.github.io/Lens/docs.html#formats).

### Debug and triage behavior

- Run supported programs under the integrated debugger, inspect registers and memory, step, and set breakpoints or supported memory watchpoints. When the open executable is already running, **Find running copy** discovers processes with the matching executable name. On macOS, monitor a selected running copy without LLDB attach, or continuously sample a local LLDB target while it runs. Lens verifies the sampled image path, maps addresses through ASLR, accumulates bounded inclusive hits by known functions and frame addresses, marks sampled instruction addresses in the assembly listing, and summarizes adjacent same-image frames as sampled relationships. The view shows rolling 60-window sparklines for hot functions, sampled instruction addresses, per-thread function activity, observed frame relationships, up to 32 per-thread symbols from other loaded images in each window, and rolling per-symbol sparklines across retained windows; selecting an instruction entry opens that assembly row in disassembly. Cross-image stack relationships now prioritize adjacent sampled frames across the game/library boundary, with selected-window activity and rolling timelines; the parser recovers depth in `sample` hot paths marked with `!`, `:`, or `|`, and prioritizes edges touching the main image under the per-window cap. These remain statistical adjacency, not direct-call proof. Each window retains up to 32 sampled instruction addresses and 32 hot functions; a sample-window scrubber highlights the selected window’s PCs in the listing and can open them directly. The Call graph view shades functions by sampled activity in that selected window, without treating sampled stack adjacency as proof of direct calls. The function Graph view also shades active basic blocks and sampled instruction rows, with hit counts for each observed PC. Pseudocode highlights emitted statements only when they retain a machine-instruction address; declarations and generated lines are not attributed to samples. Lens saves the latest bounded profile for the exact executable path and file size and restores it when that binary is reopened; sampling remains stopped until resumed. Export retained function, frame, relationship, per-window external-image stack symbols, and report data as JSON. Unresolved `???` and `<unknown binary>` rows are omitted so named images stay visible; external-image rows remain symbol observations and are not mapped into Lens assembly views. Caller frames may point at return sites; samples are statistical activity evidence, not complete instruction coverage or an execution trace, and adjacent stack frames do not prove a direct call instruction.
- LLDB instruction stepping and stop tracing mark exact recorded PCs in the assembly listing with visit counts, shade matching rows in the function graph, and highlight pseudocode statements only when they retain that instruction address. These marks describe only instructions Lens explicitly stepped or PCs observed at debugger stops; they do not imply that every executed instruction was traced.
- Review watched API calls, arguments, results, trace steps, and selected bounded input/output captures.
- Inspect static capability clues such as imports, crypto constants, suspicious section entropy, and linked call sites.
- Review bounded dynamic sequences that correlate observed API calls, such as memory writes followed by execution control or security changes followed by process creation.

Static and dynamic malware indicators are analyst leads. API presence and event ordering alone do not prove that an operation succeeded or that a program is malicious. See [analysis and debugger documentation](https://ker0s3ner.github.io/Lens/docs.html#analysis).

### Extend and export

Lens includes a command palette, Rhai scripting and plugins, learned function signatures, byte patching, and user-configurable keys and fonts. Scripts read an analysis snapshot and can queue annotations and patches. Patching writes a separate output file; it does not overwrite the input.

## Quick start

1. Download the macOS Apple Silicon archive from [GitHub Releases](https://github.com/ker0s3ner/Lens/releases/latest).
2. Unzip it and move `Lens.app` to `/Applications` or `~/Applications`.
3. Open Lens, then drop a program into the window or choose **File → Open**. Press **Cmd+O** as a shortcut.
4. Start in Overview, choose a function from the sidebar, and press **F5** for pseudocode. Press **Space** to switch between listing and graph views.

## Command-line disassembly

Decode instructions from a program or raw binary at a chosen address. For raw code, select the architecture with `--arch` and set `--base` when the address is not zero. `--count` is bounded to 1–4096 instructions.

```sh
/Applications/Lens.app/Contents/MacOS/Lens --disasm 0x1000 --count 32 /path/to/program
/Applications/Lens.app/Contents/MacOS/Lens --arch ebpf --disasm 0 --count 8 /path/to/raw-ebpf.bin
/Applications/Lens.app/Contents/MacOS/Lens --arch m6809 --disasm 0x8000 --count 32 /path/to/firmware.bin
```

The M6809 mode decodes raw code and classifies common branch/call/return flow, and the decompiler models a GNU-style ABI for common loads/stores, indexed and indirect addressing, arithmetic, comparisons, transfers, stack frames, mask-ordered `PSHS`/`PULS`/`PSHU`/`PULU` register operations, and condition-code writes through `ANDCC`/`ORCC`. The ABI is heuristic because M6809 toolchains vary; ELF loading and full instruction/flag semantics are not implemented.

## Use Lens from Codex or Claude Code

The **Chat** panel (Cmd+L) sits on the right side of the window. Messages sent to Claude Code or Codex from there are connected to the open program automatically: the assistant can look up code, move your view, and rename, comment and type things (Cmd+Z undoes). Replies render Markdown, tables and bar or line charts, and addresses are clickable. The setup below is only needed to use Lens from a CLI or desktop app outside Lens.

Lens includes a local MCP server. It runs as a child process over stdio, supports current stateless MCP clients and the legacy initialize handshake, analyzes the binary you pass on startup, and exposes tools for binary metadata, function/import/export and memory-segment listing (including known prototype signatures), recovered and user-defined type layouts, caller/callee graphs, disassembly, pseudocode, bounded memory and pointer reads, strings, and cross references. `lens_rename_function`, `lens_set_comment`, `lens_add_type`, and `lens_apply_type` update only Lens's local per-binary annotations; they never modify executable bytes. Paged list/search tools return `results`, `total`, `offset`, `limit`, and `has_more`, so clients can continue until the full result is read. Pseudocode responses over 60,000 characters include an explicit truncation notice. It does not open a port or require an AI API key; the CLI host uses its own signed-in account. Sign in with `claude auth login` or `codex login`; Settings → Assistants → Test checks the CLI installation and sign-in; **Send test prompt** makes one short live request and may use your account usage. Lens also checks known ChatGPT/Codex app bundle locations on macOS, where the Codex CLI may be installed without being on the app's `PATH`. If Lens cannot find a CLI installed elsewhere, use **Choose…** beside its command to select the executable. Lens itself does not provide model access.

For the packaged macOS app, register a target binary with either CLI (replace both paths):

```sh
codex mcp add lens -- "/Applications/Lens.app/Contents/MacOS/Lens" mcp "/path/to/program"
claude mcp add --transport stdio lens -- "/Applications/Lens.app/Contents/MacOS/Lens" mcp "/path/to/program"
```

For a source checkout, use Cargo as the command instead:

```sh
codex mcp add lens -- cargo run --quiet --manifest-path "/path/to/Lens/app/Cargo.toml" -- mcp "/path/to/program"
claude mcp add --transport stdio lens -- cargo run --quiet --manifest-path "/path/to/Lens/app/Cargo.toml" -- mcp "/path/to/program"
```

Confirm that the server appears with `codex mcp list` or `claude mcp list`, then start a new CLI session and ask it to call `lens_get_binary_info`. Codex CLI shares its MCP configuration with the Codex desktop app. Each server configuration analyzes one binary; use a different server name and target path to add another. Analysis tools are read-only; rename/comment tools update the local Lens project notes. Pseudocode is heuristic, so verify inferred names and types against the disassembly.

The app is ad-hoc signed and not notarized. macOS may ask you to confirm the first launch. Keep Lens in a folder you can write to if you want to install updates from inside the app.

## Updates and release notes

Lens checks GitHub Releases at startup when automatic checks are enabled. You can also check from the Tools menu. When a new version starts for the first time, Lens opens a release overlay with **New**, **Fixed**, and **Removed** sections. Dismissing the overlay records that version in `prefs.json`; choosing **Help → What’s New** opens it again.

Each release's sections come from the matching heading in [`RELEASE_NOTES.md`](RELEASE_NOTES.md). Keep all three headings in every entry, even when a section has no items. The same entry feeds the GitHub release body, the app overlay, and the [release archive](https://ker0s3ner.github.io/Lens/releases.html).

Versions use `x.y.z`: `x` marks a major release and its mathematical codename, `y` marks a substantial monthly feature release, and `z` marks fixes and quality-of-life changes. The 1.0 series uses the codename **Stokes**.

## Data and privacy

Lens stores preferences and per-program notes on your computer. Names, comments, bookmarks, types, patches, and related annotations are keyed by the analyzed file. The app contacts GitHub to check for releases and download an update you request. Assistant prompts and pseudocode go to the command you configure in Settings.

See [Settings and data locations](https://ker0s3ner.github.io/Lens/docs.html#settings) for platform paths and stored files.

## Build from source

Requirements: Rust stable, Cargo, and platform dependencies required by `eframe` and `capstone`.

```sh
cargo run --release
cargo test --locked
```

The packaged release currently targets Apple Silicon macOS. GitHub Actions runs unit tests, the analysis smoke corpus, deterministic golden analysis, version checks, and app packaging. To create a release, update `Cargo.toml`, `Cargo.lock`, release notes, and the Pages archive together; push the version tag only after the candidate workflow passes. See [release procedure](docs/release-process.md).

## Project status

Lens is an independent reverse-engineering tool and is not affiliated with Hex-Rays. The last complete source-based IDA Pro feature estimate is **55.4%** through 1.1.0 (approximate 51.4–59.4% uncertainty range); later releases have not been re-audited. This manual estimate describes feature coverage, not runtime equivalence, reliability, or performance.

The largest gaps remain processor breadth, mature type reconstruction, decompiler coverage, debugging across platforms, and validation against a broad real-binary corpus. The [roadmap](ROADMAP.md) tracks those gaps and the evidence behind the estimate.

## Contributing

Keep user-facing changes and release notes together. For each release, update the version, add **New**, **Fixed**, and **Removed** sections, add the release to the Pages archive, and describe any format or platform limits. Keep malware indicators explainable and label heuristic correlations as heuristics.
