# Lens

Lens is a desktop reverse-engineering workbench for inspecting native programs. It combines disassembly, control-flow views, C-like pseudocode, type and symbol editing, debugging, scripting, and malware-triage evidence in one application.

**Current release:** [1.0.0 — Stokes](https://github.com/ker0s3ner/Lens/releases/tag/v1.0.0). GitHub Actions run [46364078176](https://github.com/ker0s3ner/Lens/actions/runs/46364078176) passed and published the [Apple Silicon app](https://github.com/ker0s3ner/Lens/releases/download/v1.0.0/Lens-macos-arm64.zip) (SHA-256 `9821ca0ca1a25e7bf175010218700fd772c70885f924c8f84407bdc236e5998b`).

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

- Run supported programs under the integrated debugger, inspect registers and memory, step, and set breakpoints or supported memory watchpoints.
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

Lens includes a local, read-only MCP server. It runs as a child process over stdio, supports current stateless MCP clients and the legacy initialize handshake, analyzes the binary you pass on startup, and exposes tools for binary metadata, function/import/export and memory-segment listing (including known prototype signatures), recovered and user-defined type layouts, caller/callee graphs, disassembly, pseudocode, bounded memory and pointer reads, strings, and cross references. Paged list/search tools return `results`, `total`, `offset`, `limit`, and `has_more`, so clients can continue until the full result is read. Pseudocode responses over 60,000 characters include an explicit truncation notice. It does not open a port or require an AI API key; the CLI host uses its own signed-in account. Sign in with `claude auth login` or `codex login`; Settings → Assistants → Test checks the CLI installation and sign-in; **Send test prompt** makes one short live request and may use your account usage. Lens also checks known ChatGPT/Codex app bundle locations on macOS, where the Codex CLI may be installed without being on the app's `PATH`. If Lens cannot find a CLI installed elsewhere, use **Choose…** beside its command to select the executable. Lens itself does not provide model access.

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

Confirm that the server appears with `codex mcp list` or `claude mcp list`, then start a new CLI session and ask it to call `lens_get_binary_info`. Codex CLI shares its MCP configuration with the Codex desktop app. Each server configuration analyzes one binary; use a different server name and target path to add another. MCP tools are read-only and pseudocode is heuristic, so verify inferred names and types against the disassembly.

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

Lens is an independent reverse-engineering tool and is not affiliated with Hex-Rays. The last full source-based IDA Pro feature estimate was **50.3% through 0.6.561**, with an approximate 46.8–53.8% uncertainty range. Version 1.0.0 includes later features that have not yet received a separate parity audit. This estimate describes feature coverage, not runtime equivalence, reliability, or performance.

The largest gaps remain processor breadth, mature type reconstruction, decompiler coverage, debugging across platforms, and validation against a broad real-binary corpus. The [roadmap](ROADMAP.md) tracks those gaps and the evidence behind the estimate.

## Contributing

Keep user-facing changes and release notes together. For each release, update the version, add **New**, **Fixed**, and **Removed** sections, add the release to the Pages archive, and describe any format or platform limits. Keep malware indicators explainable and label heuristic correlations as heuristics.
