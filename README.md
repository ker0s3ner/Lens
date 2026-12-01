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

Processor support includes x86/x64, ARM/Thumb, AArch64, RISC-V, MIPS, PowerPC, and initial eBPF support. Decoder, analysis, and pseudocode depth varies by architecture and instruction family. See [formats and current limits](https://ker0s3ner.github.io/Lens/docs.html#formats).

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

## Use Lens from Codex or Claude Code

Lens includes a local, read-only MCP server. It runs as a child process over stdio, analyzes the binary you pass on startup, and exposes tools for binary metadata, function listing, pseudocode, strings, and cross references. It does not open a port or require an AI API key; the CLI host uses its own signed-in account. Lens itself does not provide model access.

For the packaged macOS app, register a target binary with either CLI (replace both paths):

```sh
codex mcp add lens -- /Applications/Lens.app/Contents/MacOS/Lens mcp /path/to/program
claude mcp add lens -- /Applications/Lens.app/Contents/MacOS/Lens mcp /path/to/program
```

For a source checkout, use Cargo as the command instead:

```sh
codex mcp add lens -- cargo run --quiet --manifest-path /path/to/Lens/app/Cargo.toml -- mcp /path/to/program
claude mcp add lens -- cargo run --quiet --manifest-path /path/to/Lens/app/Cargo.toml -- mcp /path/to/program
```

Restart the CLI session after adding the server. Each server configuration analyzes one binary; use a different server name and target path to add another. MCP tools are read-only and pseudocode is heuristic, so verify inferred names and types against the disassembly.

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
