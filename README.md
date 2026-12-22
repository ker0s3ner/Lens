# Lens

A native reverse engineering workbench for disassembly, pseudocode, debugging and program analysis.

**2.0.0 — Cauchy** · [Website](https://ker0s3ner.github.io/Lens/) · [Documentation](https://ker0s3ner.github.io/Lens/docs.html) · [Release notes](RELEASE_NOTES.md)

## Get started

Download the Apple Silicon macOS app from [GitHub Releases](https://github.com/ker0s3ner/Lens/releases/latest), unzip it and move Lens.app to Applications. The app is ad hoc signed; macOS may ask you to confirm the first launch.

Open Lens and choose **File → Open**. Select a function to browse its listing or graph; press **F5** for pseudocode.

## Features

- Inspect Mach-O, ELF and PE files, or load raw code with Hex to Code.
- Navigate functions, strings, references, control flow and pseudocode.
- Recover and edit types, prototypes and annotations; import supported DWARF, PDB and BTF metadata.
- Debug supported programs with LLDB, inspect registers and memory, and review runtime observations.
- Use the command palette, Rhai scripts, exports and byte patches saved to a separate file.
- Connect Codex or Claude Code to the live workspace through local MCP. Agents can open files and interact with Lens panels and menus.

Architecture and decompiler coverage varies. Pseudocode and runtime indicators require analyst review. See the [user guide](https://ker0s3ner.github.io/Lens/docs.html) for limits.

## Connect an agent

With Lens installed in Applications:

~~~sh
codex mcp add lens -- "/Applications/Lens.app/Contents/MacOS/Lens" mcp
claude mcp add --transport stdio lens -- "/Applications/Lens.app/Contents/MacOS/Lens" mcp
~~~

See [agent integration](docs/agent-integration.md) for source installs, live workspace tools and headless mode.

## Build from source

Install stable Rust and the platform dependencies for eframe and Capstone.

~~~sh
cargo run --release
~~~

To package the Apple Silicon macOS app:

~~~sh
bash scripts/bundle-macos.sh
~~~

The bundle and archive are written to `dist/`. See the [release procedure](docs/release-process.md).

## Project status

The provisional source based IDA Pro feature coverage estimate is **61.92%**, or **3.08 percentage points** from the 65% target. This subjective estimate does not establish runtime equivalence or reliability.

<!-- parity-table:start -->
| Capability | Weight | Rating | Contribution |
| --- | ---: | ---: | ---: |
| Formats and processors | 20% | 38.0% | 7.60 |
| Static analysis and navigation | 20% | 68.5% | 13.70 |
| Decompiler and type recovery | 20% | 89.00% | 17.80 |
| Types and debug information | 10% | 63.0% | 6.30 |
| Debugging and tracing | 10% | 57.7% | 5.77 |
| Workflow and interchange | 10% | 68.0% | 6.80 |
| Reliability and scale | 10% | 39.5% | 3.95 |
| Total | 100% | 61.92% | 61.92 |
<!-- parity-table:end -->

See the [parity audit](docs/parity-audit.md), [decompilation corpus](benchmarks/decomp/README.md) and [roadmap](ROADMAP.md) for evidence and remaining gaps. Lens is independent and is not affiliated with Hex-Rays.

## Project resources

[Architecture](docs/architecture.md) · [Release notes](RELEASE_NOTES.md) · [Release procedure](docs/release-process.md)

Preferences and annotations are stored locally. Update checks contact GitHub; assistant requests go to the configured CLI. See [settings](https://ker0s3ner.github.io/Lens/docs.html#settings).
