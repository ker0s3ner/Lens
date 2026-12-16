# Lens architecture

This page describes how Lens moves from a program file to an analyst-facing view. It is a guide to the current source layout, not a guarantee that every file format or processor receives the same analysis depth.

## Analysis flow

1. **Load the input.** `src/loader.rs` parses supported ELF, PE, Mach-O, and raw-code inputs. A `Binary` holds architecture metadata, segments, symbols, imports, debug information, and file-backed data. Large zero-filled ranges remain virtual instead of allocating their full size.
2. **Build the analysis.** `src/analysis.rs` decodes supported instructions, discovers functions and data, builds control-flow graphs, and records references. Architecture-specific semantics come from the available decoder and lifting paths.
3. **Enrich symbols and types.** `src/dwarf.rs`, `src/pdb.rs`, `src/btf.rs`, and `src/protos.rs` import supported debug types, local variables, API prototypes, and helper signatures. User annotations add names, comments, types, bookmarks, data definitions, and patches.
4. **Create views.** `src/views.rs`, `src/graph.rs`, `src/decomp.rs`, and `src/ida.rs` power listing, pseudocode, control-flow and call graphs, maps, and cross-reference lists. `src/detect.rs` produces explainable static findings.
5. **Review behavior.** `src/debugger.rs` and `src/native_session.rs` collect supported runtime stops and watched API events. `src/detect.rs` and the debugger trace code correlate selected observations within explicit limits.
6. **Persist analyst work.** `src/store.rs` writes preferences and per-program annotations to the user's application data directory. Release-note dismissal is a user preference and survives app replacement during updates.

## Modules

| Area | Main source files | Responsibility |
| --- | --- | --- |
| Input and architecture | `loader.rs`, `multiarch.rs`, `source.rs` | Parse files, map sections, decode selected architectures, share file-backed bytes |
| Analysis and triage | `analysis.rs`, `detect.rs`, `findcrypt.rs`, `sigs.rs` | Functions, references, strings, static clues, signatures |
| Types and debug info | `types.rs`, `dwarf.rs`, `pdb.rs`, `btf.rs`, `protos.rs` | C declarations, imported metadata, ABI and API signatures |
| Views and pseudocode | `views.rs`, `graph.rs`, `decomp.rs`, `code.rs` | Listing, graphs, navigation, formatting, pseudocode |
| Debugging | `debugger.rs`, `native_session.rs` | LLDB sessions, breakpoints, stepping, watched calls, trace evidence, and macOS live stack samples |
| User workflow | `app.rs`, `panels.rs`, `dialogs.rs`, `menubar.rs`, `settings.rs` | App state, windows, commands, settings, dialogs |
| Persistence and automation | `store.rs`, `script.rs`, `custom.rs` | Preferences, annotations, Rhai scripts, plugins, integrations |
| Updates | `updater.rs`, `RELEASE_NOTES.md` | GitHub release checks, macOS package updates, versioned change sections |

## Release-note flow

`src/updater.rs` embeds `RELEASE_NOTES.md` at compile time, finds the heading matching `CARGO_PKG_VERSION`, and parses its New, Fixed, and Removed lists. `src/app.rs` compares that version with `last_seen_release` in preferences. The app displays the overlay when the versions differ and records the version after the user closes the overlay. The Help → What’s New command opens the same content later.

GitHub Actions extracts the matching version section for the GitHub release body. The static Pages archive links to a version-specific page. Keep all three outputs synchronized when preparing a release.

## Runtime triage limits

Lens reports observed evidence: imports, call sites, watched arguments, trace steps, and bounded event sequences. On macOS, the analyst can sample a selected matching process without LLDB attach, or repeatedly capture one-second thread-stack samples from a local target launched or attached by Lens while LLDB leaves it running. Lens checks the report image path against the open Mach-O file, translates sampled frame addresses through the reported load address and ASLR slide, accumulates bounded inclusive hits by known functions and frame addresses, and retains a rolling 60-window activity history with sparklines for the hottest functions, up to 32 sampled instruction addresses per window, up to 32 hot functions and thread-attributed function hits per window, the five busiest adjacent-frame relationships, and up to 32 per-thread symbols from other loaded images in each window. Cross-image stack relationships prioritize adjacent sampled frames across the game/library boundary, with selected-window activity and rolling timelines; the parser recovers depth in `sample` hot paths marked with `!`, `:`, or `|`, and prioritizes edges touching the main image under the per-window cap. These remain statistical adjacency, not direct-call proof. Unresolved `???` and `<unknown binary>` rows are omitted; named external-image rows remain symbol observations rather than mapped assembly, and the busiest image/symbol pairs get activity sparklines across retained windows. Instruction timeline entries navigate to the corresponding disassembly rows. A sample-window scrubber selects one retained window and highlights its mapped PCs in the listing; the Call graph view shades functions by inclusive sampled hits from that same window, and the function Graph view shades blocks and sampled instruction rows and shows the hit count for each observed PC, and pseudocode highlights emitted statements only when a machine-instruction address is preserved. Generated declarations remain unmarked. Caller frames may point at return sites. These are statistical stack observations, not instruction coverage or a complete instruction trace. A sequence records temporal proximity. It cannot infer that two calls affected the same object, that an API returned success, or that a program has malicious intent unless the relevant evidence is separately available and checked.

The latest bounded live-sample profile is stored under `live-profiles/`, keyed and validated by executable path and file size. Lens restores the profile when reopening that executable but does not restore a PID or resume sampling automatically. Sampled PCs also appear as heat marks on matching instruction rows; per-thread labels from `sample` reports are retained for the bounded activity timeline; the hottest retained PCs show a 16-window activity sparkline directly in the listing. The sample call graph contributes adjacent same-image frame relationships only when tree depth is unambiguous; per-window instruction and edge hits feed retained timelines that navigate to disassembly. These are statistical stack observations, not exhaustive execution coverage or proof of a direct call instruction.

When LLDB instruction stepping or stop tracing records a PC, the assembly listing shows a separate exact-trace visit count, the function graph shades matching instruction rows and blocks, and pseudocode highlights statements only when they retain that instruction address. This count covers recorded step/stop PCs only; it is not complete instruction coverage while a process runs.

Sequence windows and captured buffers have fixed limits. See the versioned release notes and roadmap for limits added by each feature.

## Persistence

Preferences live in `prefs.json`; annotations live in per-file records under `notes/`. Projects can group files, but annotations remain associated with their input files. Release dismissal uses the preference field `last_seen_release`, not a project database, so opening another binary does not show the same version overlay again.
