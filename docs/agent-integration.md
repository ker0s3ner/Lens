# Agent integration

## Use Lens from Codex or Claude Code

The **Chat** panel (Cmd+L) sits on the right side of the window. Messages sent to Claude Code or Codex from there are connected to the open program automatically: the assistant can look up code, move your view, and rename, comment and type things (Cmd+Z undoes). Replies render Markdown, tables and bar or line charts, and addresses are clickable. The setup below is only needed to use Lens from a CLI or desktop app outside Lens.

Lens includes a local MCP server. It runs as a child process over stdio, supports current stateless MCP clients and the legacy initialize handshake, analyzes the binary you pass on startup, and exposes tools for binary metadata, function/import/export and memory-segment listing (including known prototype signatures), recovered and user-defined type layouts, caller/callee graphs, disassembly, pseudocode, bounded memory and pointer reads, strings, and cross references. `lens_rename_function`, `lens_set_comment`, `lens_add_type`, `lens_apply_type`, `lens_set_variable_type`, and `lens_set_function_prototype` update only Lens's local per-binary annotations; they never modify executable bytes. Paged list/search tools return `results`, `total`, `offset`, `limit`, and `has_more`, so clients can continue until the full result is read. Pseudocode responses over 60,000 characters include an explicit truncation notice. Use `lens_get_pseudocode_lines` for paginated lines with recorded instruction addresses. Pass an address to `lens_goto` to navigate the live listing. Generated lines have no instruction address. It does not open a port or require an AI API key; the CLI host uses its own signed-in account. Sign in with `claude auth login` or `codex login`; Settings → Assistants → Test checks the CLI installation and sign-in; **Send test prompt** makes one short live request and may use your account usage. Lens also checks known ChatGPT/Codex app bundle locations on macOS, where the Codex CLI may be installed without being on the app's `PATH`. If Lens cannot find a CLI installed elsewhere, use **Choose…** beside its command to select the executable. Lens itself does not provide model access.

For the packaged macOS app, register Lens with either CLI. The agent can use `lens_list_windows` to discover existing windows, then `lens_open_binary` with the returned file and slice to reuse one. The same open tool launches Lens automatically for a new file.

```sh
codex mcp add lens -- "/Applications/Lens.app/Contents/MacOS/Lens" mcp
claude mcp add --transport stdio lens -- "/Applications/Lens.app/Contents/MacOS/Lens" mcp
```

For a source checkout, use Cargo as the command instead:

```sh
codex mcp add lens -- cargo run --quiet --manifest-path "/path/to/Lens/app/Cargo.toml" -- mcp
claude mcp add --transport stdio lens -- cargo run --quiet --manifest-path "/path/to/Lens/app/Cargo.toml" -- mcp
```

An external MCP session reuses and focuses an existing local Lens window for the selected binary and architecture slice when available. Otherwise it opens a window automatically. Windows opened by MCP remain connected after that server exits and can be reused by later sessions. The agent can use `lens_get_app_state`, `lens_goto`, and `lens_open_panel` to inspect and navigate that window. Use `lens_get_window_screenshot` to receive a PNG of the live Lens window as an MCP image. Use `lens_open_menu` to open a workspace menu, `lens_get_menu_items` to inspect available actions, and `lens_activate_menu_item` to activate an action by its returned name. Submenu names are included in paths. The current menu appears in `workspace.menu`. Use `lens_set_workspace` to set the sidebar, theme, outline and messages visibility. Read app state after the next frame to confirm the settings. Use `lens_close_panel` to close a panel. Editors require `allow_unapplied=true` to close because drafts may be lost. The agent can use `lens_open_binary` to analyze another local file and open its window. Use `lens_get_function_signature` for structured declared or inferred return and parameter types. Use `lens_list_tables` and `lens_get_table` to inspect recovered switch branches, virtual tables, and pointer tables. Table results are paginated and switch case values are included when known. Repeated opens reuse the current analysis when the canonical file path, size, modification time, slice and analysis annotations match. The existing window retains its navigation state. If the window closes, reading app state or current context, or requesting navigation, a panel, workspace changes or focus opens it again. Navigation and panel requests wait for the window to acknowledge acceptance. If a request times out, inspect the window state before retrying because the request may still be queued. Opening another binary disconnects that window from the session. Use `mcp /path/to/program --headless` when a window is unwanted. The embedded assistant reuses its existing window.

Confirm that the server appears with `codex mcp list` or `claude mcp list`, then start a new CLI session and ask it to open a local binary using `lens_open_binary`. A target path may still be supplied at startup for immediate analysis. Opening another binary switches the active MCP session. Analysis tools are read-only. Annotation tools update local Lens project notes. The `parameter_variables` entries from `lens_get_function_signature` provide parameter annotation identifiers and displayed names. Use `lens_get_function_variables` to list local declarations, their displayed names, annotation identifiers and type sources. The tool supports `offset` and `limit` and reports `total` and `has_more`. Use the returned `variable` identifier with the rename and type tools. Use `lens_set_variable_type` with a function address, pseudocode variable identifier, and C type to refine decompilation. An empty type restores inference. Use `lens_set_function_prototype` with a function start and a matching C declaration to correct a full signature. An empty declaration removes the user override. Pseudocode is heuristic, so verify inferred names and types against the disassembly.

Use `lens_search_command_palette` with a query to open the live palette and
retrieve matching commands and functions. Pass the returned query, index and
label to `lens_activate_command_palette_item` to run a result. The window
rejects results that no longer match and preserves other open editing dialogs.

Use `lens_step_listing` with a signed, nonzero `count` of up to 256
instructions to move through contiguous analyzed code in the live listing.
The cursor must be on an instruction boundary. Supply `expected_cursor` to
reject a stale selection. This navigates static analysis without executing code.

Open the prototypes panel with `lens_open_panel`, then use
`lens_prototype_editor` with `operation: "get"` to read its draft. Use
`set` with the current `expected_text` and replacement `text`, then
`apply` with the updated `expected_text` to validate and save. Invalid
declarations remain in the editor without being saved.

The Types panel supports the same workflow through `lens_type_editor`.
Use `get` to read the draft, `set` with `expected_text` and `text`, then
`add` with the current `expected_text` to validate and save the declaration.
Use `select` with `type_name`, then `apply` with the same name and a
hexadecimal `address` to apply the selected type in the live window.
The response includes the selected type and the type applied at that address.

Use `lens_dialog` with `operation: "get"` to inspect a Lens dialog. For text
dialogs, pass its kind with `set`, `submit` or `cancel` to edit the draft,
save or navigate, or discard the draft. Invalid submissions leave the dialog
open. Native file dialogs are outside the bridge. Set `LENS_WINDOW_LOG` to a
local file path to capture diagnostic output from MCP-launched windows.

When a pseudocode row has been clicked, window state includes its text, row, address and associated instruction when available in `selected_pseudocode`. Use `lens_get_pseudocode_rows` with optional `offset` and `limit` to inspect numbered rows and their selectability in the current function. The agent can select a zero-based C pseudocode row in the current function with `lens_select_pseudocode_row`. Pass the returned `function_address` as `expected_function` and the row's text as `expected_text` to reject stale selections. Rows include the compiler comment when shown in the window. Selecting a row switches the view to C. Use `lens_get_current_context` to read the current window selection and its
function pseudocode. Set `disassembly` to true for the first 32 instructions,
or `pseudocode` to false for selection state alone. Function details are
omitted when the cursor is outside a function. Set `cursor_details` to true
to include up to 16 mapped bytes and a page of references at the cursor,
including when viewing data.

Rows also include an `instruction` address when available. Use
`lens_goto_pseudocode_instruction` with the row number, `expected_function`
and `expected_text` to open the corresponding instruction in the listing.
The window rejects stale rows and rows without an analyzed instruction.

Use `lens_focus_window` to bring the connected window forward. The state
includes `history.can_go_back` and `history.can_go_forward`. Use
`lens_navigate_history` with `back` or `forward` to revisit a selection.
The panel tool also opens hex, patches, script, cross references, log and
assistant panels. Cross references use the current cursor address.

Use `lens_get_control_flow` with a function address to inspect basic blocks
and their outgoing edges. The response is paginated with `offset` and
`limit`. Indirect edges can be incomplete.

Run `python3 scripts/mcp-session-smoke.py --lens target/debug/lens` from the app directory to verify headless startup, opening a binary, and recovery after a failed open. Run `python3 scripts/mcp-launch-smoke.py --lens target/debug/lens` to verify automatic window launch and selection context.

