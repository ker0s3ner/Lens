"""Verify that MCP opens a connected Lens window and can navigate it."""
import argparse
import base64
import json
import os
import shutil
import subprocess
import struct
import tempfile
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--binary", type=Path, default=Path("/bin/echo"))
    parser.add_argument("--capture", type=Path, help="Save the live workspace menu screenshot")
    args = parser.parse_args()
    lens, binary = str(args.lens.resolve()), str(args.binary.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-launch-smoke-") as home:
        env = dict(os.environ, HOME=home, USERPROFILE=home, XDG_CONFIG_HOME=home, APPDATA=home, TMPDIR=home)
        analysis = json.loads(subprocess.check_output([lens, binary, "--json"], env=env, text=True))
        address = next(f["start"] for f in analysis["function_records"] if f.get("kind") != "Import")
        server = subprocess.Popen([lens, "mcp"], env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        children = []
        try:
            def request(i, name, arguments, expect_error=False):
                message = {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}}
                server.stdin.write(json.dumps(message) + "\n")
                server.stdin.flush()
                response = json.loads(server.stdout.readline())["result"]
                assert response["isError"] == expect_error, response
                if expect_error:
                    return response
                return json.loads(response["content"][0]["text"])

            assert request(200, "lens_list_windows", {})["windows"] == []
            opened = request(1, "lens_open_binary", {"path": binary})
            assert opened["window_requested"], opened
            processes = subprocess.check_output(["ps", "-axo", "pid=,ppid="], text=True)
            children = [int(pid) for pid, parent in (line.split() for line in processes.splitlines())
                        if int(parent) == server.pid]
            state = request(2, "lens_get_app_state", {})
            assert state["connected"] and state["file"] == binary, state
            windows = request(201, "lens_list_windows", {})["windows"]
            assert any(Path(w["file"]).resolve() == Path(binary).resolve()
                       and w["pid"] == state["window_pid"] for w in windows), windows
            dialog = request(69, "lens_dialog", {"operation": "get"})
            assert dialog["kind"] == "none", dialog
            request(120, "lens_activate_menu_item", {"menu": "File", "item": "Open…"})
            dialog = request(121, "lens_dialog", {"operation": "get"})
            assert dialog["kind"] == "open_file" and "entries" in dialog, dialog
            request(122, "lens_dialog", {"operation": "set", "kind": "open_file", "text": home})
            request(123, "lens_dialog", {"operation": "submit", "kind": "open_file"})
            dialog = request(124, "lens_dialog", {"operation": "get"})
            assert Path(dialog["directory"]).resolve() == Path(home).resolve(), dialog
            request(125, "lens_dialog", {"operation": "set", "kind": "open_file", "text": "missing-file"})
            request(126, "lens_dialog", {"operation": "submit", "kind": "open_file"}, expect_error=True)
            assert request(127, "lens_dialog", {"operation": "get"})["kind"] == "open_file"
            request(128, "lens_dialog", {"operation": "cancel", "kind": "open_file"})
            request(140, "lens_activate_menu_item", {"menu": "File", "item": "Save project…"})
            dialog = request(141, "lens_dialog", {"operation": "get"})
            assert dialog["kind"] == "save_file" and "entries" in dialog, dialog
            project = Path(home) / "smoke.lensproj"
            project.write_text("existing", encoding="utf-8")
            request(142, "lens_dialog", {"operation": "set", "kind": "save_file", "text": str(project)})
            request(143, "lens_dialog", {"operation": "submit", "kind": "save_file"}, expect_error=True)
            assert project.read_text(encoding="utf-8") == "existing"
            request(144, "lens_dialog", {"operation": "submit", "kind": "save_file", "overwrite": True})
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and project.read_text(encoding="utf-8") == "existing":
                time.sleep(0.1)
            assert json.loads(project.read_text(encoding="utf-8"))["files"], project
            request(145, "lens_activate_menu_item", {"menu": "File", "item": "Add file to project…"})
            assert request(146, "lens_dialog", {"operation": "get"})["kind"] == "add_project_file"
            request(147, "lens_dialog", {"operation": "cancel", "kind": "add_project_file"})
            request(148, "lens_activate_menu_item", {"menu": "File", "item": "Export / Names and notes…"})
            assert request(149, "lens_dialog", {"operation": "get"})["kind"] == "save_file"
            notes = Path(home) / "smoke-notes.json"
            request(150, "lens_dialog", {"operation": "set", "kind": "save_file", "text": str(notes)})
            request(151, "lens_dialog", {"operation": "submit", "kind": "save_file"})
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not notes.exists():
                time.sleep(0.1)
            assert notes.exists() and isinstance(json.loads(notes.read_text(encoding="utf-8")), dict)
            request(152, "lens_activate_menu_item", {"menu": "File", "item": "Import names and notes…"})
            assert request(153, "lens_dialog", {"operation": "get"})["kind"] == "import_file"
            request(154, "lens_dialog", {"operation": "set", "kind": "import_file", "text": str(notes)})
            request(155, "lens_dialog", {"operation": "submit", "kind": "import_file"})
            assert request(156, "lens_dialog", {"operation": "get"})["kind"] == "none"
            request(157, "lens_activate_menu_item", {"menu": "Analysis", "item": "Compare programs…"})
            assert request(158, "lens_dialog", {"operation": "get"})["kind"] == "diff_file"
            request(159, "lens_dialog", {"operation": "cancel", "kind": "diff_file"})
            palette = request(160, "lens_search_command_palette", {"query": "Open raw binary"})
            raw = next(item for item in palette["items"] if item["label"] == "Open raw binary…")
            request(161, "lens_activate_command_palette_item",
                    {"query": palette["query"], "index": raw["index"], "label": raw["label"]})
            assert request(162, "lens_dialog", {"operation": "get"})["kind"] == "raw_file"
            raw_file = Path(home) / "probe.bin"
            raw_file.write_bytes(bytes.fromhex("90 c3"))
            request(163, "lens_dialog", {"operation": "set", "kind": "raw_file", "text": str(raw_file)})
            request(164, "lens_dialog", {"operation": "submit", "kind": "raw_file"})
            assert request(165, "lens_dialog", {"operation": "get"})["kind"] == "none"
            request(166, "lens_close_panel", {"panel": "hex", "allow_unapplied": True})
            request(167, "lens_compare_programs", {"operation": "start", "path": str(raw_file) + ".missing"}, expect_error=True)
            comparison = request(168, "lens_compare_programs", {"operation": "start", "path": binary})
            assert comparison["state"] in ("running", "complete"), comparison
            request(169, "lens_close_panel", {"panel": "compare"})
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                comparison = request(170, "lens_compare_programs", {"operation": "get", "limit": 2})
                if comparison["state"] != "running":
                    break
                time.sleep(0.1)
            assert comparison["state"] == "complete" and comparison["total"] > 0, comparison
            assert len(comparison["rows"]) <= 2 and not comparison["open"], comparison
            page = request(171, "lens_compare_programs", {"operation": "get", "offset": 1, "limit": 1})
            assert len(page["rows"]) == 1, page
            request(172, "lens_open_panel", {"panel": "compare"})
            request(173, "lens_close_panel", {"panel": "compare"})
            name = next(f["name"] for f in analysis["function_records"] if f.get("kind") != "Import")
            search = request(80, "lens_workspace_search",
                             {"operation": "run", "mode": "names", "scope": "program", "query": name})
            assert search["open"] and search["results"], search
            row = search["results"][0]
            request(81, "lens_workspace_search", {"operation": "select", "index": row["index"],
                    "expected_query": "stale", "expected_address": row["address"]}, expect_error=True)
            request(82, "lens_workspace_search", {"operation": "select", "index": row["index"],
                    "expected_query": search["result_query"], "expected_address": row["address"]})
            assert int(request(83, "lens_get_app_state", {})["cursor"], 16) == int(row["address"], 16)
            request(84, "lens_close_panel", {"panel": "search"})
            blocks = analysis["block_records"]
            starts = {(block["function"], block["start"]) for block in blocks}
            branch = next(block for block in blocks if block["successors"] and
                          any((block["function"], edge["target"]) in starts and edge["target"] != block["start"]
                              for edge in block["successors"]))
            request(110, "lens_goto", {"address": hex(branch["start"]), "view": "graph"})
            flow = request(111, "lens_control_flow", {"operation": "get"})
            assert int(flow["block"], 16) == branch["start"], flow
            target = next(edge["target"] for edge in branch["successors"]
                          if (branch["function"], edge["target"]) in starts and edge["target"] != branch["start"])
            request(112, "lens_control_flow", {"operation": "follow", "expected_block": "0x0",
                    "target": hex(target)}, expect_error=True)
            request(113, "lens_control_flow", {"operation": "follow", "expected_block": flow["block"],
                    "target": "0x0"}, expect_error=True)
            request(114, "lens_control_flow", {"operation": "follow", "expected_block": flow["block"],
                    "target": hex(target)})
            state = request(115, "lens_get_app_state", {})
            assert int(state["cursor"], 16) == target and state["view"] == "Graph", state
            request(85, "lens_goto", {"address": hex(address), "view": "graph"})
            debugger = request(70, "lens_get_debugger_state", {})
            assert debugger["sessions"] == [], debugger
            request(71, "lens_control_debugger", {"backend": "native", "pid": 1, "operation": "pause"},
                    expect_error=True)
            request(72, "lens_control_debugger", {"backend": "native", "pid": 1, "operation": "step", "count": 1001},
                    expect_error=True)
            assert state.get("selected_pseudocode") is None, state
            for menu in ("File", "Edit", "View", "Analysis", "Navigate", "Assistant", "Help"):
                request(20, "lens_open_menu", {"menu": menu})
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    state = request(21, "lens_get_app_state", {})
                    if state["workspace"]["menu"] == menu:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(("Menu did not open", menu, state))
                menu_items = request(19, "lens_get_menu_items", {"menu": menu})["items"]
                names = [item["name"] for item in menu_items]
                assert names and len(names) == len(set(names)), (menu, names)
                assert all(isinstance(item["enabled"], bool) and "selected" in item
                           for item in menu_items), (menu, menu_items)
                if menu == "Navigate":
                    shortcuts = {item["name"]: item["shortcut"] for item in menu_items}
                    assert shortcuts["Sidebar / Functions"] == "Shift+F3", shortcuts
                    assert shortcuts["Sidebar / Strings"] == "Shift+F12", shortcuts
                    assert shortcuts["Sidebar / Sections"] == "Shift+F7", shortcuts
            for menu, submenu in (("File", "Export"), ("Navigate", "Annotate"),
                                  ("Navigate", "Define"), ("Navigate", "Sidebar"),
                                  ("Analysis", "Plugins"), ("Assistant", "Ask about this function")):
                request(20, "lens_open_menu", {"menu": menu, "submenu": submenu})
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    workspace = request(21, "lens_get_app_state", {})["workspace"]
                    if workspace["menu"] == menu and workspace["submenu"] == submenu:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(("Submenu did not open", menu, submenu, workspace))
            original_view = request(109, "lens_get_app_state", {})["view"]
            request(109, "lens_focus_menu_item", {"menu": "View", "item": "missing"}, expect_error=True)
            for menu, item in (("View", "Hex"), ("Navigate", "Sidebar / Strings"),
                               ("File", "Export / Pseudocode…")):
                request(110, "lens_focus_menu_item", {"menu": menu, "item": item})
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    workspace = request(111, "lens_get_app_state", {})["workspace"]
                    if workspace["focused_item"] == [menu, item]:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(("Menu item did not receive focus", menu, item, workspace))
                assert request(112, "lens_get_app_state", {})["view"] == original_view
            time.sleep(0.5)  # Allow the menu opening animation to settle.
            screenshot_request = {"jsonrpc": "2.0", "id": 100, "method": "tools/call",
                                 "params": {"name": "lens_get_window_screenshot", "arguments": {}}}
            server.stdin.write(json.dumps(screenshot_request) + "\n")
            server.stdin.flush()
            screenshot = json.loads(server.stdout.readline())["result"]
            assert not screenshot["isError"], screenshot
            image = screenshot["content"][0]
            assert image["type"] == "image" and image["mimeType"] == "image/png", image["type"]
            png = base64.b64decode(image["data"], validate=True)
            if args.capture:
                args.capture.write_bytes(png)
            assert png[:8] == b"\x89PNG\r\n\x1a\n" and png[12:16] == b"IHDR"
            assert min(struct.unpack(">II", png[16:24])) >= 100, "empty window capture"
            request(101, "lens_close_menu", {})
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                workspace = request(102, "lens_get_app_state", {})["workspace"]
                if workspace["menu"] is None and workspace["submenu"] is None:
                    break
                time.sleep(0.1)
            else:
                raise AssertionError(("Menu did not close", workspace))
            request(103, "lens_close_menu", {})  # Closing an already closed menu is harmless.
            items = request(22, "lens_get_menu_items", {"menu": "View"})["items"]
            assert any(item["name"] == "Hex" and item["enabled"] and "selected" in item
                       and "shortcut" in item for item in items), items
            assert sum(item["selected"] for item in items if item["name"] in
                       ("Listing / Graph", "Pseudocode", "Hex", "Call graph", "Function map", "Overview")) == 1, items
            assistant_items = request(28, "lens_get_menu_items", {"menu": "Assistant"})["items"]
            assert any(item["name"] == "Assistant panel…" and item["shortcut"]
                       for item in assistant_items), assistant_items
            assert any(item["name"].startswith("Ask about this function / ")
                       for item in assistant_items), assistant_items
            assistant_names = [item["name"] for item in assistant_items]
            assert assistant_names[0] == "Assistant panel…" and assistant_names[-1] == "Assistant settings…", assistant_names
            file_items = request(25, "lens_get_menu_items", {"menu": "File"})["items"]
            assert any(item["name"] == "Export / Pseudocode…" and item["enabled"] for item in file_items), file_items
            assert any(item["name"] == "Import names and notes…" for item in file_items), file_items
            nav_items = request(26, "lens_get_menu_items", {"menu": "Navigate"})["items"]
            assert any(item["name"] == "Define / Pointer table" for item in nav_items), nav_items
            assert any(item["name"] == "Annotate / Rename…" for item in nav_items), nav_items
            request(27, "lens_activate_menu_item", {"menu": "Navigate", "item": "Sidebar / Strings"})
            sidebar_items = request(87, "lens_get_menu_items", {"menu": "Navigate"})["items"]
            selected = [item["name"] for item in sidebar_items if item["name"].startswith("Sidebar / ") and item["selected"]]
            assert selected == ["Sidebar / Strings"], selected
            request(88, "lens_activate_menu_item", {"menu": "Navigate", "item": "Sidebar / Functions"})
            request(40, "lens_open_panel", {"panel": "prototypes"})
            original = request(41, "lens_prototype_editor", {"operation": "get"})["text"]
            invalid = "invalid declaration;"
            request(42, "lens_prototype_editor", {"operation": "set", "expected_text": original, "text": invalid})
            request(43, "lens_prototype_editor", {"operation": "apply", "expected_text": invalid}, expect_error=True)
            request(44, "lens_prototype_editor", {"operation": "set", "expected_text": original, "text": ""}, expect_error=True)
            draft = "int lens_test_prototype(int value);"
            request(45, "lens_prototype_editor", {"operation": "set", "expected_text": invalid, "text": draft})
            request(46, "lens_prototype_editor", {"operation": "apply", "expected_text": draft})
            request(47, "lens_prototype_editor", {"operation": "set", "expected_text": draft, "text": original})
            request(48, "lens_prototype_editor", {"operation": "apply", "expected_text": original})
            request(51, "lens_open_panel", {"panel": "types"})
            type_draft = request(52, "lens_type_editor", {"operation": "get"})["text"]
            invalid_type = "struct Broken {"
            request(53, "lens_type_editor",
                    {"operation": "set", "expected_text": type_draft, "text": invalid_type})
            request(54, "lens_type_editor", {"operation": "add", "expected_text": invalid_type}, expect_error=True)
            declaration = "struct LensSmokeType { uint32_t count; uint64_t value; };"
            request(55, "lens_type_editor",
                    {"operation": "set", "expected_text": invalid_type, "text": declaration})
            request(56, "lens_type_editor",
                    {"operation": "set", "expected_text": invalid_type, "text": ""}, expect_error=True)
            added = request(57, "lens_type_editor", {"operation": "add", "expected_text": declaration})
            assert added["added"] == "LensSmokeType" and added["text"] == "", added
            types = request(58, "lens_list_types", {"query": "LensSmokeType"})
            assert types["total"] == 1, types
            data_address = next(segment["start"] for segment in analysis["segment_records"]
                                if not segment["executable"] and segment["file_bytes"] >= 16)
            request(59, "lens_type_editor", {"operation": "select", "type_name": "LensSmokeType"})
            request(60, "lens_type_editor",
                    {"operation": "apply", "type_name": "OtherType", "address": hex(data_address)}, expect_error=True)
            request(61, "lens_type_editor",
                    {"operation": "apply", "type_name": "LensSmokeType", "address": "0x0"}, expect_error=True)
            applied = request(62, "lens_type_editor",
                              {"operation": "apply", "type_name": "LensSmokeType", "address": hex(data_address)})
            assert applied["applied_type"] == "LensSmokeType", applied
            request(23, "lens_activate_menu_item", {"menu": "View", "item": "Hex"})
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                state = request(24, "lens_get_app_state", {})
                if state["view"] == "Hex" and state["workspace"]["menu"] is None:
                    break
                time.sleep(0.1)
            else:
                raise AssertionError(("Menu action did not run", state))
            palette = request(25, "lens_search_command_palette", {"query": "Show pseudocode"})
            entry = next(item for item in palette["items"] if item["label"] == "Show pseudocode (decompile)")
            assert request(26, "lens_get_app_state", {})["command_palette"]
            request(31, "lens_activate_command_palette_item",
                    {"query": palette["query"], "index": entry["index"], "label": "stale result"}, expect_error=True)
            request(27, "lens_activate_command_palette_item",
                    {"query": palette["query"], "index": entry["index"], "label": entry["label"]})
            state = request(28, "lens_get_app_state", {})
            assert not state["command_palette"] and state["view"] == "Pseudo", state
            functions = request(29, "lens_search_command_palette", {"query": "main"})
            entry = next(item for item in functions["items"] if item["kind"] == "function")
            request(30, "lens_activate_command_palette_item",
                    {"query": functions["query"], "index": entry["index"], "label": entry["label"]})
            request(3, "lens_goto", {"address": hex(address), "view": "pseudo"})
            state = request(4, "lens_get_app_state", {})
            assert int(state["cursor"], 16) == address, state
            context_menu = request(80, "lens_listing_context", {"operation": "list", "address": hex(address)})
            assert any(item["name"] == "Rename…" and item["shortcut"] for item in context_menu["items"]), context_menu
            unavailable = next((item for item in context_menu["items"] if not item["enabled"]), None)
            if unavailable:
                assert unavailable["disabled_reason"], unavailable
                request(86, "lens_listing_context", {"operation": "activate", "address": hex(address),
                                                      "item": unavailable["name"]}, expect_error=True)
            copied = request(85, "lens_listing_context", {"operation": "activate", "address": hex(address), "item": "Copy address"})
            assert copied["text"] == f"{address:X}", copied
            request(81, "lens_listing_context", {"operation": "activate", "address": hex(address), "item": "missing"}, expect_error=True)
            request(82, "lens_listing_context", {"operation": "activate", "address": hex(address), "item": "Rename…"})
            assert request(83, "lens_dialog", {"operation": "get"})["kind"] == "rename"
            request(84, "lens_dialog", {"operation": "cancel", "kind": "rename"})
            request(32, "lens_activate_menu_item", {"menu": "Edit", "item": "Rename"})
            dialog = request(33, "lens_dialog", {"operation": "get"})
            assert dialog["kind"] == "rename", dialog
            request(34, "lens_dialog", {"operation": "set", "kind": "rename", "text": "lens_draft"})
            request(41, "lens_dialog", {"operation": "cancel", "kind": "comment"}, expect_error=True)
            assert request(42, "lens_dialog", {"operation": "get"})["text"] == "lens_draft"
            request(35, "lens_dialog", {"operation": "cancel", "kind": "rename"})
            assert request(36, "lens_dialog", {"operation": "get"})["kind"] == "none"
            request(37, "lens_activate_menu_item", {"menu": "Edit", "item": "Rename"})
            request(38, "lens_dialog", {"operation": "set", "kind": "rename", "text": "lens_saved_name"})
            request(39, "lens_dialog", {"operation": "submit", "kind": "rename"})
            state = request(40, "lens_get_app_state", {})
            assert state["function_name"] == "lens_saved_name", state
            request(43, "lens_activate_menu_item", {"menu": "Navigate", "item": "Go to…"})
            request(44, "lens_dialog", {"operation": "set", "kind": "jump", "text": "no_such_lens_symbol"})
            request(45, "lens_dialog", {"operation": "submit", "kind": "jump"}, expect_error=True)
            assert request(46, "lens_dialog", {"operation": "get"})["kind"] == "jump"
            request(47, "lens_dialog", {"operation": "set", "kind": "jump", "text": hex(address)})
            request(48, "lens_dialog", {"operation": "submit", "kind": "jump"})
            context = request(5, "lens_get_current_context", {"disassembly": True, "cursor_details": True})
            assert context["window"]["function"] and context["pseudocode"], context
            assert context["disassembly"], context
            details = context["cursor_details"]
            assert int(details["instruction_start"], 16) == address, details
            assert int(details["disassembly"][0]["address"], 16) == address, details
            rows = request(15, "lens_get_pseudocode_rows", {"offset": 0, "limit": 4})
            assert rows["total"] >= 4 and len(rows["rows"]) == 4, rows
            assert rows["rows"][3]["row"] == 3 and rows["rows"][3]["selectable"], rows
            request(49, "lens_select_pseudocode_row",
                    {"row": 3, "expected_function": "0x0"}, expect_error=True)
            request(50, "lens_select_pseudocode_row",
                    {"row": 3, "expected_text": "stale row"}, expect_error=True)
            request(12, "lens_select_pseudocode_row",
                    {"row": 3, "expected_function": rows["function_address"],
                     "expected_text": rows["rows"][3]["text"]})
            selected = request(13, "lens_get_app_state", {})["selected_pseudocode"]
            assert selected and selected["row"] == 3 and selected["text"] == rows["rows"][3]["text"], selected
            request(14, "lens_goto", {"address": hex(address), "view": "pseudo"})
            minimal = request(6, "lens_get_current_context", {"pseudocode": False})
            assert "pseudocode" not in minimal and "disassembly" not in minimal, minimal
            window_pid = state["window_pid"]
            alias = Path(home) / "binary-alias"
            alias.symlink_to(binary)
            reused = request(9, "lens_open_binary", {"path": str(alias)})
            assert reused["analysis_reused"], reused
            state = request(10, "lens_get_app_state", {})
            assert state["window_pid"] == window_pid and int(state["cursor"], 16) == address, state
            os.kill(window_pid, 15)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    os.kill(window_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("Closed Lens window was not reaped")
            children = [pid for pid in children if pid != window_pid]
            context = request(11, "lens_get_current_context", {"pseudocode": False})
            state = context["window"]
            assert state["connected"] and state["window_pid"] != window_pid, state
            children.append(state["window_pid"])
            request(7, "lens_goto", {"address": hex(address), "view": "pseudo"})
            state = request(8, "lens_get_app_state", {})
            assert state["window_pid"] != window_pid and int(state["cursor"], 16) == address, state
            window_pid = state["window_pid"]
            children.append(window_pid)
            new_binary = str(Path(home) / "second-program")
            shutil.copyfile(binary, new_binary)
            request(130, "lens_activate_menu_item", {"menu": "File", "item": "Open…"})
            request(131, "lens_dialog", {"operation": "set", "kind": "open_file", "text": new_binary})
            request(132, "lens_dialog", {"operation": "submit", "kind": "open_file"})
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                connected = False
                for state_file in Path(home).glob("lens-bridge-*/state.json"):
                    try:
                        candidate = json.loads(state_file.read_text())
                        connected |= (candidate.get("connected") is True
                                      and candidate.get("window_pid") == window_pid
                                      and candidate.get("canonical_file") == str(Path(new_binary).resolve()))
                    except (OSError, ValueError):
                        pass
                if connected:
                    break
                time.sleep(0.1)
            else:
                raise AssertionError("Switched file was not published by the same window")
            request(133, "lens_get_app_state", {}, expect_error=True)
            request(134, "lens_open_binary", {"path": new_binary})
            assert request(135, "lens_get_app_state", {})["window_pid"] == window_pid
            server.stdin.close()
            server.wait(timeout=10)
            os.kill(window_pid, 0)
            messages = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "launch-smoke", "version": "1"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "lens_get_app_state", "arguments": {}}},
            ]
            reopened = subprocess.run([lens, "mcp", new_binary], env=env,
                                      input="".join(json.dumps(m) + "\n" for m in messages),
                                      capture_output=True, text=True, timeout=120, check=True)
            reply = json.loads(reopened.stdout.splitlines()[1])["result"]
            assert not reply["isError"], reply
            reused = json.loads(reply["content"][0]["text"])
            if reused["window_pid"] != window_pid:
                children.append(reused["window_pid"])
            assert reused["window_pid"] == window_pid, reused
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            for pid in children:
                try:
                    os.kill(pid, 15)
                except ProcessLookupError:
                    pass
    print("MCP automatic window launch and navigation passed")


if __name__ == "__main__":
    main()
