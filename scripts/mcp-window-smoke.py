"""Exercise a real Lens window and its MCP bridge in an isolated profile."""
import argparse
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--binary", type=Path, default=Path("/bin/echo"))
    args = parser.parse_args()
    lens, binary = str(args.lens.resolve()), str(args.binary.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-window-smoke-") as tmp:
        root = Path(tmp)
        bridge = root / "bridge"
        bridge.mkdir(mode=0o700)
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp, TMPDIR=tmp)
        analysis = json.loads(subprocess.check_output([lens, binary, "--json"], env=env, text=True))
        function = next(f for f in analysis["function_records"] if f.get("kind") != "Import")
        address = function["start"]
        window = subprocess.Popen([lens, binary, "--ui-bridge", str(bridge)], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                try:
                    state = json.loads((bridge / "state.json").read_text())
                    if state.get("connected"):
                        break
                except (OSError, ValueError):
                    pass
                if window.poll() is not None:
                    raise RuntimeError("Lens window exited before connecting")
                time.sleep(0.1)
            else:
                raise TimeoutError("Lens window did not connect")
            requests = [
                {"method": "initialize", "params": {"protocolVersion": "2025-11-25",
                 "capabilities": {}, "clientInfo": {"name": "window-smoke", "version": "1"}}},
                {"method": "tools/call", "params": {"name": "lens_goto",
                 "arguments": {"address": hex(address), "view": "pseudo"}}},
                {"method": "tools/call", "params": {"name": "lens_open_panel",
                 "arguments": {"panel": "types"}}},
                {"method": "tools/call", "params": {"name": "lens_get_app_state",
                 "arguments": {}}},
                {"method": "tools/call", "params": {"name": "lens_get_current_context",
                 "arguments": {"pseudocode": False}}},
                {"method": "tools/call", "params": {"name": "lens_get_debugger_state",
                 "arguments": {}}},
                *[{"method": "tools/call", "params": {"name": "lens_open_panel",
                   "arguments": {"panel": "prototypes"}}} for _ in range(2)],
            ]
            for i, request in enumerate(requests):
                request.update(jsonrpc="2.0", id=i)
            proc = subprocess.run([lens, "mcp", binary, "--bridge", str(bridge)], env=env,
                                  input="".join(json.dumps(r) + "\n" for r in requests),
                                  capture_output=True, text=True, timeout=120, check=True)
            results = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
            assert len(results) == len(requests) and all(not r["isError"] for r in results[1:]), results
            state_reply = json.loads(results[3]["content"][0]["text"])
            debugger_reply = json.loads(results[5]["content"][0]["text"])
            assert debugger_reply["accepted"] and debugger_reply["sessions"] == [], debugger_reply
            context_reply = json.loads(results[4]["content"][0]["text"])
            assert int(state_reply["cursor"], 16) == address, state_reply
            assert context_reply["window"]["connected"], context_reply
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                state = json.loads((bridge / "state.json").read_text())
                if int(state["cursor"], 16) == address and "types" in state["panels"] and "prototypes" in state["panels"]:
                    assert state["panels"].count("prototypes") == 1, state
                    break
                time.sleep(0.1)
            else:
                raise AssertionError(state)
            assert not list(bridge.glob("reply-*.json"))
            def window_call(name, arguments):
                messages = [
                    {"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                "clientInfo": {"name": "row-navigation-smoke", "version": "1"}}},
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": name, "arguments": arguments}},
                ]
                process = subprocess.run([lens, "mcp", binary, "--bridge", str(bridge)], env=env,
                                         input="".join(json.dumps(m) + "\n" for m in messages),
                                         capture_output=True, text=True, timeout=30, check=True)
                return json.loads(process.stdout.splitlines()[1])["result"]

            protected = window_call("lens_close_panel", {"panel": "prototypes"})
            assert protected["isError"], protected
            closed = window_call("lens_close_panel", {"panel": "prototypes", "allow_unapplied": True})
            assert not closed["isError"], closed
            closed_state = json.loads(window_call("lens_get_app_state", {})["content"][0]["text"])
            assert "prototypes" not in closed_state["panels"], closed_state
            reopened = window_call("lens_open_panel", {"panel": "prototypes"})
            assert not reopened["isError"], reopened

            rows_reply = window_call("lens_get_pseudocode_rows", {})
            assert not rows_reply["isError"], rows_reply
            rows = json.loads(rows_reply["content"][0]["text"])
            row = next(r for r in rows["rows"] if r["selectable"] and r["instruction"])
            target = {"row": row["row"], "expected_function": rows["function_address"],
                      "expected_text": row["text"]}
            stale = window_call("lens_goto_pseudocode_instruction", dict(target, expected_text="stale"))
            assert stale["isError"], stale
            jump = window_call("lens_goto_pseudocode_instruction", target)
            assert not jump["isError"], jump
            assert json.loads(jump["content"][0]["text"])["instruction"] == row["instruction"]
            state_reply = window_call("lens_get_app_state", {})
            jumped_state = json.loads(state_reply["content"][0]["text"])
            assert jumped_state["view"] == "Text", jumped_state
            assert int(jumped_state["cursor"], 16) == int(row["instruction"], 16), jumped_state
            restored = window_call("lens_goto", {"address": hex(address), "view": "pseudo"})
            assert not restored["isError"], restored
            second = next(f["start"] for f in analysis["function_records"]
                          if f.get("kind") != "Import" and f["start"] != address)
            navigation = [
                {"method": "initialize", "params": {"protocolVersion": "2025-11-25",
                 "capabilities": {}, "clientInfo": {"name": "history-smoke", "version": "1"}}},
                *[{"method": "tools/call", "params": {"name": name, "arguments": arguments}}
                  for name, arguments in [
                      ("lens_goto", {"address": hex(second), "view": "listing"}),
                      ("lens_navigate_history", {"direction": "back"}),
                      ("lens_get_app_state", {}),
                      ("lens_navigate_history", {"direction": "forward"}),
                      ("lens_get_app_state", {}),
                      ("lens_navigate_history", {"direction": "forward"}),
                      ("lens_focus_window", {}),
                      ("lens_navigate_history", {"direction": "back"}),
                      ("lens_open_panel", {"panel": "log"}),
                      ("lens_open_panel", {"panel": "hex"}),
                      ("lens_set_workspace", {"side": "strings", "theme": "dark", "outline": True, "messages": True}),
                      ("lens_set_workspace", {"side": "imports", "theme": "light", "outline": False, "messages": False}),
                  ]],
            ]
            for i, request in enumerate(navigation):
                request.update(jsonrpc="2.0", id=i)
            proc = subprocess.run([lens, "mcp", binary, "--bridge", str(bridge)], env=env,
                                  input="".join(json.dumps(r) + "\n" for r in navigation),
                                  capture_output=True, text=True, timeout=120, check=True)
            replies = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
            assert all(not reply["isError"] for i, reply in enumerate(replies[1:], 1) if i != 6), replies
            assert replies[6]["isError"], replies
            back = json.loads(replies[3]["content"][0]["text"])
            forward = json.loads(replies[5]["content"][0]["text"])
            assert int(back["cursor"], 16) == address and back["history"]["can_go_forward"], back
            assert int(forward["cursor"], 16) == second and not forward["history"]["can_go_forward"], forward
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                state = json.loads((bridge / "state.json").read_text())
                if (all(state["workspace"].get(key) == value for key, value in
                        {"side": "imports", "theme": "light", "outline": False, "messages": False}.items())
                        and "hex" in state["panels"]):
                    break
                time.sleep(0.1)
            else:
                raise AssertionError(state)
            for side in ("exports", "names", "bookmarks", "functions", "strings", "sections"):
                messages = [
                    {"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                "clientInfo": {"name": "sidebar-smoke", "version": "1"}}},
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "lens_set_workspace", "arguments": {"side": side}}},
                ]
                proc = subprocess.run([lens, "mcp", binary, "--bridge", str(bridge)], env=env,
                                      input="".join(json.dumps(m) + "\n" for m in messages),
                                      capture_output=True, text=True, timeout=120, check=True)
                assert not json.loads(proc.stdout.splitlines()[1])["result"]["isError"], proc.stdout
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    state = json.loads((bridge / "state.json").read_text())
                    if state["workspace"]["side"] == side:
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError(state)
            revision = state["workspace_revision"]
            update = [
                {"method": "initialize", "params": {"protocolVersion": "2025-11-25",
                 "capabilities": {}, "clientInfo": {"name": "window-smoke", "version": "1"}}},
                {"method": "tools/call", "params": {"name": "lens_set_variable_type",
                 "arguments": {"address": hex(address), "variable": "a1", "type": "uint32_t"}}},
            ]
            for i, request in enumerate(update):
                request.update(jsonrpc="2.0", id=i)
            proc = subprocess.run([lens, "mcp", binary, "--bridge", str(bridge)], env=env,
                                  input="".join(json.dumps(r) + "\n" for r in update),
                                  capture_output=True, text=True, timeout=120, check=True)
            assert not json.loads(proc.stdout.splitlines()[1])["result"]["isError"]
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                state = json.loads((bridge / "state.json").read_text())
                if state["workspace_revision"] > revision:
                    break
                time.sleep(0.1)
            else:
                raise AssertionError("Window did not reload the annotation")
            data_segment = next(s for s in analysis["segment_records"] if not s["executable"] and s["size"] >= 16)
            data_address = data_segment["start"]
            selection = [
                {"jsonrpc": "2.0", "id": 0, "method": "initialize",
                 "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "selection-smoke", "version": "1"}}},
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "lens_goto", "arguments": {"address": hex(data_address), "view": "hex"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "lens_get_current_context",
                            "arguments": {"pseudocode": False, "cursor_details": True}}},
            ]
            proc = subprocess.run([lens, "mcp", binary, "--bridge", str(bridge)], env=env,
                                  input="".join(json.dumps(r) + "\n" for r in selection),
                                  capture_output=True, text=True, timeout=120, check=True)
            replies = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
            assert all(not reply["isError"] for reply in replies[1:]), replies
            context = json.loads(replies[2]["content"][0]["text"])
            assert int(context["window"]["cursor"], 16) == data_address, context
            assert context["cursor_details"]["memory"]["read"] > 0, context
            assert "total" in context["cursor_details"]["xrefs"], context
        finally:
            window.terminate()
            try:
                window.wait(timeout=5)
            except subprocess.TimeoutExpired:
                window.kill()
                window.wait()
        # A stale state file must trigger a new window for an interactive session.
        check = requests[:1] + [{"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                                 "params": {"name": "lens_get_app_state", "arguments": {}}}]
        proc = subprocess.run([lens, "mcp", binary, "--bridge", str(bridge)], env=env,
                              input="".join(json.dumps(r) + "\n" for r in check),
                              capture_output=True, text=True, timeout=20, check=True)
        reply = json.loads(proc.stdout.splitlines()[1])["result"]
        assert not reply["isError"], proc.stdout
        reopened = json.loads(reply["content"][0]["text"])
        try:
            assert reopened["connected"] and reopened["window_pid"] != window.pid, reopened
        finally:
            if reopened.get("window_pid") and reopened["window_pid"] != window.pid:
                import signal
                os.kill(reopened["window_pid"], signal.SIGTERM)
    print("MCP live window navigation and panel acknowledgments passed")


if __name__ == "__main__":
    main()
