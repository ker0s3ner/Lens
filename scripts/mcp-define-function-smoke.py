"""Verify an agent can seed a missed function and persist it across sessions."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    parser.add_argument("--window", action="store_true", help="Also test synchronization with a live window")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-define-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        asm.write_text(""".text
.globl anchor
anchor:
 retq
 .p2align 4, 0x90
 .byte 0xb8, 7, 0, 0, 0, 0xc3
.data
 .p2align 3
 .quad 0x1234
 .zero 24
""")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], env=env, text=True))
        anchor = next(f["start"] for f in report["function_records"] if f["name"] == "anchor")
        address = hex(anchor + 16)
        assert all(f["start"] != anchor + 16 for f in report["function_records"]), report["function_records"]
        def call(name, arguments):
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": arguments}}
            command = [lens, "mcp", str(obj)] + ([] if args.window else ["--headless"])
            result = subprocess.run(command, input=json.dumps(request) + "\n",
                                    env=env, capture_output=True, text=True, check=True, timeout=120)
            return json.loads(result.stdout)["result"]
        pid = None
        if args.window:
            state = call("lens_get_app_state", {})
            pid = json.loads(state["content"][0]["text"])["window_pid"]
        try:
            data = next(segment["start"] for segment in report["segment_records"] if segment["name"] == ".data")
            verify(call, address, hex(data), args.window)
        finally:
            if pid:
                import signal
                os.kill(pid, signal.SIGTERM)
        print("MCP function definition and persistence passed")


def verify(call, address, data, window):
    reply = call("lens_define_function", {"address": address})
    assert not reply["isError"], reply
    assert json.loads(reply["content"][0]["text"])["defined"], reply
    rows = call("lens_list_functions", {"query": address})
    assert json.loads(rows["content"][0]["text"])["total"] >= 1, rows
    for kind in ("qword", "pointer", "undefine"):
        item = call("lens_define_data", {"address": data, "kind": kind})
        assert not item["isError"], item
        assert json.loads(item["content"][0]["text"])["kind"] == kind, item
        if window:
            assert json.loads(item["content"][0]["text"])["window_sync_error"] is None, item
    invalid_data = call("lens_define_data", {"address": address, "kind": "byte"})
    assert invalid_data["isError"], invalid_data
    invalid = call("lens_define_function", {"address": "0x0"})
    assert invalid["isError"], invalid
    if window:
        assert json.loads(reply["content"][0]["text"])["window_sync_error"] is None, reply
        import time
        moved = call("lens_goto", {"address": address, "view": "pseudo"})
        assert not moved["isError"], moved
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            state = json.loads(call("lens_get_app_state", {})["content"][0]["text"])
            if state.get("function") and int(state["function"], 16) == int(address, 16):
                break
            time.sleep(0.1)
        else:
            raise AssertionError(("window did not reanalyze", state))

if __name__ == "__main__":
    main()
