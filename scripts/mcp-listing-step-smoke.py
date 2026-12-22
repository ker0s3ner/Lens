"""Verify static listing stepping in a live Lens window."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    binary = "/bin/echo"
    with tempfile.TemporaryDirectory(prefix="lens-listing-step-") as home:
        env = dict(os.environ, HOME=home, USERPROFILE=home, XDG_CONFIG_HOME=home, APPDATA=home, TMPDIR=home)
        report = json.loads(subprocess.check_output([lens, binary, "--json"], env=env, text=True))
        function = next(f for f in report["function_records"] if f.get("kind") != "Import")
        start = hex(function["start"])
        server = subprocess.Popen([lens, "mcp"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        window_pid = None
        try:
            def call(name, arguments, error=False):
                request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}}
                server.stdin.write(json.dumps(request) + "\n")
                server.stdin.flush()
                result = json.loads(server.stdout.readline())["result"]
                assert result["isError"] == error, result
                return result if error else json.loads(result["content"][0]["text"])

            call("lens_open_binary", {"path": binary})
            state = call("lens_get_app_state", {})
            window_pid = state["window_pid"]
            rows = call("lens_disassemble", {"address": start, "limit": 4})
            assert len(rows) == 4, rows
            call("lens_goto", {"address": rows[0]["address"], "view": "listing"})
            result = call("lens_step_listing", {"count": 2, "expected_cursor": rows[0]["address"]})
            assert int(result["address"], 16) == int(rows[2]["address"], 16), result
            assert int(call("lens_get_app_state", {})["cursor"], 16) == int(rows[2]["address"], 16)
            call("lens_step_listing", {"count": -1, "expected_cursor": rows[0]["address"]}, error=True)
            result = call("lens_step_listing", {"count": -2, "expected_cursor": rows[2]["address"]})
            assert int(result["address"], 16) == int(rows[0]["address"], 16), result
            call("lens_step_listing", {"count": 0}, error=True)
            call("lens_step_listing", {"count": -256}, error=True)
            assert int(call("lens_get_app_state", {})["cursor"], 16) == int(rows[0]["address"], 16)
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            if window_pid:
                try:
                    os.kill(window_pid, 15)
                except ProcessLookupError:
                    pass
    print("MCP live listing step passed")


if __name__ == "__main__":
    main()
