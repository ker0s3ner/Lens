"""Verify MCP reuses a manually launched Lens window across server lifetimes."""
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
    with tempfile.TemporaryDirectory(prefix="lens-discovery-smoke-") as home:
        env = dict(os.environ, HOME=home, USERPROFILE=home, XDG_CONFIG_HOME=home, APPDATA=home)
        # A desktop window may have been opened using a relative symlink from
        # a different working directory than the MCP server.
        alias = Path(home) / "sample"
        alias.symlink_to(binary)
        window = subprocess.Popen([lens, "./sample"], cwd=home, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if window.poll() is not None:
                    raise RuntimeError("Lens exited before publishing its bridge")
                found = False
                for path in Path(tempfile.gettempdir()).glob("lens-bridge-*/state.json"):
                    try:
                        state = json.loads(path.read_text())
                        found |= state.get("connected") and state.get("window_pid") == window.pid
                    except (OSError, ValueError):
                        pass
                if found:
                    break
                time.sleep(0.1)
            else:
                raise TimeoutError("Lens did not publish its bridge")
            for _ in range(2):
                messages = [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                     "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                "clientInfo": {"name": "discovery-smoke", "version": "1"}}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "lens_get_app_state", "arguments": {}}},
                ]
                result = subprocess.run([lens, "mcp", binary], input="".join(json.dumps(m) + "\n" for m in messages),
                                        env=env, capture_output=True, text=True, timeout=120, check=True)
                reply = json.loads(result.stdout.splitlines()[1])["result"]
                assert not reply["isError"], reply
                state = json.loads(reply["content"][0]["text"])
                assert state["window_pid"] == window.pid, state
                assert Path(state["canonical_file"]) == Path(binary).resolve(), state
                assert window.poll() is None
                if _ == 0:
                    request = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                               "params": {"name": "lens_set_comment",
                                          "arguments": {"address": state["cursor"], "comment": "bridge test"}}}
                    result = subprocess.run([lens, "mcp", binary], input=json.dumps(request) + "\n",
                                            env=env, capture_output=True, text=True, timeout=120, check=True)
                    reply = json.loads(result.stdout.splitlines()[0])["result"]
                    assert not reply["isError"], reply
                    notes = list(Path(home).rglob("notes/*.json"))
                    assert len(notes) == 1, notes
                    saved = json.loads(notes[0].read_text())
                    assert saved["binary_path"] == str(Path(binary).resolve()), saved
        finally:
            window.terminate()
            try:
                window.wait(timeout=5)
            except subprocess.TimeoutExpired:
                window.kill()
                window.wait()
    print("MCP reused the existing Lens window across server lifetimes")


if __name__ == "__main__":
    main()
