"""Exercise a Lens MCP session started without a binary or window."""
import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--binary", type=Path, default=Path("/bin/echo"))
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    with tempfile.TemporaryDirectory() as tmp:
        missing = str(Path(tmp) / "missing")
        messages = [
            ("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}}),
            ("tools/list", {}),
            ("tools/call", {"name": "lens_get_binary_info", "arguments": {}}),
            ("tools/call", {"name": "lens_open_binary", "arguments": {"path": missing}}),
            ("tools/call", {"name": "lens_open_binary", "arguments": {"path": binary}}),
            ("tools/call", {"name": "lens_get_binary_info", "arguments": {}}),
            ("tools/call", {"name": "lens_open_binary", "arguments": {"path": missing}}),
            ("tools/call", {"name": "lens_get_binary_info", "arguments": {}}),
        ]
        requests = "".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}) + "\n"
                           for i, (method, params) in enumerate(messages))
        proc = subprocess.run([str(args.lens.resolve()), "mcp", "--headless"], input=requests,
                              capture_output=True, text=True, timeout=120, check=True)
        responses = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
        assert len(responses) == len(messages)
        assert responses[0]["protocolVersion"] == "2025-11-25"
        assert any(tool["name"] == "lens_open_binary" for tool in responses[1]["tools"])
        assert responses[2]["isError"] and responses[3]["isError"]
        assert not responses[4]["isError"] and not responses[5]["isError"]
        assert responses[6]["isError"] and not responses[7]["isError"]
        first = json.loads(responses[5]["content"][0]["text"])
        last = json.loads(responses[7]["content"][0]["text"])
        assert first["path"] == last["path"] and first["path"] == binary
        copy = Path(tmp) / "copy"
        shutil.copyfile(binary, copy)
        server = subprocess.Popen([str(args.lens.resolve()), "mcp", "--headless"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        try:
            def call(name, arguments):
                request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}}
                server.stdin.write(json.dumps(request) + "\n")
                server.stdin.flush()
                result = json.loads(server.stdout.readline())["result"]
                assert not result["isError"], result
                return json.loads(result["content"][0]["text"])

            call("lens_open_binary", {"path": str(copy)})
            assert call("lens_open_binary", {"path": str(copy)})["analysis_reused"]
            original_hash = call("lens_get_binary_info", {})["sha256"]
            with copy.open("ab") as file:
                file.write(b"\0")
            reopened = call("lens_open_binary", {"path": str(copy)})
            assert not reopened.get("analysis_reused", False), reopened
            assert call("lens_get_binary_info", {})["sha256"] != original_hash
        finally:
            server.stdin.close()
            server.wait(timeout=10)
    print("MCP idle, open and failed-open recovery passed")


if __name__ == "__main__":
    main()
