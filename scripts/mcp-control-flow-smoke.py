"""Verify paginated control-flow inspection through the local MCP server."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-cfg-") as tmp:
        root = Path(tmp)
        source, binary = root / "probe.c", root / "probe"
        source.write_text("__attribute__((noinline,used)) int choose(int x) { "
                          "if (x > 4) return x + 3; return x - 2; }\n"
                          "int main(void) { return choose(3); }\n")
        subprocess.run([args.cc, "-O0", str(source), "-o", str(binary)], check=True)
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], env=env, text=True))
        function = next(f for f in report["function_records"] if f["name"].lstrip("_") == "choose")
        address = hex(function["start"])
        requests = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                "clientInfo": {"name": "cfg-smoke", "version": "1"}}},
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}]
        for i, (offset, limit) in enumerate(((0, 1), (1, 200), (0, 200)), 2):
            requests.append({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                             "params": {"name": "lens_get_control_flow",
                                        "arguments": {"address": address, "offset": offset, "limit": limit}}})
        proc = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                              input="".join(json.dumps(r) + "\n" for r in requests),
                              capture_output=True, text=True, timeout=120, check=True)
        results = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
        assert any(t["name"] == "lens_get_control_flow" for t in results[1]["tools"])
        assert all(not r["isError"] for r in results[2:]), results
        pages = [json.loads(r["content"][0]["text"]) for r in results[2:]]
        assert pages[0]["results"] + pages[1]["results"] == pages[2]["results"], pages
        blocks = pages[2]["results"]
        assert len(blocks) >= 3 and pages[0]["has_more"], pages
        assert any(len(b["successors"]) == 2 for b in blocks), blocks
        assert all(b["instruction_count"] > 0 for b in blocks), blocks
    print("MCP control-flow inspection passed")


if __name__ == "__main__":
    main()
