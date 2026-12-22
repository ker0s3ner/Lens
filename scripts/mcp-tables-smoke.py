"""Verify recovered switch tables and pagination through MCP."""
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
    fixture = Path(__file__).resolve().parents[1] / "benchmarks/decomp/switches.c"
    with tempfile.TemporaryDirectory(prefix="lens-tables-") as tmp:
        binary = Path(tmp) / "fixture"
        subprocess.run([args.cc, "-arch", "x86_64", "-O2", "-g0", str(fixture), "-o", str(binary)], check=True)
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, APPDATA=tmp)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], env=env, text=True))
        switch = report["switch_records"][0]
        address = hex(switch["jump"])
        calls = [
            ("lens_list_tables", {"kind": "switch"}),
            ("lens_get_table", {"address": address, "kind": "switch", "limit": 1}),
            ("lens_get_table", {"address": address, "kind": "switch", "offset": 1}),
            ("lens_get_table", {"address": address, "kind": "switch"}),
            ("lens_get_table", {"address": "0", "kind": "switch"}),
        ]
        messages = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                "clientInfo": {"name": "tables-smoke", "version": "1"}}}]
        messages += [{"jsonrpc": "2.0", "id": i, "method": "tools/call",
                      "params": {"name": name, "arguments": arguments}}
                     for i, (name, arguments) in enumerate(calls, 1)]
        proc = subprocess.run([lens, "mcp", str(binary), "--headless"], env=env,
                              input="".join(json.dumps(m) + "\n" for m in messages),
                              capture_output=True, text=True, timeout=120, check=True)
        results = [json.loads(line)["result"] for line in proc.stdout.splitlines()][1:]
        assert all(not result["isError"] for result in results[:4]) and results[4]["isError"], results
        pages = [json.loads(result["content"][0]["text"]) for result in results[:4]]
        assert any(row["address"] == f"0x{switch['jump']:X}" for row in pages[0]["results"])
        assert pages[1]["has_more"]
        assert pages[1]["results"] + pages[2]["results"] == pages[3]["results"]
        assert [int(row["target"], 16) for row in pages[3]["results"]] == switch["targets"]
        assert [row["case"] for row in pages[3]["results"]] == switch["case_indices"]
        source, pointer_binary = Path(tmp) / "pointers.c", Path(tmp) / "pointers"
        source.write_text("int a,b,c; __attribute__((used)) int * const entries[] = {&a,&b,&c}; "
                          "int main(void) { return *entries[0]; }\n")
        subprocess.run([args.cc, "-arch", "x86_64", "-O0", "-Wl,-no_fixup_chains",
                        str(source), "-o", str(pointer_binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(pointer_binary), "--json"], env=env, text=True))
        table = next(t for t in report["pointer_table_records"] if len(t["targets"]) == 3)
        message = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                   "params": {"name": "lens_get_table", "arguments": {
                       "address": hex(table["address"]), "kind": "pointer"}}}
        proc = subprocess.run([lens, "mcp", str(pointer_binary), "--headless"], env=env,
                              input=json.dumps(message) + "\n", capture_output=True, text=True, timeout=120, check=True)
        result = json.loads(proc.stdout)["result"]
        assert not result["isError"], result
        rows = json.loads(result["content"][0]["text"])["results"]
        assert [int(row["target"], 16) for row in rows] == table["targets"]
        assert not any(row["executable"] for row in rows)
    print("MCP recovered table inspection passed")


if __name__ == "__main__":
    main()
