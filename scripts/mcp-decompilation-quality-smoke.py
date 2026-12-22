"""Check that opaque lifting fallbacks are visible to agents and in pseudocode."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-quality-") as tmp:
        root = Path(tmp)
        asm, obj = root / "probe.s", root / "probe.obj"
        asm.write_text(""".text
.globl opaque_probe
opaque_probe:
 .byte 0x66, 0x0f, 0x38, 0xdc, 0xc1
 retq
.globl simple_probe
simple_probe:
 movl $7, %eax
 retq
""")
        subprocess.run([args.cc, "-target", "x86_64-pc-windows-msvc", "-c", str(asm), "-o", str(obj)], check=True)
        report = json.loads(subprocess.check_output([lens, str(obj), "--json"], text=True))
        functions = {f["name"]: f["start"] for f in report["function_records"]}
        for name, count in (("opaque_probe", 1), ("simple_probe", 0)):
            address = hex(functions[name])
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "lens_get_decompilation_quality", "arguments": {"address": address}}}
            result = subprocess.run([lens, "mcp", str(obj), "--headless"], input=json.dumps(request) + "\n",
                                    capture_output=True, text=True, check=True)
            response = json.loads(result.stdout)["result"]
            assert not response["isError"], response
            quality = json.loads(response["content"][0]["text"])
            assert quality["total"] == count, quality
            code = subprocess.check_output([lens, str(obj), "--decompile", address], text=True)
            assert ("opaque lifting fallbacks" in code) == bool(count), code
            calls = [
                {"address": address, "offset": 0, "limit": 2},
                {"address": address, "offset": 2, "limit": 500},
                {"address": address, "offset": 10000, "limit": 1},
                {"address": "invalid"},
            ]
            requests = [{"jsonrpc": "2.0", "id": index + 1, "method": "tools/call",
                         "params": {"name": "lens_get_pseudocode_lines", "arguments": arguments}}
                        for index, arguments in enumerate(calls)]
            proc = subprocess.run([lens, "mcp", str(obj), "--headless"],
                                  input="".join(json.dumps(r) + "\n" for r in requests),
                                  capture_output=True, text=True, check=True)
            responses = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
            assert [r["isError"] for r in responses] == [False, False, False, True], responses
            first, rest, empty = [json.loads(r["content"][0]["text"]) for r in responses[:3]]
            assert first["has_more"] and not rest["has_more"] and not empty["lines"]
            lines = first["lines"] + rest["lines"]
            assert len(lines) == first["total"] and [line["index"] for line in lines] == list(range(len(lines)))
            assert any(line["instruction_address"] is None for line in lines)
            assert any(line["instruction_address"] is not None for line in lines), lines
            rendered = "".join("    " * line["indent"] + line["text"] + "\n" for line in lines)
            assert rendered + "\n" == code, (rendered, code)
        print("MCP decompilation quality reporting passed")


if __name__ == "__main__":
    main()
