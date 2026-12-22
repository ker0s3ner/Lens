"""Exercise optimized DWARF locals whose names resemble generated temporaries."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-dwarf-names-") as directory:
        root = Path(directory)
        source, external, obj, binary = (root / name for name in ("probe.c", "external.c", "probe.o", "probe"))
        source.write_text("extern int external(int);\n__attribute__((noinline)) int probe(int x) {\n"
            + "".join(f"int v{i} = external(x + {i});\n" for i in range(20))
            + "return " + "+".join(f"v{i}" for i in range(20)) + ";\n}\nint main(void) { return 0; }\n")
        external.write_text("int external(int x) { return x * 3; }\n")
        arch = ["-arch", "x86_64"] if sys.platform == "darwin" else []
        subprocess.run([args.cc, *arch, "-O2", "-g", "-fno-omit-frame-pointer", "-c", str(source), "-o", str(obj)], check=True)
        subprocess.run([args.cc, *arch, str(obj), str(external), "-o", str(binary)], check=True)
        if sys.platform == "darwin":
            subprocess.run(["dsymutil", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "probe")
        code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
        declarations = re.findall(r"^    (?:int|u?int\d+_t) (\w+);", code, re.MULTILINE)
        assert "local_v0" in declarations, code
        assert len(declarations) == len(set(declarations)), code
        assert "local_v0 = external(" in code, code
        if sys.platform == "darwin":
            # This fixture moves v1 from a frame slot to a register.
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "lens_get_debug_variables",
                                  "arguments": {"address": hex(address)}}}
            response = subprocess.check_output([lens, "mcp", str(binary), "--headless"],
                input=json.dumps(request) + "\n", text=True)
            variables = json.loads(json.loads(response)["result"]["content"][0]["text"])["variables"]
            moved = next(v for v in variables if v["name"] == "v1")
            assert len(moved["locations"]) > 1, moved
            assert "local_v1" in declarations, code
    print("Optimized DWARF local names passed")


if __name__ == "__main__":
    main()
