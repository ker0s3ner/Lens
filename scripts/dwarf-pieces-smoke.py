"""Verify optimized DWARF composite locations in the MCP inspector."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-pieces-") as directory:
        root = Path(directory)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text("""
struct Pair { long a, b; };
__attribute__((noinline)) long pair_sum(struct Pair p) { return p.a + p.b; }
__attribute__((noinline)) int constant_probe(int x) {
    const int answer = 42;
    const unsigned long mask = 0x8000000000000000UL;
    return x + answer + (mask != 0);
}
int main(void) { struct Pair p = {12, 31}; return pair_sum(p) != 43; }
""")
        subprocess.run([args.cc, "-g", "-O2", "-c", str(source), "-o", str(obj)], check=True)
        subprocess.run([args.cc, "-g", str(obj), "-o", str(binary)], check=True)
        if sys.platform == "darwin":
            subprocess.run(["dsymutil", str(binary)], check=True)
        report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
        address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "pair_sum")
        def variables_at(address):
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "lens_get_debug_variables", "arguments": {"address": hex(address)}}}
            response = json.loads(subprocess.check_output([lens, "mcp", str(binary), "--headless"],
                input=json.dumps(request) + "\n", text=True))["result"]
            assert not response["isError"], response
            return json.loads(response["content"][0]["text"])["variables"]

        variables = variables_at(address)
        parameter = next(v for v in variables if v["name"] == "p")
        composites = [l["storage"]["pieces"] for l in parameter["locations"]
                      if l["storage"]["kind"] == "composite"]
        assert any(len(pieces) == 2 and all(p["size_bits"] == 64 and
                   p["storage"] and p["storage"]["kind"] == "register" for p in pieces)
                   for pieces in composites), parameter
        main_address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "main")
        for variable in variables_at(main_address):
            for location in variable["locations"]:
                storage = location["storage"]
                if storage["kind"] == "composite":
                    values = [piece["storage"].get("value") if piece["storage"] else None
                              for piece in storage["pieces"]]
                    if values == [12, 31]:
                        break
            else:
                continue
            break
        else:
            raise AssertionError("compiler did not emit the expected constant pieces")
        constant_address = next(f["start"] for f in report["function_records"]
                                if f["name"].lstrip("_") == "constant_probe")
        constants = {v["name"]: v["locations"][0]["storage"] for v in variables_at(constant_address)}
        assert constants["answer"]["value"] == 42 and constants["answer"]["bits"] == 32, constants
        assert constants["mask"]["value"] == 1 << 63 and constants["mask"]["bits"] == 64, constants
    print("DWARF composite locations passed")


if __name__ == "__main__":
    main()
