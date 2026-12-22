"""Verify DWARF frame-relative local names and types in compiled functions."""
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
    with tempfile.TemporaryDirectory(prefix="lens-debug-locals-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
__attribute__((noinline, used)) int local_probe(int x) {
    volatile int total = x + 7;
    volatile short count = x;
    return total + count;
}
int main(void) { return local_probe(3); }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            flags = ["-arch", arch] if arch else []
            obj, binary = root / "probe.o", root / "probe"
            subprocess.run([args.cc, *flags, "-g", "-O0", "-c", str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, *flags, str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            function = next(f for f in report["function_records"] if f["name"].lstrip("_") == "local_probe")
            requests = [{"jsonrpc": "2.0", "id": index, "method": "tools/call",
                         "params": {"name": "lens_get_source_location", "arguments": {"address": address}}}
                        for index, address in enumerate((hex(function["start"]), "0x0"), 1)]
            response = subprocess.run([lens, "mcp", str(binary), "--headless"],
                                      input="".join(json.dumps(request) + "\n" for request in requests),
                                      capture_output=True, text=True, check=True)
            locations = [json.loads(json.loads(line)["result"]["content"][0]["text"])["location"]
                         for line in response.stdout.splitlines()]
            location = locations[0]
            assert location and Path(location["file"]).name == source.name and 1 <= location["line"] <= 5, locations
            assert int(location["start"], 16) <= function["start"] < int(location["end"], 16), location
            assert locations[1] is None, locations
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(function["start"])], text=True)
            assert "volatile int total;" in code and "volatile short count;" in code, code
            assert "return total" in code, code
            harness = root / "check.c"
            harness.write_text("#include <stdint.h>\n" + code + """
int main(void) {
    for (int x = -1000; x <= 1000; ++x)
        if (local_probe(x) != 2 * x + 7) return 1;
    return 0;
}
""".replace("local_probe(x)", ("_local_probe(x)" if sys.platform == "darwin" else "local_probe(x)")))
            executable = root / "check"
            subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
            print(arch or "host", "debug locals passed")


if __name__ == "__main__":
    main()
