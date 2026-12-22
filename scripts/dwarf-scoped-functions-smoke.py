"""Verify C++ method declarations and overload signatures by address."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lens", type=Path, required=True)
    parser.add_argument("--cc", default="clang++")
    args = parser.parse_args()
    lens = str(args.lens.resolve())
    with tempfile.TemporaryDirectory(prefix="lens-scoped-functions-") as directory:
        root = Path(directory)
        source = root / "probe.cpp"
        source.write_text("""
namespace Alpha {
struct Item { int x; __attribute__((noinline)) int read(int) const;
              __attribute__((noinline)) long read(long) const; };
int Item::read(int n) const { return x + n; }
long Item::read(long n) const { return x - n; }
}
namespace Beta {
struct Item { int x; __attribute__((noinline)) int read(int) const; };
int Item::read(int n) const { return x * n; }
}
int main() { Alpha::Item a{3}; Beta::Item b{4}; return a.read(1) + a.read(2L) + b.read(2); }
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
            functions = [f for f in report["function_records"] if "Item::read" in f["name"]]
            assert len(functions) == 3, functions
            requests = [{"jsonrpc": "2.0", "id": i, "method": "tools/call",
                         "params": {"name": "lens_get_function_signature",
                                    "arguments": {"address": hex(f["start"])}}}
                        for i, f in enumerate(functions)]
            output = subprocess.run([lens, "mcp", str(binary), "--headless"],
                                    input="".join(json.dumps(r) + "\n" for r in requests),
                                    capture_output=True, text=True, check=True).stdout
            signatures = [json.loads(json.loads(line)["result"]["content"][0]["text"])
                          for line in output.splitlines()]
            assert sorted(s["declared_name"] for s in signatures) == [
                "Alpha::Item::read", "Alpha::Item::read", "Beta::Item::read"], signatures
            assert len({s["address"] for s in signatures}) == 3, signatures
            assert all(len(s["parameters"]) == 2 for s in signatures), signatures
            assert len({s["return_type"] for s in signatures}) == 2, signatures
            print(arch or "host", "scoped function signatures passed")


if __name__ == "__main__":
    main()
