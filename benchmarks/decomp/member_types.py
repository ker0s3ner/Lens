"""Check declared nested member types in compiled debug-info fixtures."""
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
    with tempfile.TemporaryDirectory(prefix="lens-member-types-") as directory:
        root = Path(directory)
        source = root / "probe.c"
        source.write_text("""
struct Node { int *next; float scale; };
__attribute__((noinline, used)) int read_next(struct Node *n) { return *n->next; }
__attribute__((noinline, used)) float read_scale(struct Node *n) { return n->scale; }
int main(void) { int x = 7; struct Node n = { &x, 2.0f }; return read_next(&n); }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            binary = root / "probe"
            flags = ["-arch", arch] if arch else []
            subprocess.run([args.cc, *flags, "-g", "-O2", str(source), "-o", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            functions = {f["name"].lstrip("_"): f["start"] for f in report["function_records"]}
            for name in ("read_next", "read_scale"):
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(functions[name])], text=True)
                assert "struct Node *" in code, code
                assert ("->next" if name == "read_next" else "->scale") in code, code
            print(arch or "host", "declared member types passed")


if __name__ == "__main__":
    main()
