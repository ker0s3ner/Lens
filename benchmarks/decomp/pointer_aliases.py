"""Recompile nested pointer-typedef loads from DWARF-backed binaries."""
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
    declarations = """
struct Node { int value; };
typedef struct Node *NodePtr;
typedef NodePtr Alias;
"""
    with tempfile.TemporaryDirectory(prefix="lens-pointer-alias-") as directory:
        root = Path(directory)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text(declarations + """
__attribute__((noinline, used)) int read_indirect(Alias *p) { return (*p)->value; }
int main(void) { struct Node n = { 1 }; Alias p = &n; return read_indirect(&p); }
""")
        arches = ["arm64", "x86_64"] if sys.platform == "darwin" else [None]
        for arch in arches:
            flags = ["-arch", arch] if arch else []
            for opt in ("-O0", "-O2"):
                subprocess.run([args.cc, *flags, opt, "-g", "-c", str(source), "-o", str(obj)], check=True)
                subprocess.run([args.cc, *flags, "-g", str(obj), "-o", str(binary)], check=True)
                if sys.platform == "darwin":
                    subprocess.run(["dsymutil", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "read_indirect")
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                assert "Alias *" in code.splitlines()[0], code
                harness, executable = root / "check.c", root / "check"
                harness.write_text("#include <stdint.h>\n" + declarations + code + """
int main(void) {
    struct Node node = { 0 };
    Alias p = &node;
    const int values[] = { 0, 1, -1, 1234567, (-2147483647 - 1), 2147483647 };
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        node.value = values[i];
        if (_read_indirect(&p) != values[i]) return 1;
    }
    return 0;
}
""")
                subprocess.run([args.cc, "-O0", str(harness), "-o", str(executable)], check=True)
                subprocess.run([str(executable)], check=True)
                print(arch or "host", opt, "nested pointer aliases passed")


if __name__ == "__main__":
    main()
