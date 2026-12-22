"""Check pointer field provenance across a conditional call and control-flow join."""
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
    with tempfile.TemporaryDirectory(prefix="lens-cross-record-") as directory:
        root = Path(directory)
        probe = root / "probe.c"
        probe.write_text("""
struct Node { struct Node *next; int value; };
extern void opaque(int);
__attribute__((noinline, used)) int cross(struct Node *p, int flag) {
    struct Node *n = p->next;
    if (flag) opaque(flag);
    return n->value + p->value;
}
int main(void) {
    struct Node b = {0, 7}, a = {&b, 3};
    return cross(&a, 1) != 10;
}
""")
        opaque = root / "opaque.c"
        opaque.write_text("volatile int sink; void opaque(int x) { sink = x; }\n")
        for arch in (["arm64", "x86_64"] if sys.platform == "darwin" else [None]):
            for opt in ("-O0", "-O2"):
                binary = root / f"probe_{arch or 'host'}_{opt[1:]}"
                subprocess.run([args.cc, *(["-arch", arch] if arch else []), opt, "-g0",
                                str(probe), str(opaque), "-o", str(binary)], check=True)
                report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
                address = next(f["start"] for f in report["function_records"]
                               if f["name"].lstrip("_") == "cross")
                code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
                layout = re.search(r"struct lens_record_\w+ \{([^}]+)\}", code)
                assert layout and re.search(r"void\s*\*\s*field_0;", layout.group(1)), (arch, opt, code)
                subprocess.run([str(binary)], check=True)
    print("Cross-block pointer provenance passed")


if __name__ == "__main__":
    main()
