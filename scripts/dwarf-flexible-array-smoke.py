"""Verify DWARF recovery of trailing C flexible array members."""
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
    with tempfile.TemporaryDirectory(prefix="lens-flex-") as directory:
        root = Path(directory)
        source, obj, binary = root / "probe.c", root / "probe.o", root / "probe"
        source.write_text("""
struct Flex { int count; unsigned char data[]; };
struct Fixed { int count; unsigned char data[3]; };
struct Flex *global_flex;
struct Fixed *global_fixed;
__attribute__((noinline)) int read_flex(struct Flex *p) { return p->data[p->count - 1]; }
int main(void) { return global_flex != 0 || global_fixed != 0; }
""")
        for version in (4, 5):
            subprocess.run([args.cc, "-g", f"-gdwarf-{version}", "-O0", "-c",
                            str(source), "-o", str(obj)], check=True)
            subprocess.run([args.cc, "-g", str(obj), "-o", str(binary)], check=True)
            if sys.platform == "darwin":
                subprocess.run(["dsymutil", str(binary)], check=True)
            report = json.loads(subprocess.check_output([lens, str(binary), "--json"], text=True))
            records = {row["name"]: row for row in report["debug_type_records"]}
            flex = {field["name"]: field for field in records["Flex"]["fields"]}
            fixed = {field["name"]: field for field in records["Fixed"]["fields"]}
            assert records["Flex"]["size"] == 4 and flex["data"]["off"] == 4, flex
            assert flex["data"]["size"] == 0 and flex["data"]["ty"].endswith("[]"), flex
            assert fixed["data"]["size"] == 3 and fixed["data"]["ty"].endswith("[3]"), fixed
            address = next(f["start"] for f in report["function_records"] if f["name"].lstrip("_") == "read_flex")
            code = subprocess.check_output([lens, str(binary), "--decompile", hex(address)], text=True)
            assert "count" in code and "data[" in code, code
            name = re.search(r"\b(\w*read_flex)\(", code).group(1)
            harness = root / "recompiled.c"
            harness.write_text("""
#include <stdint.h>
#include <stdlib.h>
struct Flex { int count; unsigned char data[]; };
""" + code + """
int main(void) {
    struct Flex *p = malloc(sizeof(*p) + 32);
    if (!p) return 1;
    for (int i = 0; i < 32; ++i) p->data[i] = (unsigned char)(i * 7);
    for (int i = 1; i <= 32; ++i) {
        p->count = i;
        if (FUNCTION(p) != p->data[i - 1]) return 2;
    }
    free(p);
    return 0;
}
""".replace("FUNCTION", name))
            executable = root / "recompiled"
            subprocess.run([args.cc, str(harness), "-o", str(executable)], check=True)
            subprocess.run([str(executable)], check=True)
    print("DWARF flexible array layouts passed")


if __name__ == "__main__":
    main()
